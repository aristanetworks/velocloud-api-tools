"""Save one module of an edge or profile from a document, through the new engine."""

import copy
import uuid
from collections.abc import Mapping
from dataclasses import dataclass, replace
from typing import Any, Final, cast

from pydantic import MISSING

from pyvelo.client.derived_refs import APPEND_ONLY_REF_NAMES, RefChange
from pyvelo.client.enums.profiles import GetConfigurationWith
from pyvelo.client.hub_services import BACKHAUL_REF, HubServiceTable
from pyvelo.client.module_check import ModuleWrite
from pyvelo.client.module_write import ModulePlan, plan_module
from pyvelo.client.operations.edge import stack_with_levels
from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.client.schemas.configuration import (
    AnyStoredModule,
    EdgeConfiguration,
    EnterpriseConfigurationProfile,
    GetConfiguration,
)
from pyvelo.client.schemas.edge import GetEdgeConfigurationStack
from pyvelo.config.resolver import ResolverContext, ResolverRegistry
from pyvelo.config.resolvers.address_group import AddressGroupResolver
from pyvelo.config.resolvers.application import ApplicationResolver
from pyvelo.config.resolvers.hub import HubResolver
from pyvelo.config.resolvers.network_service import NetworkServiceResolver
from pyvelo.config.resolvers.segment import SegmentResolver
from pyvelo.config.resolvers.service_group import ServiceGroupResolver
from pyvelo.core.identity import (
    AddressGroupIdentity,
    ApplicationIdentity,
    HubIdentity,
    HubServiceNotFoundError,
    NetworkServiceIdentity,
    ResolutionError,
    SegmentIdentity,
    ServiceGroupIdentity,
)
from pyvelo.core.rebase import Path as PlanPath
from pyvelo.engine.contracts import RowPlan, plan_row
from pyvelo.engine.derive import RowKey, rows_sent
from pyvelo.engine.diff import Edit
from pyvelo.engine.json import ABSENT, Json, Value, is_dict, is_list
from pyvelo.engine.places import Scope
from pyvelo.engine.records import Context, DocumentError, Note
from pyvelo.engine.repairs import Repair

type _Configuration = EdgeConfiguration | EnterpriseConfigurationProfile

IDENTITIES: Final[tuple[type, ...]] = (
    SegmentIdentity,
    AddressGroupIdentity,
    ServiceGroupIdentity,
    ApplicationIdentity,
    HubIdentity,
    NetworkServiceIdentity,
)


def _identity_named(text: object) -> type | None:
    return next((cls for cls in IDENTITIES if cls.__name__ == text), None)


@dataclass(frozen=True, slots=True)
class ModuleTarget:
    """The edge or the profile whose module is saved."""

    edge_id: int | None = None
    profile_id: int | None = None
    enterprise_id: int | None = None

    def __post_init__(self) -> None:
        """Refuse a target that is both an edge and a profile, or neither."""
        if (self.edge_id is None) == (self.profile_id is None):
            raise ValueError("a target is an edge_id or a profile_id, one of them")


@dataclass(frozen=True, slots=True)
class SlicePlan:
    """A planned save of a document.

    What is sent is ``plan.data``, after reconciliation and the legacy-key drop;
    ``row.payload`` is not.
    """

    row: RowPlan
    plan: ModulePlan
    module: AnyStoredModule

    @property
    def findings(self) -> tuple[Note, ...]:
        """The reading's notes and what disagrees in the rows read."""
        return (*self.row.reading.notes, *self.row.rows.findings)

    @property
    def repairs(self) -> tuple[Repair, ...]:
        """The stored items to repair, each with the document that fixes it."""
        return self.row.repairs

    @property
    def drift(self) -> tuple[Edit, ...]:
        """What the VCO changed where the document applied before stated it."""
        return () if self.row.change is None else self.row.change.drift


async def _read(
    client: VcoClientProtocol, target: ModuleTarget
) -> tuple[_Configuration, _Configuration]:
    if target.edge_id is not None:
        request = GetEdgeConfigurationStack(edge_id=target.edge_id)
        if target.enterprise_id is not None:
            request.enterprise_id = target.enterprise_id
        return stack_with_levels(await client.get_edge_configuration_stack(request))
    if target.profile_id is None:
        raise ValueError("a target is an edge_id or a profile_id")
    ask = GetConfiguration(id_=target.profile_id, with_=[GetConfigurationWith.MODULES])
    if target.enterprise_id is not None:
        ask.enterprise_id = target.enterprise_id
    config = await client.get_configuration(ask)
    if isinstance(config, EdgeConfiguration):
        raise TypeError("a profile_id names the configuration of an edge")
    return config, config


def _module(config: _Configuration, name: str) -> AnyStoredModule | None:
    if config.modules is MISSING:
        return None
    return next((m for m in config.modules if m.name == name), None)


def _registry(
    client: VcoClientProtocol, target: ModuleTarget, own: _Configuration
) -> ResolverRegistry:
    registry = ResolverRegistry()
    registry.register(SegmentResolver(client))
    registry.register(AddressGroupResolver(client))
    registry.register(ServiceGroupResolver(client))
    registry.register(ApplicationResolver(client))
    registry.register(HubResolver(client))
    registry.register(NetworkServiceResolver(client))
    registry.set_context(
        ResolverContext(
            enterprise_id=target.enterprise_id,
            edge_id=target.edge_id,
            configuration_id=None if own.id_ is MISSING else own.id_,
        )
    )
    return registry


async def _load(registry: ResolverRegistry, identity: type) -> None:
    context = registry.current_context
    resolver = registry.resolver_for(identity)
    if context is None or resolver is None:
        raise LookupError(f"no {identity.__name__} resolver to load")
    await resolver.load(context)


@dataclass(frozen=True, slots=True)
class _Segments:
    by_object: Mapping[int, SegmentIdentity]
    by_id: Mapping[int, SegmentIdentity]

    def key_of(self, name: str, row: Json) -> RowKey | None:
        if not is_dict(row):
            return None
        logical_id, object_id = row.get("logicalId"), row.get("segmentObjectId")
        segment = self.by_object.get(object_id) if isinstance(object_id, int) else None
        if segment is None or not isinstance(logical_id, str):
            return None
        return RowKey(name, logical_id.lower(), segment.segment_id)


def _segments(registry: ResolverRegistry) -> _Segments:
    found = registry.identities(SegmentIdentity)
    return _Segments({s.object_id: s for s in found}, {s.segment_id: s for s in found})


def _refs_read(stored: AnyStoredModule) -> dict[str, Json]:
    held: object = stored.raw_refs
    if not is_dict(held):
        return {}
    return {
        str(name): copy.deepcopy(rows)
        for name, rows in held.items()
        if name not in APPEND_ONLY_REF_NAMES
    }


@dataclass(frozen=True, slots=True)
class _Basis:
    registry: ResolverRegistry
    stored: AnyStoredModule
    refs: Mapping[str, Json]
    segments: _Segments
    hubs: HubServiceTable


@dataclass(frozen=True, slots=True)
class _HubServices:
    table: HubServiceTable
    segments: _Segments

    def hub_service(self, segment_id: int, hub_logical_id: str) -> str | None:
        segment = self.segments.by_id.get(segment_id)
        try:
            hub = uuid.UUID(hub_logical_id)
        except ValueError:
            return None
        found = (
            None if segment is None else self.table.find_for_hub(segment.object_id, hub)
        )
        return None if found is None else str(found.logical_id)


async def _basis(
    registry: ResolverRegistry, stored: AnyStoredModule, profile: _Configuration
) -> _Basis:
    await _load(registry, SegmentIdentity)
    settings = _module(profile, "deviceSettings")
    hubs = HubServiceTable.from_refs(None if settings is None else settings.raw_refs)
    return _Basis(registry, stored, _refs_read(stored), _segments(registry), hubs)


async def _row(
    basis: _Basis, module: str, document: Json, ctx: Context, before: Json | None
) -> RowPlan:
    loaded = {SegmentIdentity}
    raw = cast("Json", basis.stored.raw_data)
    while True:
        try:
            return plan_row(
                module,
                raw,
                document,
                ctx,
                refs=cast("Json", basis.refs),
                key_of=basis.segments.key_of,
                before=before,
            )
        except DocumentError as error:
            identity = _identity_named(error.data.get("identity"))
            if error.rule != "names" or identity is None or identity in loaded:
                raise
            loaded.add(identity)
            await _load(basis.registry, identity)


def _unknown_service(key: RowKey) -> ResolutionError:
    return ResolutionError(
        name=key.logical_id,
        identity_type=NetworkServiceIdentity,
        candidates=[],
        message=(
            f"The VCO has no network service with logical ID {key.logical_id}, "
            f"so the {key.ref} row it goes with cannot be added."
        ),
    )


def _unknown_segment(key: RowKey) -> ResolutionError:
    return ResolutionError(
        name=str(key.segment_id),
        identity_type=SegmentIdentity,
        candidates=[],
        message=(
            f"The VCO has no segment with segment ID {key.segment_id}, "
            f"so the {key.ref} row it goes with cannot be added."
        ),
    )


def _hub_named(value: Json, logical_id: str) -> str | None:
    if is_dict(value):
        held, name = value.get("logicalId"), value.get("name")
        if isinstance(held, str) and held.lower() == logical_id:
            return name if isinstance(name, str) and name else None
        return next(
            (n for below in value.values() if (n := _hub_named(below, logical_id))),
            None,
        )
    if is_list(value):
        return next(
            (n for below in value if (n := _hub_named(below, logical_id))), None
        )
    return None


def _object_id_of(
    key: RowKey, basis: _Basis, payload: Json, segment: SegmentIdentity
) -> int:
    try:
        logical_id = uuid.UUID(key.logical_id)
    except ValueError as error:
        raise _unknown_service(key) from error
    if key.ref == BACKHAUL_REF:
        service = basis.hubs.find(segment.object_id, logical_id)
        if service is None:
            raise HubServiceNotFoundError(
                hub=_hub_named(payload, key.logical_id) or key.logical_id,
                segment=segment.name,
                path=PlanPath(()),
            )
        return service.object_id
    try:
        found = basis.registry.lookup_by(
            NetworkServiceIdentity, lambda i: i.logical_id, logical_id
        )
    except ResolutionError as error:
        raise _unknown_service(key) from error
    return found.object_id


def _new_row(key: RowKey, basis: _Basis, payload: Json) -> Json:
    segment = basis.segments.by_id.get(key.segment_id)
    if segment is None:
        raise _unknown_segment(key)
    stored = basis.stored
    row: dict[str, Json] = {"configurationId": cast("Json", stored.configuration_id)}
    if not stored.is_new:
        row["moduleId"] = cast("Json", stored.id_)
    row["enterpriseObjectId"] = _object_id_of(key, basis, payload, segment)
    row["ref"] = key.ref
    row["segmentObjectId"] = segment.object_id
    return row


def _change(row: Json, key: RowKey, segments: _Segments, *, added: bool) -> RefChange:
    return RefChange(
        added=added,
        name=key.ref,
        segment=segments.by_id[key.segment_id].name,
        row=cast("dict[str, Any]", row),
        match="logicalId",
        value=key.logical_id,
        segment_object_id=segments.by_id[key.segment_id].object_id,
        owner=None,
    )


async def _with_rows(basis: _Basis, row: RowPlan, plan: ModulePlan) -> ModulePlan:
    planned, segments = row.rows, basis.segments
    if plan.operation == "none" or not (planned.added or planned.removed):
        return plan
    if any(key.ref != BACKHAUL_REF for key in planned.added):
        await _load(basis.registry, NetworkServiceIdentity)
    built: list[RefChange] = []

    def build(key: RowKey) -> Json:
        new = _new_row(key, basis, row.payload)
        built.append(_change(new, key, segments, added=True))
        return new

    sent = rows_sent(basis.refs, planned, segments.key_of, build)
    removed = [_change(row, key, segments, added=False) for key, row in sent.dropped]
    return replace(plan, refs=sent.rows, ref_changes=(*removed, *built))


async def plan_module_document(
    client: VcoClientProtocol,
    target: ModuleTarget,
    module: str,
    document: Json,
    *,
    before: Json | None = None,
) -> SlicePlan:
    """Read, plan the document against what is stored and plan the module write."""
    own, profile = await _read(client, target)
    stored = _module(own, module)
    if stored is None:
        raise LookupError(f"the configuration has no {module} module to write")
    edge = target.edge_id is not None
    inherited = _module(profile, module) if edge else None
    held: Value = ABSENT if inherited is None else cast("Json", inherited.raw_data)
    registry = _registry(client, target, own)
    layer = "edge" if edge else "profile"
    basis = await _basis(registry, stored, profile)
    ctx = Context(
        scope=Scope(layer, module),
        profile=held,
        names=registry,
        route_services=_HubServices(basis.hubs, basis.segments),
    )
    row = await _row(basis, module, document, ctx, before)
    plan = plan_module(
        stored,
        data=cast("dict[str, Json]", row.payload),
        level=stored.config_context,
        profile=inherited,
        resolvers=registry,
    )
    plan = await _with_rows(basis, row, plan)
    return SlicePlan(row, plan, stored)


async def save_module_document(
    client: VcoClientProtocol,
    target: ModuleTarget,
    module: str,
    document: Json,
    *,
    before: Json | None = None,
) -> ModuleWrite[AnyStoredModule]:
    """Plan the document and write the module when it changes; return what is stored."""
    planned = await plan_module_document(
        client, target, module, document, before=before
    )
    return await client.write_module(
        planned.module, planned.plan, enterprise_id=target.enterprise_id
    )
