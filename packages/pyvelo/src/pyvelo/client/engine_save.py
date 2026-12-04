"""Save one module of an edge or profile from a document, through the new engine."""

import contextlib
import copy
from collections.abc import AsyncGenerator, Awaitable, Callable, Mapping
from dataclasses import dataclass, replace
from typing import Any, Final, Literal, cast, final

from pydantic import MISSING

from pyvelo.client.derived_refs import ALWAYS_SEND_REFS, RefChange
from pyvelo.client.enums.profiles import GetConfigurationWith
from pyvelo.client.exceptions import VcoOperationError
from pyvelo.client.hub_services import BACKHAUL_REF, HubServiceTable
from pyvelo.client.models.configuration import (
    ControlPlaneData,
    DeviceSettingsData,
    FirewallData,
    QosData,
    WanData,
)
from pyvelo.client.models.enterprise.service_data import EdgeRoles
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
from pyvelo.client.schemas.edge import GetEdge, GetEdgeConfigurationStack
from pyvelo.client.schemas.enterprise import EdgeHubService
from pyvelo.config.hub_calls import HubServices, read_services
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
    HubService,
    HubServiceNotFoundError,
    NetworkServiceIdentity,
    ResolutionError,
    SegmentIdentity,
    ServiceGroupIdentity,
)
from pyvelo.core.layers import Edge, Profile
from pyvelo.core.rebase import Path as PlanPath
from pyvelo.engine.configuration import Unit, plan_configuration
from pyvelo.engine.contracts import RowIds, RowPlan, plan_row
from pyvelo.engine.derive import RowKey
from pyvelo.engine.diff import Edit
from pyvelo.engine.draft import Draft, DraftClosed, UnitKey, edit
from pyvelo.engine.facts import (
    ClusterFact,
    EdgeFact,
    Facts,
    HubServiceFact,
    SegmentFact,
    ServiceFact,
)
from pyvelo.engine.findings import Finding, refusals
from pyvelo.engine.json import ABSENT, Json, Value, is_dict, is_list, whole
from pyvelo.engine.owned import Owns
from pyvelo.engine.places import Layer, Scope
from pyvelo.engine.records import Context, DocumentError
from pyvelo.engine.repairs import Repair
from pyvelo.engine.roles import HubKind, Role, RoleKey, role_places
from pyvelo.engine.schedule import Plan
from pyvelo.engine.schema import MODULE_ROOTS, BaseModel, schema_of
from pyvelo.engine.segments import segment_id
from pyvelo.engine.views import profile_view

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
    def findings(self) -> tuple[Finding, ...]:
        """The reading's notes, the rows that disagree, and what the rows found."""
        return self.row.findings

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


def hub_service_facts(
    table: HubServiceTable,
) -> dict[tuple[int, str], HubServiceFact]:
    """The services of *table* by segment object ID and the hub's own logical ID."""
    found: dict[tuple[int, str], HubServiceFact] = {}
    for service in table.services():
        if service.segment_object_id is None or service.data_logical_id is None:
            continue
        key = (service.segment_object_id, str(service.data_logical_id))
        _ = found.setdefault(key, _hub_fact(service))
    return found


def hub_services_by_id(
    table: HubServiceTable,
) -> dict[tuple[int, str], HubServiceFact]:
    """Every service of *table* by segment object ID and its own logical ID."""
    found: dict[tuple[int, str], HubServiceFact] = {}
    for service in table.services():
        if service.segment_object_id is not None:
            key = (service.segment_object_id, str(service.logical_id))
            _ = found.setdefault(key, _hub_fact(service))
    return found


def _hub_fact(service: HubService) -> HubServiceFact:
    return HubServiceFact(
        service.object_id, str(service.logical_id), service.kind, service.name
    )


def facts_of(registry: ResolverRegistry, hubs: HubServiceTable) -> Facts:
    """The facts the registry has loaded, and the hub services of *hubs*."""
    hub_ids = registry.identities(HubIdentity)
    return Facts(
        segments={
            s.segment_id: SegmentFact(s.object_id, s.name, str(s.logical_id))
            for s in registry.identities(SegmentIdentity)
        },
        services={
            str(s.logical_id): ServiceFact(s.object_id, s.type_)
            for s in registry.identities(NetworkServiceIdentity)
        },
        edges={
            str(h.logical_id): EdgeFact(h.edge_id, h.name)
            for h in hub_ids
            if h.kind == "edge" and h.edge_id is not None
        },
        clusters={
            str(h.logical_id): ClusterFact(h.cluster_id, h.name)
            for h in hub_ids
            if h.kind == "cluster" and h.cluster_id is not None
        },
        hub_services=hub_service_facts(hubs),
        hub_services_by_id=hub_services_by_id(hubs),
    )


def _refs_read(stored: AnyStoredModule) -> dict[str, Json]:
    held: object = stored.raw_refs
    if not is_dict(held):
        return {}
    return {str(name): copy.deepcopy(rows) for name, rows in held.items()}


@dataclass(frozen=True, slots=True)
class _Basis:
    registry: ResolverRegistry
    stored: AnyStoredModule
    refs: Mapping[str, Json]
    hubs: HubServiceTable

    def facts(self) -> Facts:
        return facts_of(self.registry, self.hubs)


async def _basis(
    registry: ResolverRegistry, stored: AnyStoredModule, profile: _Configuration
) -> _Basis:
    await _load(registry, SegmentIdentity)
    settings = _module(profile, "deviceSettings")
    hubs = HubServiceTable.from_refs(None if settings is None else settings.raw_refs)
    return _Basis(registry, stored, _refs_read(stored), hubs)


def _ids(stored: AnyStoredModule) -> RowIds:
    return RowIds(
        stored.configuration_id,
        None if stored.is_new else stored.id_,
    )


async def _loaded_for(
    registry: ResolverRegistry, loaded: set[type], rule: str, data: Mapping[str, Json]
) -> bool:
    """Load the identity a ``names`` refusal lacks, once; whether one was loaded."""
    identity = _identity_named(data.get("identity"))
    if rule != "names" or identity is None or identity in loaded:
        return False
    loaded.add(identity)
    await _load(registry, identity)
    return True


async def _row(  # noqa: PLR0913 (the document, what it is read against, how it is read)
    basis: _Basis,
    module: str,
    document: Json,
    ctx: Context,
    before: Json | None,
    *,
    how: tuple[Owns, bool] = ((), True),
) -> RowPlan:
    loaded: set[type] = {SegmentIdentity}
    raw = cast("Json", basis.stored.raw_data)
    send = not basis.stored.is_new and module in ALWAYS_SEND_REFS
    while True:
        try:
            return plan_row(
                module,
                raw,
                document,
                ctx,
                refs=cast("Json", basis.refs),
                before=before,
                facts=basis.facts(),
                send_refs=send,
                ids=_ids(basis.stored),
                resets=how[0],
                enforce=how[1],
            )
        except DocumentError as error:
            if not await _loaded_for(basis.registry, loaded, error.rule, error.data):
                raise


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


def _wrong_type(found: Finding) -> ResolutionError:
    wanted, held = found.data.get("wanted"), found.data.get("found")
    return ResolutionError(
        name=str(held),
        identity_type=NetworkServiceIdentity,
        candidates=[],
        message=(
            f"The row names a service of type {held!r}, and it wants a service "
            f"of type {wanted!r}."
        ),
        wanted=str(wanted),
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


def _error_of(found: Finding, payload: Json) -> ResolutionError:
    data = found.data
    if found.rule == "hub_service_missing":
        hub = str(data.get("hub"))
        return HubServiceNotFoundError(
            hub=_hub_named(payload, hub) or hub,
            segment=str(data.get("segment")),
            path=PlanPath(()),
        )
    if found.rule == "wrong_service_type":
        return _wrong_type(found)
    ref, value = str(data.get("ref")), data.get("value")
    if isinstance(value, int):
        return _unknown_segment(RowKey(ref, "", value))
    return _unknown_service(RowKey(ref, str(value), -1))


def _wants_services(row: RowPlan) -> bool:
    return any(
        f.rule in {"unknown_referent", "wrong_service_type"}
        and not isinstance(f.data.get("value"), int)
        for f in refusals(row.findings)
    )


def _change(
    row: Json, key: RowKey, segments: Mapping[int, SegmentFact], *, added: bool
) -> RefChange:
    segment = segments.get(key.segment_id)
    return RefChange(
        added=added,
        name=key.ref,
        segment=None if segment is None else segment.name,
        row=cast("dict[str, Any]", row),
        match="logicalId",
        value=key.logical_id,
        segment_object_id=None if segment is None else segment.object_id,
        owner=None,
    )


async def _with_rows(
    basis: _Basis,
    row: RowPlan,
    plan: ModulePlan,
    again: Callable[[], Awaitable[RowPlan]],
) -> ModulePlan:
    planned = row.rows
    if plan.operation == "none" or not (planned.added or planned.removed):
        return plan
    if _wants_services(row) and not basis.registry.identities(NetworkServiceIdentity):
        await _load(basis.registry, NetworkServiceIdentity)
        row = await again()
    refused = refusals(row.findings)
    if refused:
        raise _error_of(refused[0], row.payload)
    segments = basis.facts().segments
    built = [_change(new, key, segments, added=True) for key, new in row.built]
    removed = [_change(old, key, segments, added=False) for key, old in row.dropped]
    return replace(plan, refs=row.refs, ref_changes=(*removed, *built))


async def plan_module_document(  # noqa: PLR0913 (a public operation: each argument is an option of the plan)
    client: VcoClientProtocol,
    target: ModuleTarget,
    module: str,
    document: Json,
    *,
    before: Json | None = None,
    resets: Owns = (),
    enforce: bool = True,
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
        route_services=basis.facts(),
    )
    how = (resets, enforce)
    row = await _row(basis, module, document, ctx, before, how=how)
    plan = plan_module(
        stored,
        data=cast("dict[str, Json]", row.payload),
        level=stored.config_context,
        profile=inherited,
        resolvers=registry,
    )
    plan = await _with_rows(
        basis, row, plan, lambda: _row(basis, module, document, ctx, before, how=how)
    )
    return SlicePlan(row, plan, stored)


async def save_module_document(  # noqa: PLR0913 (a public operation: each argument is an option of the save)
    client: VcoClientProtocol,
    target: ModuleTarget,
    module: str,
    document: Json,
    *,
    before: Json | None = None,
    resets: Owns = (),
    enforce: bool = True,
) -> ModuleWrite[AnyStoredModule]:
    """Plan the document and write the module when it changes; return what is stored."""
    planned = await plan_module_document(
        client, target, module, document, before=before, resets=resets, enforce=enforce
    )
    return await client.write_module(
        planned.module, planned.plan, enterprise_id=target.enterprise_id
    )


def _unit(stored: AnyStoredModule) -> Unit:
    version = stored.version if isinstance(stored.version, str) else None
    return Unit(
        stored.name,
        None if stored.is_new else stored.id_,
        version,
        cast("Json", stored.raw_data) if stored.raw_data is not MISSING else None,
        _refs_read(stored),
    )


def _units(config: _Configuration) -> dict[str, Unit]:
    if config.modules is MISSING:
        return {}
    return {
        module.name: _unit(module)
        for module in config.modules
        if module.name in MODULE_ROOTS
    }


def _role_entry(
    key: RoleKey, kind: HubKind, name: str, segment_object_id: int, target: int | None
) -> Json:
    return {
        "hub": key.hub,
        "kind": kind,
        "name": name,
        "configurationId": key.configuration_id,
        "segmentId": key.segment_id,
        "segmentObjectId": segment_object_id,
        "role": key.role,
        "targetId": target,
    }


_ROLE_FLAGS: Final[tuple[tuple[Role, str], ...]] = (
    ("hub", "edge_hub"),
    ("bridge", "edge_to_edge_bridge"),
    ("backhaul", "back_haul_edge"),
)


def _roles_of(roles: EdgeRoles) -> tuple[Role, ...]:
    return tuple(role for role, flag in _ROLE_FLAGS if getattr(roles, flag) is True)


@dataclass(frozen=True, slots=True)
class _Served:
    roles: dict[RoleKey, Json]
    users: dict[tuple[int, str], tuple[int, ...]]


def _users(service: EdgeHubService) -> tuple[int, ...]:
    usage = service.edge_qos_usage
    if not isinstance(usage, list):
        return ()
    return tuple(
        dict.fromkeys(
            u.edge_id
            for u in usage
            if u.ref == BACKHAUL_REF and isinstance(u.edge_id, int)
        )
    )


def _edge_served(
    service: EdgeHubService,
    configuration_id: int,
    module_id: int | None,
    facts: Facts,
    found: _Served,
) -> None:
    hub = str(service.data.logical_id).lower()
    held = service.configuration
    for row in held if isinstance(held, list) else []:
        object_id = row.segment_object_id
        segment = facts.segment_of_object(object_id)
        if (
            row.id_ != configuration_id
            or row.module_id != module_id
            or segment is None
            or object_id is None
        ):
            continue
        for role in _roles_of(service.data.roles):
            key = RoleKey(hub, configuration_id, segment, role)
            found.roles[key] = _role_entry(
                key, "edge", service.name, object_id, whole(service.edge_id)
            )
        users = _users(service)
        if users:
            found.users[object_id, hub] = users


def _served(
    services: HubServices, configuration_id: int, module_id: int | None, facts: Facts
) -> _Served:
    found = _Served({}, {})
    for service in services.edge_hubs:
        _edge_served(service, configuration_id, module_id, facts, found)
    for cluster in services.clusters:
        hub = str(cluster.logical_id).lower()
        for config, segment, held in cluster.data.iter_config_segment_roles():
            fact = facts.segments.get(segment)
            if config != configuration_id or fact is None:
                continue
            for role in _roles_of(held):
                key = RoleKey(hub, configuration_id, segment, role)
                found.roles[key] = _role_entry(
                    key, "cluster", cluster.name, fact.object_id, cluster.id_
                )
    return found


def _settings_row(
    unit: Unit | None,
    document: Json | None,
    ctx: Context,
    before: Json | None,
    facts: Facts,
) -> RowPlan | None:
    if unit is None or document is None:
        return None
    try:
        return plan_row(
            "deviceSettings",
            unit.raw,
            document,
            ctx,
            refs=dict(unit.refs),
            before=before,
            facts=facts,
        )
    except DocumentError:
        return None


def _hubs_added(
    unit: Unit | None, row: RowPlan | None, configuration_id: int
) -> frozenset[str]:
    if unit is None or row is None:
        return frozenset()
    root = schema_of(MODULE_ROOTS["deviceSettings"])
    held = role_places(root, unit.raw, configuration_id)
    end = role_places(root, row.payload, configuration_id)
    return frozenset(key.hub for key in end if key not in held)


async def _profile_segments(
    client: VcoClientProtocol,
    target: ModuleTarget,
    facts: Facts,
    hubs: frozenset[str],
) -> tuple[dict[str, EdgeFact], dict[int, frozenset[int]]]:
    edges = dict(facts.edges)
    held: dict[int, frozenset[int]] = {}
    for hub in sorted(hubs):
        fact = facts.edges.get(hub)
        if fact is None:
            continue
        request = GetEdgeConfigurationStack(edge_id=fact.id)
        if target.enterprise_id is not None:
            request.enterprise_id = target.enterprise_id
        try:
            _, profile = stack_with_levels(
                await client.get_edge_configuration_stack(request)
            )
        except VcoOperationError as error:
            if error.error != "validationError":
                raise
            continue
        number = whole(profile.id_)
        edges[hub] = replace(fact, profile=number)
        settings = _module(profile, "deviceSettings")
        if number is None or number in held or settings is None:
            continue
        entries = cast("Json", settings.raw_data)
        found = entries.get("segments") if is_dict(entries) else None
        held[number] = frozenset(
            n
            for entry in (found if is_list(found) else [])
            if type(n := segment_id(entry)) is int
        )
    return edges, held


async def _model(client: VcoClientProtocol, target: ModuleTarget) -> str | None:
    request = GetEdge(id_=cast("int", target.edge_id))
    if target.enterprise_id is not None:
        request.enterprise_id = target.enterprise_id
    try:
        found = await client.get_edge(request)
    except VcoOperationError as error:
        if error.error != "validationError":
            raise
        return None
    return found.model_number if isinstance(found.model_number, str) else None


async def _loaded(registry: ResolverRegistry, identity: type) -> None:
    try:
        await _load(registry, identity)
    except Exception:  # noqa: BLE001 (a referent the VCO cannot list is refused where it is named)
        return


_PRELOADED: Final[tuple[type, ...]] = (
    SegmentIdentity,
    HubIdentity,
    NetworkServiceIdentity,
)


async def _planning_names(
    client: VcoClientProtocol,
    target: ModuleTarget,
    own: _Configuration,
    profile: _Configuration,
) -> tuple[ResolverRegistry, Facts]:
    registry = _registry(client, target, own)
    for identity in _PRELOADED:
        await _loaded(registry, identity)
    settings = _module(profile, "deviceSettings")
    hubs = HubServiceTable.from_refs(None if settings is None else settings.raw_refs)
    return registry, facts_of(registry, hubs)


@dataclass(frozen=True, slots=True)
class ConfigurationPlan:
    """A planned save of one configuration's documents."""

    plan: Plan
    units: Mapping[str, Unit]
    configuration_id: int


async def plan_configuration_document(
    client: VcoClientProtocol,
    target: ModuleTarget,
    documents: Mapping[str, Json],
    *,
    before: Mapping[str, Json] | None = None,
    in_use: Literal["refuse", "warn"] = "refuse",
) -> ConfigurationPlan:
    """Read the configuration, then plan every module's document in rounds."""
    own, profile = await _read(client, target)
    edge = target.edge_id is not None
    registry, facts = await _planning_names(client, target, own, profile)
    loaded: set[type] = set(_PRELOADED)
    units = _units(own)
    for name in documents:
        if name not in units and name in MODULE_ROOTS:
            units[name] = Unit(name, None, None, {}, {})
    configuration_id = whole(own.id_)
    if configuration_id is None:
        raise LookupError("the configuration read has no ID to plan its save against")
    ctx = Context(names=registry, route_services=facts)
    inherited = _units(profile) if edge else {}
    held = {name: unit.raw for name, unit in inherited.items()} if edge else None
    scoped = replace(
        ctx,
        scope=Scope("edge" if edge else "profile", "deviceSettings"),
        profile=(held or {}).get("deviceSettings", ABSENT),
    )
    settings_row = _settings_row(
        units.get("deviceSettings"),
        documents.get("deviceSettings"),
        scoped,
        (before or {}).get("deviceSettings"),
        facts,
    )
    added = _hubs_added(units.get("deviceSettings"), settings_row, configuration_id)
    edges, profile_segments = await _profile_segments(client, target, facts, added)
    owner = whole(profile.id_) if edge else configuration_id
    lists = (inherited if edge else units).get("deviceSettings")
    stored_roles: Mapping[RoleKey, Json] = {}
    users: Mapping[tuple[int, str], tuple[int, ...]] = {}
    if owner is not None and lists is not None and (not edge or "QOS" in documents):
        services = await read_services(client, target.enterprise_id, qos_usage=not edge)
        served = _served(services, owner, lists.id, facts)
        stored_roles, users = served.roles, served.users
    model = await _model(client, target) if edge else None
    facts = replace(
        facts,
        edges=edges,
        models={} if model is None else {configuration_id: model},
        profile_segments=profile_segments,
        hub_users=users,
        edge_profiles={configuration_id: owner} if edge and owner is not None else {},
    )
    ctx = Context(names=registry, route_services=facts)
    while True:
        plan = plan_configuration(
            "edge" if edge else "profile",
            configuration_id,
            units,
            documents,
            facts,
            ctx,
            profile=held,
            before=before,
            stored_roles=stored_roles,
            in_use=in_use,
            enterprise_id=target.enterprise_id,
            reads=(
                {}
                if settings_row is None or settings_row.read is None
                else {"deviceSettings": settings_row.read}
            ),
        )
        lacking = [
            await _loaded_for(registry, loaded, f.rule, f.data)
            for f in refusals(plan.findings)
        ]
        if not any(lacking):
            return ConfigurationPlan(plan, units, configuration_id)


def _raw_of(config: _Configuration, module: str) -> Json | None:
    stored = _module(config, module)
    if stored is None or stored.raw_data is MISSING:
        return None
    return cast("Json", stored.raw_data)


@final
class ProfileModules:
    """The modules of an edge's profile in its draft: read-only."""

    __slots__ = ("_config", "_draft")

    def __init__(self, config: _Configuration, draft: Draft) -> None:
        """Hold the profile read for the draft."""
        self._config: _Configuration = config
        self._draft: Draft = draft

    def _open(self) -> None:
        if self._draft.closed:
            raise DraftClosed

    def _view[M: BaseModel](self, module: str, cls: type[M]) -> M:
        self._open()
        raw = _raw_of(self._config, module)
        if raw is None:
            raise LookupError(f"the profile has no {module} module")
        return profile_view(cls, raw, self._open)

    @property
    def qos(self) -> QosData[Profile]:
        """The profile's QoS module."""
        return self._view("QOS", QosData[Profile])

    @property
    def firewall(self) -> FirewallData[Profile]:
        """The profile's firewall module."""
        return self._view("firewall", FirewallData[Profile])

    @property
    def device_settings(self) -> DeviceSettingsData:
        """The profile's device settings module."""
        return self._view("deviceSettings", DeviceSettingsData)

    @property
    def wan(self) -> WanData:
        """The profile's WAN module."""
        return self._view("WAN", WanData)

    @property
    def control_plane(self) -> ControlPlaneData:
        """The profile's control plane module."""
        return self._view("controlPlane", ControlPlaneData)


@final
class ConfigurationDraft:
    """A draft over one configuration's modules, each registered when first used."""

    __slots__ = ("_ctx", "_held", "_nodes", "_own", "draft", "profile")

    def __init__(
        self,
        draft: Draft,
        own: _Configuration,
        profile: _Configuration | None,
        ctx: Context,
    ) -> None:
        """Hold the configuration read; *profile* is given on an edge."""
        self.draft: Draft = draft
        self._own: _Configuration = own
        self._held: _Configuration | None = profile
        self._ctx: Context = ctx
        self._nodes: dict[str, object] = {}
        self.profile: ProfileModules | None = (
            None if profile is None else ProfileModules(profile, draft)
        )

    def _unit[E: BaseModel, P: BaseModel](
        self, module: str, edge: type[E], profile: type[P]
    ) -> E | P:
        if self.draft.closed:
            raise DraftClosed
        found = self._nodes.get(module)
        if found is not None:
            return cast("E | P", found)
        raw = _raw_of(self._own, module)
        if raw is None:
            raise LookupError(f"the configuration has no {module} module")
        layer: Layer = "profile" if self._held is None else "edge"
        held = None if self._held is None else _raw_of(self._held, module)
        ctx = replace(
            self._ctx,
            scope=Scope(layer, module),
            profile=ABSENT if held is None else held,
        )
        cls = profile if self._held is None else edge
        made = self.draft.unit(UnitKey(module, layer), cls, raw, profile=held, ctx=ctx)
        self._nodes[module] = made
        return made

    @property
    def qos(self) -> QosData[Edge] | QosData[Profile]:
        """The QoS module of the target's layer."""
        return self._unit("QOS", QosData[Edge], QosData[Profile])

    @property
    def firewall(self) -> FirewallData[Edge] | FirewallData[Profile]:
        """The firewall module of the target's layer."""
        return self._unit("firewall", FirewallData[Edge], FirewallData[Profile])

    @property
    def device_settings(self) -> DeviceSettingsData:
        """The target's device settings module."""
        return self._unit("deviceSettings", DeviceSettingsData, DeviceSettingsData)

    @property
    def wan(self) -> WanData:
        """The target's WAN module."""
        return self._unit("WAN", WanData, WanData)

    @property
    def control_plane(self) -> ControlPlaneData:
        """The target's control plane module."""
        return self._unit("controlPlane", ControlPlaneData, ControlPlaneData)

    def documents(self) -> dict[str, Json]:
        """The document of each changed module, by its VCO name."""
        return {key.module: found for key, found in self.draft.documents().items()}


@contextlib.asynccontextmanager
async def edit_configuration(
    client: VcoClientProtocol, target: ModuleTarget
) -> AsyncGenerator[ConfigurationDraft]:
    """Read the configuration once and give a draft over its modules; sends nothing."""
    own, profile = await _read(client, target)
    registry, facts = await _planning_names(client, target, own, profile)
    ctx = Context(names=registry, route_services=facts)
    with edit(ctx) as draft:
        held = profile if target.edge_id is not None else None
        yield ConfigurationDraft(draft, own, held, ctx)


async def plan_draft(
    client: VcoClientProtocol,
    target: ModuleTarget,
    draft: ConfigurationDraft,
    *,
    in_use: Literal["refuse", "warn"] = "refuse",
) -> ConfigurationPlan:
    """Plan the draft's documents as one save of the configuration."""
    return await plan_configuration_document(
        client, target, draft.documents(), in_use=in_use
    )


_SENT_DRAFTS = frozenset({"QOS", "firewall"})


async def save_draft(
    client: VcoClientProtocol, target: ModuleTarget, draft: ConfigurationDraft
) -> ModuleWrite[AnyStoredModule] | None:
    """Write the one QoS or firewall module a draft changed; ``None`` if none."""
    documents = draft.documents()
    if len(documents) > 1:
        raise ValueError(
            f"the draft changes {sorted(documents)}: plan_draft plans a change of"
            " several modules, and only a change of one module is sent"
        )
    if not documents:
        return None
    ((module, document),) = documents.items()
    if module not in _SENT_DRAFTS:
        raise ValueError(
            f"the draft changes {module}: plan_draft plans it, and drafts of"
            f" {module} are planned but not yet sent"
        )
    return await save_module_document(client, target, module, document)
