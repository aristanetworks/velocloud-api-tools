"""An enterprise's objects, records and configurations read, and their save planned."""

import uuid
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass, fields, replace
from types import MappingProxyType
from typing import Final, Literal, cast

from pydantic import MISSING

from pyvelo.client.engine_save import ConfigurationRead, read_configuration
from pyvelo.client.enums.edge import GetEnterpriseEdgeListWith
from pyvelo.client.enums.enterprise import (
    EnterpriseNetworkSegmentsParamsWith,
    EnterpriseServicesParamsWith,
    EnterpriseServiceType,
    ObjectGroupType,
)
from pyvelo.client.plan_send import ModuleTarget
from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.client.schemas.configuration import (
    Configuration,
    EnterpriseConfiguration,
    EnterpriseConfigurationProfile,
)
from pyvelo.client.schemas.edge import Site
from pyvelo.client.schemas.enterprise import (
    GetEnterpriseEdgeList,
    GetEnterpriseEdgeListItem,
    GetEnterpriseNetworkSegments,
    GetEnterpriseServices,
    GetObjectGroups,
)
from pyvelo.client.schemas.profiles import GetEnterpriseConfigurations
from pyvelo.config.resolver import ResolverContext, ResolverRegistry
from pyvelo.config.resolvers.address_group import AddressGroupResolver
from pyvelo.config.resolvers.license import LicenseResolver
from pyvelo.config.resolvers.network_service import NetworkServiceResolver
from pyvelo.config.resolvers.segment import SegmentResolver
from pyvelo.core.identity import (
    LicenseIdentity,
    NetworkServiceIdentity,
    SegmentIdentity,
)
from pyvelo.engine.creates import CreatePlan, plan_creates
from pyvelo.engine.emit import SaveStep
from pyvelo.engine.facts import Facts
from pyvelo.engine.findings import Finding
from pyvelo.engine.json import Json, is_dict
from pyvelo.engine.minted import Minted, mint
from pyvelo.engine.objects import OBJECT_KINDS, ObjectPlan, plan_objects, stored_objects
from pyvelo.engine.paths import FieldStep, Path
from pyvelo.engine.records import Context
from pyvelo.engine.save import ConfigurationPart, plan_save
from pyvelo.engine.schedule import Plan

_PRELOADED: Final = (SegmentIdentity, NetworkServiceIdentity)
_NO_CONFIGURATIONS: Final[Mapping[ModuleTarget, Mapping[str, Json]]] = MappingProxyType(
    {}
)


def _enterprise(enterprise_id: int | None) -> int | MISSING:
    return MISSING if enterprise_id is None else enterprise_id


async def _rows_of(
    client: VcoClientProtocol, enterprise_id: int | None, kind: str
) -> list[Json]:
    held = OBJECT_KINDS[kind]
    if held.family == "service":
        services = GetEnterpriseServices(
            type_=EnterpriseServiceType(held.type_text),
            enterprise_id=_enterprise(enterprise_id),
        )
        return cast("list[Json]", await client.get_enterprise_service_rows(services))
    if held.family == "object_group":
        groups = GetObjectGroups(
            type_=ObjectGroupType(held.type_text),
            enterprise_id=_enterprise(enterprise_id),
        )
        return cast("list[Json]", await client.get_object_group_rows(groups))
    segments = GetEnterpriseNetworkSegments(enterprise_id=_enterprise(enterprise_id))
    return cast(
        "list[Json]", await client.get_enterprise_network_segment_rows(segments)
    )


async def read_objects(
    client: VcoClientProtocol, enterprise_id: int | None, kinds: Collection[str]
) -> Mapping[str, tuple[Json, ...]]:
    """One listing per kind of *kinds*, each row as the VCO answered it."""
    return {
        kind: tuple(await _rows_of(client, enterprise_id, kind))
        for kind in OBJECT_KINDS
        if kind in kinds
    }


async def object_usage(
    client: VcoClientProtocol, enterprise_id: int | None, kind: str, object_id: int
) -> tuple[Json, ...]:
    """The users the VCO reports of one object; ``()`` for a kind it reports none of."""
    held = OBJECT_KINDS[kind]
    if held.family == "service":
        request = GetEnterpriseServices(
            type_=EnterpriseServiceType(held.type_text),
            with_=[
                EnterpriseServicesParamsWith.CONFIGURATION,
                EnterpriseServicesParamsWith.EDGE_USAGE,
            ],
            enterprise_id=_enterprise(enterprise_id),
        )
        for row in await client.get_enterprise_service_rows(request):
            if row.get("id") == object_id:
                users = [
                    *(row.get("configuration") or []),
                    *(row.get("edgeUsage") or []),
                ]
                return tuple(cast("list[Json]", users))
        return ()
    if held.family == "segment":
        segments = GetEnterpriseNetworkSegments(
            with_=[EnterpriseNetworkSegmentsParamsWith.PROFILE_COUNT],
            enterprise_id=_enterprise(enterprise_id),
        )
        for row in await client.get_enterprise_network_segment_rows(segments):
            count = row.get("profileCount")
            if row.get("id") == object_id and isinstance(count, int) and count:
                return ({"id": object_id, "profileCount": count},)
    return ()


@dataclass(frozen=True)
class SavePlan:
    """A planned enterprise save: its rounds and everything they were planned from."""

    plan: Plan[SaveStep]
    parts: tuple[ConfigurationPart, ...]
    objects: ObjectPlan
    creates: CreatePlan | None
    minted: Minted
    enterprise_id: int | None


def _joined(facts: Sequence[Facts]) -> Facts:
    merged: dict[str, dict[object, object]] = {}
    for held in facts:
        for each in fields(Facts):
            if each.init:
                part = cast("Mapping[object, object]", getattr(held, each.name))
                merged.setdefault(each.name, {}).update(part)
    edges: dict[object, object] = merged.get("edges", {})
    for held in facts:
        edges.update({k: v for k, v in held.edges.items() if v.profile is not None})
    return Facts(**merged)  # pyright: ignore[reportArgumentType] (each field is the mapping it was read as)


async def _names(
    client: VcoClientProtocol,
    enterprise_id: int | None,
    reads: Sequence[ConfigurationRead],
    *,
    licenses: bool,
) -> ResolverRegistry:
    if reads:
        registry = reads[0].registry
    else:
        registry = ResolverRegistry()
        registry.register(SegmentResolver(client))
        registry.register(NetworkServiceResolver(client))
        registry.register(AddressGroupResolver(client))
        registry.set_context(ResolverContext(enterprise_id=enterprise_id))
        for identity in _PRELOADED:
            await registry.resolver_for(identity).load(registry.current_context)  # pyright: ignore[reportOptionalMemberAccess, reportArgumentType] (registered and set just above)
    if licenses and registry.resolver_for(LicenseIdentity) is None:
        registry.register(LicenseResolver(client))
        await registry.resolver_for(LicenseIdentity).load(registry.current_context)  # pyright: ignore[reportOptionalMemberAccess, reportArgumentType] (registered just above)
    return registry


def _text(value: object) -> str | None:
    return value if isinstance(value, str) and value else None


def _record(
    held: int | None | MISSING,
    logical: uuid.UUID | None | MISSING,
    name: str | None | MISSING,
    description: str | None | MISSING,
) -> dict[str, Json]:
    return {
        "id": held if isinstance(held, int) else None,
        "logicalId": str(logical) if isinstance(logical, uuid.UUID) else None,
        "name": _text(name),
        "description": _text(description),
    }


def _profile_record(profile: EnterpriseConfigurationProfile) -> Json:
    return _record(profile.id_, profile.logical_id, profile.name, profile.description)


def _edge_record(edge: GetEnterpriseEdgeListItem) -> Json:
    record = _record(edge.id_, edge.logical_id, edge.name, edge.description)
    configuration = edge.configuration
    profile = (
        configuration.enterprise if isinstance(configuration, Configuration) else None
    )
    licenses = edge.licenses if isinstance(edge.licenses, list) else []
    record["profile"] = (
        _text(profile.name) if isinstance(profile, EnterpriseConfiguration) else None
    )
    record["model"] = _text(edge.model_number)
    record["license"] = _text(licenses[0].name) if licenses else None
    if isinstance(edge.site, Site):
        record["site"] = cast("Json", edge.site.model_dump(mode="json", by_alias=True))
    return record


async def _records(client: VcoClientProtocol, enterprise_id: int | None) -> Json:
    profiles = await client.get_enterprise_configurations(
        GetEnterpriseConfigurations(enterprise_id=_enterprise(enterprise_id))
    )
    edges = await client.get_enterprise_edge_list(
        GetEnterpriseEdgeList(
            with_=[
                GetEnterpriseEdgeListWith.CONFIGURATION,
                GetEnterpriseEdgeListWith.LICENSES,
                GetEnterpriseEdgeListWith.SITE,
            ],
            enterprise_id=_enterprise(enterprise_id),
        )
    )
    return {
        "profiles": [_profile_record(p) for p in profiles if isinstance(p.id_, int)],
        "edges": [
            _edge_record(e)
            for e in edges
            if isinstance(e.id_, int) and isinstance(e.name, str)
        ],
    }


def _edges_named(creates: Json) -> bool:
    edges = creates.get("edges") if is_dict(creates) else None
    return is_dict(edges) and bool(edges)


def _unread_usage(objects: ObjectPlan) -> tuple[Finding, ...]:
    return tuple(
        Finding(
            Path((FieldStep(address),)),
            Path(()),
            "usage_not_read",
            "note",
            {"kind": unit.kind},
        )
        for address, unit in objects.units.items()
        if unit.end is None and not OBJECT_KINDS[unit.kind].usage
    )


async def plan_enterprise_save(  # noqa: PLR0913 (a public operation: each argument is an option of the plan)
    client: VcoClientProtocol,
    enterprise_id: int | None,
    *,
    objects: Json | None = None,
    creates: Json | None = None,
    configurations: Mapping[ModuleTarget, Mapping[str, Json]] = _NO_CONFIGURATIONS,
    before: Json | None = None,
    in_use: Literal["refuse", "warn"] = "refuse",
) -> SavePlan:
    """Read what the documents touch, then plan their objects, records and modules."""
    reads = [
        await read_configuration(client, target, documents)
        for target, documents in configurations.items()
    ]
    facts = _joined([read.facts for read in reads])
    registry = await _names(
        client,
        enterprise_id,
        reads,
        licenses=creates is not None and _edges_named(creates),
    )
    ctx = Context(names=registry, route_services=facts)
    if objects is None:
        object_plan = ObjectPlan(MappingProxyType({}), ())
    else:
        rows = await read_objects(client, enterprise_id, OBJECT_KINDS)
        object_plan = plan_objects(stored_objects(rows), objects, ctx, before=before)
    create_plan = (
        None
        if creates is None
        else plan_creates(await _records(client, enterprise_id), creates, ctx)
    )
    parts = tuple(
        ConfigurationPart(
            read.kind,
            read.configuration_id,
            read.units,
            documents,
            profile=read.profile,
            stored_roles=read.stored_roles,
            name=read.name,
        )
        for read, documents in zip(reads, configurations.values(), strict=True)
    )
    while True:
        plan = plan_save(
            parts,
            object_plan,
            facts,
            ctx,
            in_use=in_use,
            enterprise_id=enterprise_id,
            creates=create_plan,
        )
        if not reads or not await reads[0].load_lacking(plan.findings):
            break
    plan = replace(plan, findings=(*plan.findings, *_unread_usage(object_plan)))
    return SavePlan(
        plan,
        parts,
        object_plan,
        create_plan,
        mint(object_plan, create_plan),
        enterprise_id,
    )
