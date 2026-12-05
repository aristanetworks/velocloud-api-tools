"""An enterprise's objects, records and configurations read, and their save planned."""

import uuid
from collections.abc import Mapping, Sequence
from dataclasses import fields, replace
from types import MappingProxyType
from typing import Final, Literal, cast

from pydantic import MISSING

from pyvelo.client.engine_save import (
    ConfigurationRead,
    read_configuration,
    secret_run,
)
from pyvelo.client.enums.edge import GetEnterpriseEdgeListWith
from pyvelo.client.enums.profiles import GetConfigurationWith
from pyvelo.client.object_reads import read_objects
from pyvelo.client.plan_send import ModuleTarget, SavePlan
from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.client.schemas.configuration import (
    Configuration,
    EnterpriseConfiguration,
    EnterpriseConfigurationProfile,
    GetConfiguration,
)
from pyvelo.client.schemas.edge import Site
from pyvelo.client.schemas.enterprise import (
    GetEnterpriseEdgeList,
    GetEnterpriseEdgeListItem,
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
from pyvelo.engine.facts import Facts
from pyvelo.engine.findings import Finding
from pyvelo.engine.json import Json, is_dict
from pyvelo.engine.minted import mint
from pyvelo.engine.objects import OBJECT_KINDS, ObjectPlan, plan_objects, stored_objects
from pyvelo.engine.paths import FieldStep, Path
from pyvelo.engine.records import Context
from pyvelo.engine.save import ConfigurationPart, plan_save
from pyvelo.engine.secrets import SecretProvider
from pyvelo.engine.segments import segment_numbers

_PRELOADED: Final = (SegmentIdentity, NetworkServiceIdentity)
_NO_CONFIGURATIONS: Final[Mapping[ModuleTarget, Mapping[str, Json]]] = MappingProxyType(
    {}
)


def _enterprise(enterprise_id: int | None) -> int | MISSING:
    return MISSING if enterprise_id is None else enterprise_id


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
    record["license"] = _text(licenses[0].sku) if licenses else None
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


async def _device_settings(
    client: VcoClientProtocol, enterprise_id: int | None, config_id: int
) -> Json:
    rows = await client.get_configuration_rows(
        GetConfiguration(
            id_=config_id,
            enterprise_id=_enterprise(enterprise_id),
            with_=[GetConfigurationWith.MODULES],
        )
    )
    for row in rows:
        if row.get("name") == "deviceSettings":
            return row.get("data")
    return None


def _models(data: Json) -> frozenset[str]:
    models = data.get("models") if is_dict(data) else None
    return frozenset(str(key) for key in models) if is_dict(models) else frozenset()


async def _edge_profiles(
    client: VcoClientProtocol, enterprise_id: int | None, records: Json, creates: Json
) -> dict[str, tuple[int, Json]]:
    edges = creates.get("edges") if is_dict(creates) else None
    named = {
        profile
        for edge in (edges.values() if is_dict(edges) else ())
        if is_dict(edge) and isinstance(profile := edge.get("profile"), str)
    }
    held = records.get("profiles") if is_dict(records) else None
    found: dict[str, tuple[int, Json]] = {}
    for row in held if isinstance(held, list) else ():
        name = row.get("name") if is_dict(row) else None
        config_id = row.get("id") if is_dict(row) else None
        if isinstance(name, str) and name in named and isinstance(config_id, int):
            found[name] = (
                config_id,
                await _device_settings(client, enterprise_id, config_id),
            )
    return found


async def _plan_creates(
    client: VcoClientProtocol,
    enterprise_id: int | None,
    creates: Json,
    ctx: Context,
) -> tuple[CreatePlan, dict[int, frozenset[int]]]:
    records = await _records(client, enterprise_id)
    profiles = await _edge_profiles(client, enterprise_id, records, creates)
    models = {name: _models(data) for name, (_, data) in profiles.items()}
    segments = {
        config_id: segment_numbers(data) for config_id, data in profiles.values()
    }
    return plan_creates(records, creates, ctx, models=models), segments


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
    secrets: SecretProvider | None = None,
) -> SavePlan:
    """Read what the documents touch, then plan their objects, records and modules."""
    run = None if secrets is None else secret_run(client, enterprise_id, secrets)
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
    ctx = Context(names=registry, route_services=facts, secrets=run)
    stored = (
        None
        if objects is None
        else stored_objects(await read_objects(client, enterprise_id, OBJECT_KINDS))
    )
    create_plan = None
    if creates is not None:
        create_plan, held = await _plan_creates(client, enterprise_id, creates, ctx)
        saved = {target.profile_id for target in configurations}
        outside = {k: v for k, v in held.items() if k not in saved}
        facts = replace(facts, profile_segments={**outside, **facts.profile_segments})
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
        object_plan = (
            ObjectPlan(MappingProxyType({}), ())
            if objects is None
            else plan_objects(stored, objects, ctx, before=before)
        )
        plan = plan_save(
            parts,
            object_plan,
            facts,
            ctx,
            in_use=in_use,
            enterprise_id=enterprise_id,
            creates=create_plan,
        )
        lacking = bool(reads) and await reads[0].load_lacking(plan.findings)
        if not lacking and not (run is not None and await run.resolve()):
            break
    plan = replace(plan, findings=(*plan.findings, *_unread_usage(object_plan)))
    return SavePlan(
        plan,
        parts,
        object_plan,
        create_plan,
        mint(object_plan, create_plan),
        enterprise_id,
        tuple(configurations),
        run,
    )
