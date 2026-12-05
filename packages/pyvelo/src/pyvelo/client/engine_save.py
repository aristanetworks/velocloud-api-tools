"""Save one module of an edge or profile from a document, through the new engine."""

import contextlib
import copy
from collections.abc import AsyncGenerator, Awaitable, Callable, Iterable, Mapping
from dataclasses import dataclass, field, replace
from typing import Final, Literal, cast, final

from pydantic import MISSING

from pyvelo.client.enums.profiles import GetConfigurationWith
from pyvelo.client.exceptions import VcoOperationError
from pyvelo.client.hub_reads import (
    BACKHAUL_REF,
    HubServices,
    HubServiceTable,
    read_services,
)
from pyvelo.client.models.configuration import (
    ControlPlaneData,
    DeviceSettingsData,
    FirewallData,
    QosData,
    WanData,
)
from pyvelo.client.models.enterprise.service_data import EdgeRoles
from pyvelo.client.operations.edge import stack_with_levels
from pyvelo.client.plan_send import (
    ConfigurationPlan,
    ModuleTarget,
    SaveResult,
    send_plan,
)
from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.client.schemas.configuration import (
    AnyStoredModule,
    EdgeConfiguration,
    EnterpriseConfigurationProfile,
    GetConfiguration,
)
from pyvelo.client.schemas.edge import GetEdge, GetEdgeConfigurationStack
from pyvelo.client.schemas.enterprise import EdgeHubService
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
from pyvelo.engine.configuration import (
    ALWAYS_SEND_REFS,
    Unit,
    edge_profile,
    plan_configuration,
)
from pyvelo.engine.contracts import RowIds, RowPlan, plan_row
from pyvelo.engine.derive import RowKey
from pyvelo.engine.diff import Edit
from pyvelo.engine.draft import Draft, UnitKey, edit
from pyvelo.engine.facts import (
    ClusterFact,
    EdgeFact,
    Facts,
    HubServiceFact,
    SegmentFact,
    ServiceFact,
)
from pyvelo.engine.findings import Finding, refusals
from pyvelo.engine.json import ABSENT, Absent, Json, Value, is_dict, is_list, whole
from pyvelo.engine.owned import Owns
from pyvelo.engine.places import Layer, Scope
from pyvelo.engine.records import Context, DocumentError
from pyvelo.engine.repairs import Repair
from pyvelo.engine.roles import HubKind, Role, RoleKey, role_places
from pyvelo.engine.schema import MODULE_ROOTS, BaseModel, schema_of
from pyvelo.engine.secrets import DecryptRefused, SecretProvider, SecretRun
from pyvelo.engine.segments import segment_numbers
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
class SlicePlan:
    """A planned save of a document: the row plan and the module it is read against."""

    row: RowPlan
    module: AnyStoredModule = field(repr=False)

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


async def _checked_rows(
    basis: _Basis,
    row: RowPlan,
    again: Callable[[], Awaitable[RowPlan]],
) -> RowPlan:
    planned = row.rows
    if not (planned.added or planned.removed):
        return row
    if _wants_services(row) and not basis.registry.identities(NetworkServiceIdentity):
        await _load(basis.registry, NetworkServiceIdentity)
        row = await again()
    refused = refusals(row.findings)
    if refused:
        raise _error_of(refused[0], row.payload)
    return row


async def plan_module_document(  # noqa: PLR0913 (a public operation: each argument is an option of the plan)
    client: VcoClientProtocol,
    target: ModuleTarget,
    module: str,
    document: Json,
    *,
    before: Json | None = None,
    resets: Owns = (),
    enforce: bool = True,
    secrets: SecretProvider | None = None,
) -> SlicePlan:
    """Read, plan the document against what is stored and plan the module write."""
    run = None if secrets is None else secret_run(client, target.enterprise_id, secrets)
    own, profile = await _read(client, target)
    stored = _module(own, module)
    if stored is None:
        raise LookupError(f"the configuration has no {module} module to write")
    edge = target.edge_id is not None
    inherited = _module(profile, module) if edge else None
    held: Value = ABSENT if inherited is None else cast("Json", inherited.raw_data)
    if edge and module == "deviceSettings":
        held = edge_profile(module, held, await _model(client, target))
    registry = _registry(client, target, own)
    layer = "edge" if edge else "profile"
    basis = await _basis(registry, stored, profile)
    ctx = Context(
        scope=Scope(layer, module),
        profile=held,
        names=registry,
        route_services=basis.facts(),
        secrets=run,
    )
    how = (resets, enforce)
    row = await _row(basis, module, document, ctx, before, how=how)
    while run is not None and await run.resolve():
        row = await _row(basis, module, document, ctx, before, how=how)
    row = await _checked_rows(
        basis, row, lambda: _row(basis, module, document, ctx, before, how=how)
    )
    return SlicePlan(row, stored)


async def save_module_document(  # noqa: PLR0913 (a public operation: each argument is an option of the save)
    client: VcoClientProtocol,
    target: ModuleTarget,
    module: str,
    document: Json,
    *,
    before: Json | None = None,
    resets: Owns = (),
    enforce: bool = True,
) -> SaveResult:
    """Plan the document as its configuration's save and send it."""

    async def plan() -> ConfigurationPlan:
        return await plan_configuration_document(
            client,
            target,
            {module: document},
            before=None if before is None else {module: before},
            resets={module: resets},
            enforce=enforce,
        )

    return await send_plan(client, target, await plan(), replan=plan)


def _raw(stored: AnyStoredModule) -> Json | None:
    return None if stored.raw_data is MISSING else cast("Json", stored.raw_data)


def _unit(stored: AnyStoredModule) -> Unit:
    version = stored.version if isinstance(stored.version, str) else None
    return Unit(
        stored.name,
        None if stored.is_new else stored.id_,
        version,
        _raw(stored),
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


def _settings_row(  # noqa: PLR0913 (the document, what it is read against, how it is read)
    unit: Unit | None,
    document: Json | None,
    ctx: Context,
    before: Json | None,
    facts: Facts,
    *,
    how: tuple[Owns, bool] = ((), True),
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
            resets=how[0],
            enforce=how[1],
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
        held[number] = segment_numbers(cast("Json", settings.raw_data))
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
class Loaded:
    """One read of a configuration: its units, its profile's, and what a plan needs."""

    target: ModuleTarget
    configuration_id: int
    units: Mapping[str, Unit]
    profile_units: Mapping[str, Unit] | None
    facts: Facts
    names: ResolverRegistry
    roles: Mapping[RoleKey, Json] | None
    settings: tuple[Json, RowPlan | None] | None = None
    name: str | None = None


async def load_configuration(client: VcoClientProtocol, target: ModuleTarget) -> Loaded:
    """Read the configuration, its profile's units and the facts a plan reads."""
    own, profile = await _read(client, target)
    edge = target.edge_id is not None
    registry, facts = await _planning_names(client, target, own, profile)
    units = _units(own)
    configuration_id = whole(own.id_)
    if configuration_id is None:
        raise LookupError("the configuration read has no ID to plan its save against")
    inherited = _units(profile) if edge else None
    owner = whole(profile.id_) if edge else configuration_id
    model = await _model(client, target) if edge else None
    facts = replace(
        facts,
        models={} if model is None else {configuration_id: model},
        edge_profiles={configuration_id: owner} if edge and owner is not None else {},
    )
    found = Loaded(
        target, configuration_id, units, inherited, facts, registry, None, name=own.name
    )
    return found if edge else await _with_roles(client, found)


async def _with_roles(client: VcoClientProtocol, loaded: Loaded) -> Loaded:
    edge = loaded.target.edge_id is not None
    owner = loaded.facts.edge_profiles.get(loaded.configuration_id)
    owner = owner if edge else loaded.configuration_id
    held = loaded.profile_units if edge else loaded.units
    lists = None if held is None else held.get("deviceSettings")
    if owner is None or lists is None:
        return replace(loaded, roles={})
    services = await read_services(
        client, loaded.target.enterprise_id, qos_usage=not edge
    )
    served = _served(services, owner, lists.id, loaded.facts)
    facts = replace(loaded.facts, hub_users=served.users)
    return replace(loaded, facts=facts, roles=served.roles)


def _planned_units(loaded: Loaded, documents: Mapping[str, Json]) -> dict[str, Unit]:
    units = dict(loaded.units)
    for name in documents:
        if name not in units and name in MODULE_ROOTS:
            units[name] = Unit(name, None, None, {}, {})
    return units


def _profile_raw(loaded: Loaded) -> dict[str, Json] | None:
    held = loaded.profile_units
    return None if held is None else {name: unit.raw for name, unit in held.items()}


def _settings_key(
    documents: Mapping[str, Json],
    before: Mapping[str, Json] | None,
    resets: Mapping[str, Owns] | None,
    *,
    enforce: bool,
) -> Json:
    return [
        documents.get("deviceSettings"),
        (before or {}).get("deviceSettings"),
        [str(r) for r in (resets or {}).get("deviceSettings", ())],
        enforce,
    ]


def _settings_read(  # noqa: PLR0913 (the documents and how they are read)
    loaded: Loaded,
    units: Mapping[str, Unit],
    documents: Mapping[str, Json],
    before: Mapping[str, Json] | None,
    resets: Mapping[str, Owns] | None,
    *,
    enforce: bool,
) -> RowPlan | None:
    key = _settings_key(documents, before, resets, enforce=enforce)
    if loaded.settings is not None and loaded.settings[0] == key:
        return loaded.settings[1]
    edge = loaded.target.edge_id is not None
    scoped = Context(
        scope=Scope("edge" if edge else "profile", "deviceSettings"),
        profile=edge_profile(
            "deviceSettings",
            (_profile_raw(loaded) or {}).get("deviceSettings", ABSENT),
            loaded.facts.models.get(loaded.configuration_id),
        ),
        names=loaded.names,
        route_services=loaded.facts,
    )
    return _settings_row(
        units.get("deviceSettings"),
        documents.get("deviceSettings"),
        scoped,
        (before or {}).get("deviceSettings"),
        loaded.facts,
        how=((resets or {}).get("deviceSettings", ()), enforce),
    )


async def with_documents(  # noqa: PLR0913 (the documents and how they are read)
    client: VcoClientProtocol,
    loaded: Loaded,
    documents: Mapping[str, Json],
    *,
    before: Mapping[str, Json] | None = None,
    resets: Mapping[str, Owns] | None = None,
    enforce: bool = True,
) -> Loaded:
    """*loaded* with the facts *documents* need read: the profiles of hubs they add."""
    units = _planned_units(loaded, documents)
    row = _settings_read(loaded, units, documents, before, resets, enforce=enforce)
    loaded = replace(
        loaded,
        settings=(_settings_key(documents, before, resets, enforce=enforce), row),
    )
    if loaded.roles is None and "QOS" in documents:
        loaded = await _with_roles(client, loaded)
    added = _hubs_added(units.get("deviceSettings"), row, loaded.configuration_id)
    facts = loaded.facts
    unread = frozenset(
        hub
        for hub in added
        if (fact := facts.edges.get(hub)) is not None and fact.profile is None
    )
    if not unread:
        return loaded
    edges, held = await _profile_segments(client, loaded.target, facts, unread)
    facts = replace(
        facts, edges=edges, profile_segments={**facts.profile_segments, **held}
    )
    return replace(loaded, facts=facts)


def plan_loaded(  # noqa: PLR0913 (a public operation: each argument is an option of the plan)
    loaded: Loaded,
    documents: Mapping[str, Json],
    *,
    before: Mapping[str, Json] | None = None,
    in_use: Literal["refuse", "warn"] = "refuse",
    resets: Mapping[str, Owns] | None = None,
    enforce: bool = True,
    secrets: SecretRun | None = None,
) -> ConfigurationPlan:
    """Plan every module's document in rounds, from what *loaded* read; no read."""
    edge = loaded.target.edge_id is not None
    units = _planned_units(loaded, documents)
    row = _settings_read(loaded, units, documents, before, resets, enforce=enforce)
    roles = loaded.roles is not None and (not edge or "QOS" in documents)
    facts = loaded.facts if roles else replace(loaded.facts, hub_users={})
    plan = plan_configuration(
        "edge" if edge else "profile",
        loaded.configuration_id,
        units,
        documents,
        facts,
        Context(names=loaded.names, route_services=facts, secrets=secrets),
        profile=_profile_raw(loaded),
        before=before,
        stored_roles=(loaded.roles or {}) if roles else {},
        in_use=in_use,
        enterprise_id=loaded.target.enterprise_id,
        reads={}
        if secrets is not None or row is None or row.read is None
        else {"deviceSettings": row.read},
        resets=resets,
        enforce=enforce,
    )
    return ConfigurationPlan(plan, units, loaded.configuration_id, secrets)


def _names_held(registry: ResolverRegistry) -> set[type]:
    return {
        identity
        for identity in IDENTITIES
        if (found := registry.resolver_for(identity)) is not None and found.loaded
    } | set(_PRELOADED)


async def names_for(loaded: Loaded, planned: ConfigurationPlan) -> bool:
    """Load each name list a refusal of *planned* lacks; whether one was loaded."""
    held = _names_held(loaded.names)
    found = [
        await _loaded_for(loaded.names, held, f.rule, f.data)
        for f in refusals(planned.plan.findings)
    ]
    return any(found)


def secret_run(
    client: VcoClientProtocol,
    enterprise_id: int | MISSING | None,
    provider: SecretProvider,
) -> SecretRun:
    """A run that asks *provider* and decrypts through the enterprise's VCO."""
    held = MISSING if enterprise_id is None else enterprise_id

    async def decrypt(ciphertext: str) -> str:
        try:
            return await client.decode_enterprise_key(held, ciphertext)
        except VcoOperationError:
            raise DecryptRefused from None

    return SecretRun(provider, decrypt)


async def plan_configuration_document(  # noqa: PLR0913 (a public operation: each argument is an option of the plan)
    client: VcoClientProtocol,
    target: ModuleTarget,
    documents: Mapping[str, Json],
    *,
    before: Mapping[str, Json] | None = None,
    in_use: Literal["refuse", "warn"] = "refuse",
    resets: Mapping[str, Owns] | None = None,
    enforce: bool = True,
    secrets: SecretProvider | None = None,
) -> ConfigurationPlan:
    """Read the configuration, then plan every module's document in rounds."""
    run = None if secrets is None else secret_run(client, target.enterprise_id, secrets)
    loaded = await with_documents(
        client,
        await load_configuration(client, target),
        documents,
        before=before,
        resets=resets,
        enforce=enforce,
    )
    while True:
        planned = plan_loaded(
            loaded,
            documents,
            before=before,
            in_use=in_use,
            resets=resets,
            enforce=enforce,
            secrets=run,
        )
        if await names_for(loaded, planned) or (
            run is not None and await run.resolve()
        ):
            continue
        return planned


@dataclass(frozen=True, slots=True)
class ConfigurationRead:
    """One configuration as read for a plan of its documents."""

    kind: Layer
    configuration_id: int
    name: str | None
    units: Mapping[str, Unit]
    profile: Mapping[str, Json] | None
    stored_roles: Mapping[RoleKey, Json]
    facts: Facts
    registry: ResolverRegistry

    async def load_lacking(self, findings: Iterable[Finding]) -> bool:
        """Load each identity a ``names`` refusal lacks; whether one was loaded."""
        held = _names_held(self.registry)
        lacking = [
            await _loaded_for(self.registry, held, f.rule, f.data)
            for f in refusals(findings)
        ]
        return any(lacking)


async def read_configuration(  # noqa: PLR0913 (the target, its documents, how they are read)
    client: VcoClientProtocol,
    target: ModuleTarget,
    documents: Mapping[str, Json],
    *,
    before: Mapping[str, Json] | None = None,
    resets: Mapping[str, Owns] | None = None,
    enforce: bool = True,
) -> ConfigurationRead:
    """Read the configuration and every fact a plan of *documents* needs."""
    loaded = await with_documents(
        client,
        await load_configuration(client, target),
        documents,
        before=before,
        resets=resets,
        enforce=enforce,
    )
    edge = target.edge_id is not None
    roles = loaded.roles is not None and (not edge or "QOS" in documents)
    return ConfigurationRead(
        "edge" if edge else "profile",
        loaded.configuration_id,
        loaded.name,
        _planned_units(loaded, documents),
        _profile_raw(loaded),
        (loaded.roles or {}) if roles else {},
        loaded.facts if roles else replace(loaded.facts, hub_users={}),
        loaded.names,
    )


def _raw_of(units: Mapping[str, Unit], module: str) -> Json | None:
    unit = units.get(module)
    return None if unit is None else unit.raw


@final
class ProfileModules:
    """The modules of an edge's profile in its draft: read-only."""

    __slots__ = ("_draft", "_units")

    def __init__(self, units: Mapping[str, Unit], draft: Draft) -> None:
        """Hold the profile read for the draft."""
        self._units: Mapping[str, Unit] = units
        self._draft: Draft = draft

    def _view[M: BaseModel](self, module: str, cls: type[M]) -> M:
        self._draft.ensure_open()
        raw = _raw_of(self._units, module)
        if raw is None:
            raise LookupError(f"the profile has no {module} module")
        return profile_view(cls, raw, self._draft.ensure_open)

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


class ConfigurationDraft:
    """A draft over one configuration's modules, each registered when first used."""

    __slots__: tuple[str, ...] = (
        "_ctx",
        "_held",
        "_model",
        "_nodes",
        "_own",
        "draft",
        "profile",
    )

    def __init__(
        self,
        draft: Draft,
        own: Mapping[str, Unit],
        profile: Mapping[str, Unit] | None,
        ctx: Context,
        model: str | None = None,
    ) -> None:
        """Hold the units; *profile* and *model* are given on an edge."""
        self.draft: Draft = draft
        self._own: Mapping[str, Unit] = own
        self._held: Mapping[str, Unit] | None = profile
        self._ctx: Context = ctx
        self._model: str | None = model
        self._nodes: dict[str, object] = {}
        self.profile: ProfileModules | None = (
            None if profile is None else ProfileModules(profile, draft)
        )

    def _unit[E: BaseModel, P: BaseModel](
        self, module: str, edge: type[E], profile: type[P]
    ) -> E | P:
        self.draft.ensure_open()
        found = self._nodes.get(module)
        if found is not None:
            return cast("E | P", found)
        raw = _raw_of(self._own, module)
        if raw is None:
            raise LookupError(f"the configuration has no {module} module")
        layer: Layer = "profile" if self._held is None else "edge"
        found = None if self._held is None else _raw_of(self._held, module)
        held = ABSENT if found is None else edge_profile(module, found, self._model)
        ctx = replace(self._ctx, scope=Scope(layer, module), profile=held)
        cls = profile if self._held is None else edge
        given = None if isinstance(held, Absent) else held
        made = self.draft.unit(UnitKey(module, layer), cls, raw, profile=given, ctx=ctx)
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
    loaded = await load_configuration(client, target)
    ctx = Context(names=loaded.names, route_services=loaded.facts)
    model = loaded.facts.models.get(loaded.configuration_id)
    with edit(ctx) as draft:
        yield ConfigurationDraft(draft, loaded.units, loaded.profile_units, ctx, model)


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
) -> SaveResult | None:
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
