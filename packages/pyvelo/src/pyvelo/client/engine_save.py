"""Save one module of an edge or profile from a document, through the new engine."""

from dataclasses import dataclass
from typing import Final, cast

from pydantic import MISSING

from pyvelo.client.enums.profiles import GetConfigurationWith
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
    NetworkServiceIdentity,
    SegmentIdentity,
    ServiceGroupIdentity,
)
from pyvelo.engine.contracts import RowPlan, plan_row
from pyvelo.engine.json import ABSENT, Json, Value
from pyvelo.engine.places import Scope
from pyvelo.engine.records import Context, DocumentError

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


async def _row(
    registry: ResolverRegistry, module: str, raw: Json, document: Json, ctx: Context
) -> RowPlan:
    loaded = {SegmentIdentity}
    await _load(registry, SegmentIdentity)
    while True:
        try:
            return plan_row(module, raw, document, ctx)
        except DocumentError as error:
            identity = _identity_named(error.data.get("identity"))
            if error.rule != "names" or identity is None or identity in loaded:
                raise
            loaded.add(identity)
            await _load(registry, identity)


async def plan_module_document(
    client: VcoClientProtocol, target: ModuleTarget, module: str, document: Json
) -> SlicePlan:
    """Read, plan the document against what is stored and plan the module write."""
    own, profile = await _read(client, target)
    stored = _module(own, module)
    if stored is None:
        raise LookupError(f"the configuration has no {module} module to write")
    raw = cast("Json", stored.raw_data)
    edge = target.edge_id is not None
    inherited = _module(profile, module) if edge else None
    held: Value = ABSENT if inherited is None else cast("Json", inherited.raw_data)
    registry = _registry(client, target, own)
    layer = "edge" if edge else "profile"
    ctx = Context(scope=Scope(layer, module), profile=held, names=registry)
    row = await _row(registry, module, raw, document, ctx)
    plan = plan_module(
        stored,
        data=cast("dict[str, Json]", row.payload),
        level=stored.config_context,
        profile=inherited,
        profile_device_settings=_module(profile, "deviceSettings"),
        resolvers=registry,
    )
    return SlicePlan(row, plan, stored)


async def save_module_document(
    client: VcoClientProtocol, target: ModuleTarget, module: str, document: Json
) -> ModuleWrite[AnyStoredModule]:
    """Plan the document and write the module when it changes; return what is stored."""
    planned = await plan_module_document(client, target, module, document)
    return await client.write_module(
        planned.module, planned.plan, enterprise_id=target.enterprise_id
    )
