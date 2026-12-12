"""The resolvers a plan reads, how they load, and the facts they give."""

from typing import Final

from pyvelo.client.hub_reads import (
    HubServiceTable,
    hub_service_facts,
    hub_services_by_id,
)
from pyvelo.client.plan_send import ModuleTarget
from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.core.identity import (
    AddressGroupIdentity,
    ApplicationIdentity,
    HubIdentity,
    IdpsIdentity,
    MaliciousIpFilteringIdentity,
    NetworkServiceIdentity,
    SecurityServiceGroupIdentity,
    SegmentIdentity,
    ServiceGroupIdentity,
    UrlCategoryFilteringIdentity,
    UrlReputationFilteringIdentity,
)
from pyvelo.engine.facts import (
    ClusterFact,
    EdgeFact,
    Facts,
    SegmentFact,
    ServiceFact,
)
from pyvelo.engine.objects import OBJECT_KINDS
from pyvelo.engine.requires import StoredRows
from pyvelo.resolvers.address_group import AddressGroupResolver
from pyvelo.resolvers.application import ApplicationResolver
from pyvelo.resolvers.base import ResolverContext, ResolverRegistry
from pyvelo.resolvers.hub import HubResolver
from pyvelo.resolvers.network_service import NetworkServiceResolver
from pyvelo.resolvers.object_group import ObjectGroupResolver
from pyvelo.resolvers.security_object import (
    IdpsResolver,
    MaliciousIpFilteringResolver,
    SecurityServiceGroupResolver,
    UrlCategoryFilteringResolver,
    UrlReputationFilteringResolver,
)
from pyvelo.resolvers.segment import SegmentResolver
from pyvelo.resolvers.service_group import ServiceGroupResolver

IDENTITIES: Final[tuple[type, ...]] = (
    SegmentIdentity,
    AddressGroupIdentity,
    ServiceGroupIdentity,
    SecurityServiceGroupIdentity,
    IdpsIdentity,
    UrlCategoryFilteringIdentity,
    UrlReputationFilteringIdentity,
    MaliciousIpFilteringIdentity,
    ApplicationIdentity,
    HubIdentity,
    NetworkServiceIdentity,
)

PRELOADED: Final[tuple[type, ...]] = (
    SegmentIdentity,
    HubIdentity,
    NetworkServiceIdentity,
)


def identity_named(text: object) -> type | None:
    """The resolver identity class called *text*, or ``None``."""
    return next((cls for cls in IDENTITIES if cls.__name__ == text), None)


def registry_for(
    client: VcoClientProtocol, target: ModuleTarget, configuration_id: int | None
) -> ResolverRegistry:
    """A registry of every planning resolver, scoped to the target."""
    registry = ResolverRegistry()
    registry.register(SegmentResolver(client))
    registry.register(AddressGroupResolver(client))
    registry.register(ServiceGroupResolver(client))
    registry.register(SecurityServiceGroupResolver(client))
    registry.register(IdpsResolver(client))
    registry.register(UrlCategoryFilteringResolver(client))
    registry.register(UrlReputationFilteringResolver(client))
    registry.register(MaliciousIpFilteringResolver(client))
    registry.register(ApplicationResolver(client))
    registry.register(HubResolver(client))
    registry.register(NetworkServiceResolver(client))
    registry.set_context(
        ResolverContext(
            enterprise_id=target.enterprise_id,
            edge_id=target.edge_id,
            configuration_id=configuration_id,
        )
    )
    return registry


async def load_identity(registry: ResolverRegistry, identity: type) -> None:
    """Load the resolver of *identity*."""
    context = registry.current_context
    resolver = registry.resolver_for(identity)
    if context is None or resolver is None:
        raise LookupError(f"no {identity.__name__} resolver to load")
    await resolver.load(context)


def seed_object_groups(registry: ResolverRegistry, rows: StoredRows) -> None:
    """Load each unloaded object group resolver whose listing *rows* already hold."""
    listed = {
        OBJECT_KINDS[kind].type_text: held
        for kind, held in rows.items()
        if OBJECT_KINDS[kind].family == "object_group"
    }
    for identity in IDENTITIES:
        resolver = registry.resolver_for(identity)
        if (
            isinstance(resolver, ObjectGroupResolver)
            and not resolver.loaded
            and (held := listed.get(resolver.type_text)) is not None
        ):
            resolver.seed(held)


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
