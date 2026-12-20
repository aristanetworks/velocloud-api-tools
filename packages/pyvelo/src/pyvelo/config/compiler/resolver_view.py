"""Synchronous typed lookups over the identities in one reading."""

from dataclasses import dataclass, field
from uuid import UUID, uuid4

from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.config.compiler.coverage import Coverage, Population
from pyvelo.config.compiler.keys import Tenant
from pyvelo.core.identity import (
    AddressGroupIdentity,
    AddressGroupName,
    EdgeIdentity,
    EdgeName,
    IdentityKey,
    ProfileIdentity,
    ProfileName,
    SegmentIdentity,
    SegmentName,
    ServiceGroupIdentity,
    ServiceGroupName,
    resolution_error,
)
from pyvelo.core.json import Json, whole
from pyvelo.resolvers import (
    AddressGroupResolver,
    BaseResolver,
    EdgeResolver,
    ProfileResolver,
    SegmentResolver,
    ServiceGroupResolver,
)


@dataclass(frozen=True, slots=True)
class Listing:
    """A native population with the limits of its enumeration."""

    coverage: Coverage
    rows: tuple[dict[str, Json], ...] = field(repr=False)


@dataclass(frozen=True, slots=True)
class Inventory:
    """Listing envelopes for a single tenant."""

    tenant: Tenant
    listings: tuple[Listing, ...] = field(repr=False)

    revision: UUID = field(default_factory=uuid4, init=False)

    def rows(self, population: Population) -> tuple[dict[str, Json], ...]:
        """The observed rows, including positive evidence from a partial read."""
        return tuple(
            row
            for item in self.listings
            if item.coverage.need.population == population
            for row in item.rows
        )


type Identity = (
    ProfileIdentity
    | EdgeIdentity
    | SegmentIdentity
    | AddressGroupIdentity
    | ServiceGroupIdentity
)


@dataclass(frozen=True, slots=True)
class Lookup[I: Identity]:
    """A resolver restricted to exact, local lookups."""

    _resolver: BaseResolver[I]

    def lookup_key(self, key: IdentityKey[I]) -> I:
        """Refuse case-folded acquisitions."""
        identity = self._resolver.lookup_key(key)
        if (
            isinstance(
                key,
                (
                    ProfileName,
                    EdgeName,
                    SegmentName,
                    AddressGroupName,
                    ServiceGroupName,
                ),
            )
            and key.value != identity.name
        ):
            raise resolution_error(self._resolver.identity_type, key.value, ())
        return identity

    def identities(self) -> tuple[I, ...]:
        """The identities registered in listing order."""
        return tuple(self._resolver.identities())


@dataclass(frozen=True, slots=True)
class ResolverView:
    """Identity namespaces loaded from one inventory."""

    tenant: Tenant
    inventory_revision: UUID
    profiles: Lookup[ProfileIdentity]
    edges: Lookup[EdgeIdentity]
    segments: Lookup[SegmentIdentity]
    address_groups: Lookup[AddressGroupIdentity]
    service_groups: Lookup[ServiceGroupIdentity]


def check_tenant(tenant: Tenant, row: dict[str, Json]) -> None:
    """Reject conflicting numeric or logical tenant evidence."""
    logical = row.get("enterpriseLogicalId")
    if whole(row.get("enterpriseId", tenant.enterprise_id)) != tenant.enterprise_id or (
        logical is not None
        and (not isinstance(logical, str) or UUID(logical) != tenant.logical_id)
    ):
        raise ValueError("Wrong listing tenant")


def resolver_view(
    tenant: Tenant, inventory: Inventory, client: VcoClientProtocol
) -> ResolverView:
    """Validate scoped listings before exposing any lookup."""
    if inventory.tenant != tenant:
        raise ValueError("Wrong inventory tenant")
    for listing in inventory.listings:
        if listing.coverage.need.tenant != tenant or listing.coverage.duplicates:
            raise ValueError("Invalid listing coverage")
        for row in listing.rows:
            check_tenant(tenant, row)
    profiles = ProfileResolver(client).unloaded()
    edges = EdgeResolver(client).unloaded()
    segments = SegmentResolver(client).unloaded()
    addresses = AddressGroupResolver(client).unloaded()
    services = ServiceGroupResolver(client).unloaded()
    profiles.seed(inventory.rows("profiles"))
    edges.seed(inventory.rows("edges"))
    segments.seed(inventory.rows("segments"))
    addresses.seed(inventory.rows("address_groups"))
    services.seed(inventory.rows("service_groups"))
    return ResolverView(
        tenant,
        inventory.revision,
        Lookup(profiles),
        Lookup(edges),
        Lookup(segments),
        Lookup(addresses),
        Lookup(services),
    )
