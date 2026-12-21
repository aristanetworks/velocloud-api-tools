"""What a reading can establish about a population."""

from dataclasses import dataclass
from datetime import datetime
from typing import Literal

from pyvelo.client.enums.enterprise import EnterpriseServiceType
from pyvelo.config.compiler.keys import Slot, Subject, Tenant
from pyvelo.core.identity import EdgeId, ProfileId

type Population = Literal[
    "profiles",
    "edges",
    "segments",
    "address_groups",
    "service_groups",
    "services",
    "modules",
    "stacks",
]
type Parent = ProfileId | EdgeId | EnterpriseServiceType | None
type Attribute = Literal[
    "identity", "assignment", "family", "modules", "refs", "entries", "configurations"
]
type Family = Literal["firewall", "qos", "services", "lan", "unknown"]
type Purpose = Literal["inventory", "uses", "projection"]


@dataclass(frozen=True, slots=True)
class ReadScope:
    """A complete address-group listing, with the selected assignment closures."""

    profiles: frozenset[ProfileId] = frozenset()

    def needs(self, need: "Need") -> bool:
        """Include the shared inventory for policy and association checks."""
        return bool(self.profiles) or need.population == "address_groups"


@dataclass(frozen=True, slots=True)
class Membership:
    """A population predicate including members that have yet to appear."""

    tenant: Tenant
    population: Population
    parent: Parent = None


@dataclass(frozen=True, slots=True)
class Unit:
    """A physical module of a specific configuration."""

    tenant: Tenant
    configuration_id: int
    module_id: int


@dataclass(frozen=True, slots=True)
class Range:
    """The part of a population read for a relation."""

    population: Membership
    family: Family


type Scope = Unit | Subject | Membership | Slot | Range


@dataclass(frozen=True, slots=True)
class Need:
    """Evidence required for one decision."""

    tenant: Tenant
    population: Population
    parent: Parent = None
    names: frozenset[str] | None = None
    fields: frozenset[Attribute] = frozenset({"identity"})
    families: frozenset[Family] = frozenset()
    purpose: Purpose = "inventory"

    @property
    def membership(self) -> Membership:
        """A change here invalidates even a filtered answer."""
        return Membership(self.tenant, self.population, self.parent)


@dataclass(frozen=True, slots=True)
class Coverage:
    """The actual query, interval and limitations of a response."""

    need: Need
    start: datetime
    end: datetime
    revision: str
    privilege: Literal["full", "partial", "unknown"]
    exhausted: bool
    failed: bool = False
    duplicates: bool = False
    invalidators: frozenset[Scope] = frozenset()


def covers(read: Coverage, need: Need) -> bool:
    """Only a complete, at least as broad response can establish absence."""
    actual = read.need
    if (
        not read.exhausted
        or read.failed
        or read.duplicates
        or read.privilege != "full"
        or not read.revision
        or read.end < read.start
        or "unknown" in actual.families
    ):
        return False
    return (
        actual.membership == need.membership
        and actual.purpose == need.purpose
        and (
            actual.names is None
            or (need.names is not None and need.names <= actual.names)
        )
        and actual.fields >= need.fields
        and actual.families >= need.families
    )


def invalidate(
    items: tuple[Coverage, ...], writes: frozenset[Scope]
) -> tuple[Coverage, ...]:
    """Remove certificates affected by changed populations or their inputs."""
    return tuple(
        item
        for item in items
        if item.need.membership not in writes
        and item.invalidators.isdisjoint(writes)
        and all(
            Range(item.need.membership, family) not in writes
            for family in item.need.families
        )
    )
