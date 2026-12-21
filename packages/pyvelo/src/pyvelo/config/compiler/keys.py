"""Symbolic configuration addresses and their generation-bound counterparts."""

from dataclasses import dataclass
from enum import StrEnum
from typing import Literal
from uuid import UUID

from pyvelo.core.identity import (
    AddressGroupIdentity,
    EdgeIdentity,
    ProfileIdentity,
    SegmentIdentity,
    ServiceGroupIdentity,
)

type ResourceKind = Literal["Profile", "AddressGroup", "Edge"]
type Kind = ResourceKind | Literal["Segment"]
type DocumentKind = ResourceKind | Literal["Target"]
type Symbol = Literal[
    "name",
    "addresses",
    "domains",
    "segments",
    "firewall",
    "outbound",
    "match",
    "family",
    "destination",
    "address_group",
    "action",
    "vlans",
    "address",
    "pool",
    "profile",
    "source",
    "service_group",
    "group_limit",
    "qos",
    "rules",
    "defaults",
    "enabled",
    "associations",
    "ports",
    "models",
    "mode",
    "disabled",
    "subinterfaces",
    "gateway",
    "vlan_ids",
    "tag",
    "stateful",
    "logging",
]


@dataclass(frozen=True, slots=True)
class Tenant:
    """A verified enterprise on one connection."""

    connection_key: str
    enterprise_id: int
    logical_id: UUID

    def __post_init__(self) -> None:
        """Validate the identity coordinates."""
        if (
            not self.connection_key.strip()
            or type(self.enterprise_id) is not int
            or self.enterprise_id < 1
        ):
            raise ValueError("Invalid tenant identity")


@dataclass(frozen=True, slots=True, order=True)
class Key:
    """A workspace alias scoped to its kind."""

    kind: Kind
    alias: str


@dataclass(frozen=True, slots=True)
class Entity:
    """One incarnation of a managed resource."""

    tenant: Tenant
    key: Key
    generation: int

    def __post_init__(self) -> None:
        """Validate the identity coordinates."""
        if type(self.generation) is not int or self.generation < 1:
            raise ValueError("A generation must be a positive integer")


@dataclass(frozen=True, slots=True)
class External:
    """An observed subject without a workspace binding."""

    tenant: Tenant
    resolver_identity: (
        AddressGroupIdentity
        | EdgeIdentity
        | ProfileIdentity
        | SegmentIdentity
        | ServiceGroupIdentity
    )

    @property
    def native_id(self) -> int:
        """Return the storage identity, including the object ID for a segment."""
        identity = self.resolver_identity
        return (
            identity.object_id if isinstance(identity, SegmentIdentity) else identity.id
        )


type Subject = Entity | External


@dataclass(frozen=True, slots=True)
class Field:
    """One declared property."""

    symbol: Symbol


@dataclass(frozen=True, slots=True)
class Member:
    """A stable child key within the preceding collection."""

    key: str


@dataclass(frozen=True, slots=True)
class Variant:
    """The tag of a selected alternative."""

    tag: str


type Path = tuple[Field | Member | Variant, ...]


class Facet(StrEnum):
    """The independent aspects of a semantic path."""

    EXISTS = "exists"
    VALUE = "value"
    SELECTOR = "selector"
    MEMBER = "member"
    ORDER = "order"
    REFERENCE = "reference"


class Layer(StrEnum):
    """Where a bound setting is stored or observed."""

    ENTERPRISE = "enterprise"
    PROFILE = "profile"
    LOCAL = "local"
    EFFECTIVE = "effective"
    GENERATED = "generated"
    DELIVERED = "delivered"


@dataclass(frozen=True, slots=True)
class Address:
    """An unbound claim location."""

    owner: Key
    path: Path
    facet: Facet


@dataclass(frozen=True, slots=True)
class Slot:
    """A setting on an identified subject at a specific layer."""

    owner: Subject
    layer: Layer
    path: Path
    facet: Facet


def bind(address: Address, entity: Entity, layer: Layer) -> Slot:
    """Bind a symbolic address to a matching incarnation."""
    if entity.key != address.owner:
        raise ValueError("Address owner does not match the entity")
    return Slot(entity, layer, address.path, address.facet)


def _token_order(token: Field | Member | Variant) -> tuple[str, str]:
    match token:
        case Field(symbol):
            return "field", symbol
        case Member(key):
            return "member", key
        case Variant(tag):
            return "variant", tag


def slot_order(
    slot: Slot,
) -> tuple[str, str, int, Layer, tuple[tuple[str, str], ...], Facet]:
    """Order slots within one tenant without using mutable display names."""
    owner = slot.owner
    if isinstance(owner, Entity):
        kind, alias, number = owner.key.kind, owner.key.alias, owner.generation
    else:
        kind, alias = type(owner.resolver_identity).__name__, ""
        number = owner.native_id
    return (
        kind,
        alias,
        number,
        slot.layer,
        tuple(map(_token_order, slot.path)),
        slot.facet,
    )
