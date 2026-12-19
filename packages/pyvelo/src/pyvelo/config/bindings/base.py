"""Bindings: reads from VCO JSON into user-model fields.

Binding: reads one slice of a profile's or edge's wire JSON into one user-model field.
Keyed binding: as a binding, with one result per key, or one Unrepresentable that
    holds every key. In a segment registry the keys are segment names and each
    result is that segment's field; in a resource registry the keys are those of the
    dict it reads (the field's value, or a dict within it), and a key the model
    cannot state holds only that key.
Keyed maps binding: reads a field made of several keyed dicts, each by its own keyed
    binding, holding per key in each.
Unrepresentable: wire data in a binding's slice that the user model cannot state;
    the read holds the binding's whole slice, or one key of a keyed binding's, and
    names the item and value.
Read: a binding's result, a user-model value or Unrepresentable.
Per key: a keyed binding's result.
Field read: a field as its binding read it, with the paths under it the read holds.
Source: where a change to a binding's field is written: a module of the resource, the
    edge record (changed only by operations) or an address group's object row.
Built: bindings build user-model values only through helpers.built, so a value the
    model refuses holds the item instead of raising.
Edge guard: a check that holds a whole edge, for what the edge runs that no field of
    the user model can state.
Key sets: items rebuilt whole on write (rules, filter rules, hub entries) have closed
    key sets, so an unknown key is unrepresentable; rows patched in place, open ones.
Names: the names of the edges, address groups, applications and categories that wire
    data refers to by logical ID or ID, each application's own category, and the
    roles of each hub service by its logical ID.
"""

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from functools import cached_property
from typing import Final, Literal, Protocol, Self

from pyvelo.config.snapshot import EdgeWire, Module, Snapshot
from pyvelo.core.json import Json, is_dict
from pyvelo.wire.families import ignored


@dataclass(frozen=True)
class Unrepresentable:
    """Why a slice cannot be read: the wire item and value the model cannot state."""

    reason: str


type Read[T] = T | Unrepresentable
type PerKey[T] = Read[Mapping[str, Read[T]]]


@dataclass(frozen=True)
class FieldRead[T]:
    """A field as its binding read it, and the paths under it held, with why."""

    value: T
    held: Mapping[tuple[str, ...], str]


@dataclass(frozen=True)
class KeyReads[T]:
    """The keys of a per-key result that read, and those held, with why."""

    value: dict[str, T]
    held: Mapping[str, str]


def by_key[T](found: Mapping[str, Read[T]]) -> KeyReads[T]:
    """The keys *found* reads, and those it cannot, with why."""
    return KeyReads(
        {k: v for k, v in found.items() if not isinstance(v, Unrepresentable)},
        {k: v.reason for k, v in found.items() if isinstance(v, Unrepresentable)},
    )


type Operated = Literal["record", "object"]
type Source = Module | Operated

OPERATED: Final[frozenset[Operated]] = frozenset({"record", "object"})


def _refusal(family: str, reason: str, edges: list[str]) -> str:
    plural = "s" if len(edges) > 1 else ""
    return (
        f"the enterprise has {len(edges)} {family} edge{plural}"
        f" ({', '.join(map(repr, edges))}); pyvelo does not manage profiles where"
        f" {family} edges exist: {reason}"
    )


@dataclass(frozen=True)
class Names:
    """Names by logical ID or ID, for wire data that refers to other objects."""

    edges: Mapping[str, str]
    address_groups: Mapping[str, str]
    service_groups: Mapping[str, str]
    applications: Mapping[int, str]
    categories: Mapping[int, str]
    application_categories: Mapping[int, int]
    hub_roles: Mapping[str, Mapping[str, Json]]
    edge_families: Mapping[str, str]

    @classmethod
    def of(cls, snapshot: Snapshot) -> Self:
        """The names *snapshot* holds."""
        return cls(
            edges=snapshot.edge_names,
            address_groups=snapshot.address_group_names,
            service_groups=snapshot.service_group_names,
            applications=snapshot.applications,
            categories=snapshot.categories,
            application_categories=snapshot.application_categories,
            hub_roles={
                str(row["logicalId"]): roles
                for row in snapshot.services
                if row.get("type") == "edgeHub"
                and is_dict(data := row.get("data"))
                and is_dict(roles := data.get("roles"))
            },
            edge_families=snapshot.edge_families,
        )

    @cached_property
    def ignored_family_edges(self) -> str | None:
        """Why no profile can be read: the enterprise has edges of an ignored family."""
        by_family: dict[tuple[str, str], list[str]] = {}
        for edge, family in sorted(self.edge_families.items()):
            if (reason := ignored(family)) is not None:
                by_family.setdefault((family, reason), []).append(edge)
        found = [_refusal(f, r, edges) for (f, r), edges in sorted(by_family.items())]
        return "; ".join(found) or None


type EdgeGuard = Callable[[EdgeWire], Unrepresentable | None]


@dataclass(frozen=True)
class Binding[W, T]:
    """Reads one slice of a profile's or edge's wire JSON into one field."""

    field: str
    get: Callable[[W, Names], Read[T]]
    source: Source

    def read(self, wire: W, names: Names) -> FieldRead[Read[object]]:
        """The field as this binding reads *wire*."""
        return FieldRead(self.get(wire, names), {})


@dataclass(frozen=True)
class KeyedBinding[W, T]:
    """Reads one field per key: of each segment by name, or of each key of a dict."""

    field: str
    get: Callable[[W, Names], PerKey[T]]
    source: Source
    under: tuple[str, ...] = ()
    """Where the keyed dict lies in the field's value: () for the value itself."""

    def read(self, wire: W, names: Names) -> FieldRead[Read[object]]:
        """The field as this binding reads *wire*, as a dict field, holding per key."""
        found = self.get(wire, names)
        if isinstance(found, Unrepresentable):
            return FieldRead(found, {})
        keys = by_key(found)
        value: object = keys.value
        for part in reversed(self.under):
            value = {part: value}
        return FieldRead(
            value, {(*self.under, key): why for key, why in keys.held.items()}
        )


class KeyedPart[W](Protocol):
    """A keyed binding as a part of a keyed maps binding reads it."""

    @property
    def field(self) -> str:
        """The field the part reads."""
        ...

    @property
    def source(self) -> Source:
        """The source the part reads from."""
        ...

    @property
    def under(self) -> tuple[str, ...]:
        """Where the part's dict lies in the field's value."""
        ...

    @property
    def get(self) -> Callable[[W, Names], PerKey[object]]:
        """The part's read, per key; `object` as each part has its own value type."""
        ...


@dataclass(frozen=True)
class KeyedMaps[W]:
    """Reads a field made of keyed dicts, one keyed binding per dict.

    Each part reads the same field from the same source, `under` its dict's name.
    """

    parts: tuple[KeyedPart[W], ...]

    def __post_init__(self) -> None:
        """Refuse parts that read different fields, or lie deeper than one dict."""
        first = self.parts[0]
        for part in self.parts:
            if (part.field, part.source) != (first.field, first.source):
                raise ValueError("the parts of a keyed maps binding read one field")
            if len(part.under) != 1:
                raise ValueError(f"{part.field}: a part lies under one dict name")

    @property
    def field(self) -> str:
        """The field every part reads."""
        return self.parts[0].field

    @property
    def source(self) -> Source:
        """The source every part reads from."""
        return self.parts[0].source

    def read(self, wire: W, names: Names) -> FieldRead[Read[object]]:
        """The field as its parts read *wire*: their dicts side by side.

        A part that cannot be read at all holds the whole field. The value is a dict of
        `object` as each part's dict holds its own type.
        """
        value: dict[str, object] = {}
        held: dict[tuple[str, ...], str] = {}
        for part in self.parts:
            found = part.get(wire, names)
            if isinstance(found, Unrepresentable):
                return FieldRead(found, {})
            keys = by_key(found)
            value[part.under[0]] = keys.value
            held |= {(*part.under, key): why for key, why in keys.held.items()}
        return FieldRead(value, held)
