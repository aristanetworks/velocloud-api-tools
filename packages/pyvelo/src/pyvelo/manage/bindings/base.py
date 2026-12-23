"""Bindings: reads from VCO JSON into user-model fields.

Binding: reads one slice of a profile's or edge's wire JSON into one user-model field.
Keyed binding: as a binding, with one result per key, or one Unrepresentable that
    holds every key. In a segment registry the keys are segment names and each
    result is that segment's field; in a resource registry the keys are those of the
    dict it reads. Each unreadable key is held separately.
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
    data refers to by logical ID or ID, each application's own category, the
    roles of each hub service by its logical ID, and the name of each network service.
"""

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from functools import cached_property
from typing import Final, Generic, Literal, Protocol, Self, TypeVar

from pyvelo.core.json import Json, is_dict
from pyvelo.manage.snapshot import EdgeWire, Module, Snapshot, names_by_logical_id
from pyvelo.wire.families import ignored


@dataclass(frozen=True)
class Unrepresentable:
    """Why a slice cannot be read: the wire item and value the model cannot state."""

    reason: str


type Read[T] = T | Unrepresentable
type PerKey[T] = Read[Mapping[str, Read[T]]]


_T_co = TypeVar("_T_co", covariant=True)


@dataclass(frozen=True)
class FieldRead(Generic[_T_co]):  # noqa: UP046 (explicit covariance for mixed registries)
    """A field as its binding read it, and the paths under it held, with why."""

    value: _T_co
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
    services: Mapping[str, str]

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
            services=names_by_logical_id(
                row
                for row in snapshot.services
                if isinstance(row.get("logicalId"), str)
                and isinstance(row.get("name"), str)
            ),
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


class FieldReader[W, T](Protocol):
    """A registered field and the typed result of reading it."""

    @property
    def field(self) -> str:
        """The user-model field."""
        ...

    @property
    def source(self) -> Source:
        """The source of the value."""
        ...

    def read(self, wire: W, names: Names) -> FieldRead[Read[T]]:
        """Read the field and identify held keys."""
        ...


@dataclass(frozen=True)
class Binding[W, T]:
    """Reads one slice of a profile's or edge's wire JSON into one field."""

    field: str
    get: Callable[[W, Names], Read[T]]
    source: Source

    def read(self, wire: W, names: Names) -> FieldRead[Read[T]]:
        """The field as this binding reads *wire*."""
        return FieldRead(self.get(wire, names), {})


@dataclass(frozen=True)
class KeyedBinding[W, T]:
    """Reads one field per key: of each segment by name, or of each key of a dict."""

    field: str
    get: Callable[[W, Names], PerKey[T]]
    source: Source

    def read(self, wire: W, names: Names) -> FieldRead[Read[dict[str, T]]]:
        """Read a dict, preserving unreadable keys individually."""
        return keyed_field(self.get(wire, names))


def keyed_field[T](found: PerKey[T]) -> FieldRead[Read[dict[str, T]]]:
    """Keep readable values and the reason for each held key."""
    if isinstance(found, Unrepresentable):
        return FieldRead(found, {})
    keys = by_key(found)
    return FieldRead(keys.value, {(k,): v for k, v in keys.held.items()})
