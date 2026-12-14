"""Bindings: reads from VCO JSON into user-model fields.

Binding: reads one slice of a profile's or edge's wire JSON into one user-model field.
Segment binding: as a binding, with one result per segment, by segment name, or one
    Unrepresentable that holds every segment.
Unrepresentable: wire data in a binding's slice that the user model cannot state;
    the read holds the binding's whole slice and names the item and value.
Read: a binding's result, a user-model value or Unrepresentable.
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
from typing import Protocol, Self

from pyvelo.config.snapshot import EdgeWire, ProfileWire, Snapshot
from pyvelo.core.json import Json, is_dict


@dataclass(frozen=True)
class Unrepresentable:
    """Why a slice cannot be read: the wire item and value the model cannot state."""

    reason: str


type Read[T] = T | Unrepresentable


@dataclass(frozen=True)
class Names:
    """Names by logical ID or ID, for wire data that refers to other objects."""

    edges: Mapping[str, str]
    address_groups: Mapping[str, str]
    applications: Mapping[int, str]
    categories: Mapping[int, str]
    application_categories: Mapping[int, int]
    hub_roles: Mapping[str, Mapping[str, Json]]

    @classmethod
    def of(cls, snapshot: Snapshot) -> Self:
        """The names *snapshot* holds."""
        return cls(
            edges=snapshot.edge_names,
            address_groups=snapshot.address_group_names,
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
        )


type EdgeGuard = Callable[[EdgeWire], Unrepresentable | None]


class ProfileBinding[T](Protocol):
    """Reads one Profile field."""

    field: str

    def get(self, wire: ProfileWire, names: Names) -> Read[T]:
        """The field's value, or why it cannot be read."""
        ...


class ProfileSegmentBinding[T](Protocol):
    """Reads one Segment field of each of a profile's segments."""

    field: str

    def get(self, wire: ProfileWire, names: Names) -> Read[Mapping[str, Read[T]]]:
        """The field's value per segment name, or why it cannot be read."""
        ...


class EdgeBinding[T](Protocol):
    """Reads one Edge field."""

    field: str

    def get(self, wire: EdgeWire, names: Names) -> Read[T]:
        """The field's value, or why it cannot be read."""
        ...


class EdgeSegmentBinding[T](Protocol):
    """Reads one EdgeSegment field of each of an edge's segments."""

    field: str

    def get(self, wire: EdgeWire, names: Names) -> Read[Mapping[str, Read[T]]]:
        """The field's value per segment name, or why it cannot be read."""
        ...
