"""Bindings: reads from VCO JSON into user-model fields.

Binding: reads one slice of a profile's or edge's wire JSON into one user-model field.
Segment binding: as a binding, with one result per segment, by segment name.
Unrepresentable: wire data in a binding's slice that the user model cannot state;
    the read holds the binding's whole slice and names the item and value.
Read: a binding's result, a user-model value or Unrepresentable.
Names: the names of the edges, address groups and applications that wire data refers
    to by logical ID or ID, and the roles of each hub service by its logical ID.
"""

from collections.abc import Mapping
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
    hub_roles: Mapping[str, Mapping[str, Json]]

    @classmethod
    def of(cls, snapshot: Snapshot) -> Self:
        """The names *snapshot* holds."""
        return cls(
            edges={
                str(edge.record["logicalId"]): name
                for name, edge in snapshot.edges.items()
            },
            address_groups={
                str(row["logicalId"]): name
                for name, row in snapshot.address_groups.items()
            },
            applications=snapshot.applications,
            hub_roles={
                str(row["logicalId"]): roles
                for row in snapshot.services
                if row.get("type") == "edgeHub"
                and is_dict(data := row.get("data"))
                and is_dict(roles := data.get("roles"))
            },
        )


class ProfileBinding[T](Protocol):
    """Reads one Profile field."""

    field: str

    def get(self, wire: ProfileWire, names: Names) -> Read[T]:
        """The field's value, or why it cannot be read."""
        ...


class ProfileSegmentBinding[T](Protocol):
    """Reads one Segment field of each of a profile's segments."""

    field: str

    def get(self, wire: ProfileWire, names: Names) -> Mapping[str, Read[T]]:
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

    def get(self, wire: EdgeWire, names: Names) -> Mapping[str, Read[T]]:
        """The field's value per segment name, or why it cannot be read."""
        ...
