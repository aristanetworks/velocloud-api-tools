"""The VCO and enterprise a configuration is applied to."""

from collections.abc import Mapping
from typing import Annotated, Final, Literal

from pydantic import StringConstraints

from pyvelo.manage.model.common import (
    EdgeName,
    ObjectName,
    ResourceKey,
    SortedSet,
    UserModel,
)
from pyvelo.manage.ownership import Kind

LIST_FIELDS: Final[Mapping[Kind, str]] = {
    "AddressGroup": "address_groups",
    "ServiceGroup": "service_groups",
    "Profile": "profiles",
    "Edge": "edges",
}
"""The field of `NamedObjects` that names the objects of each kind."""

type ListName = Literal["retire", "stop_managing"]
"""A field of `Target` that names objects the files no longer state."""


type FolderName = Annotated[
    str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9 ._-]*$")
]
"""A name that is safe as a folder name; the state of a target is kept under it."""


class NamedObjects(UserModel):
    """Objects by kind and name; the files no longer state any of them."""

    profiles: SortedSet[ObjectName] = ()
    """Profiles, by name; each is gone from profiles/."""
    edges: SortedSet[EdgeName] = ()
    """Edges, by name; each is gone from edges/."""
    address_groups: SortedSet[ObjectName] = ()
    """Address groups, by name; each is gone from objects/address-groups/."""
    service_groups: SortedSet[ObjectName] = ()
    """Service groups, by name; each is gone from objects/service-groups/."""

    def _by_kind(self) -> dict[Kind, tuple[str, ...]]:
        names = {
            "profiles": self.profiles,
            "edges": self.edges,
            "address_groups": self.address_groups,
            "service_groups": self.service_groups,
        }
        return {kind: names[field] for kind, field in LIST_FIELDS.items()}

    def keys(self) -> frozenset[ResourceKey]:
        """The key of every object named."""
        return frozenset(
            ResourceKey(kind, name)
            for kind, names in self._by_kind().items()
            for name in names
        )


class Target(UserModel):
    """The VCO and enterprise that a set of files configures."""

    kind: Literal["Target"]
    """Always Target."""
    version: Literal[1] = 1
    """The file format version; always 1."""
    name: FolderName
    """A short name for this target."""
    vco: str
    """The VCO host name, as a label for readers; it is not checked."""
    enterprise: str
    """The enterprise name as the VCO shows it."""
    licence: str | None = None
    """The Edge licence that new Edges get, by name."""
    retire: NamedObjects = NamedObjects()
    """Objects the next apply deletes; one the files still state is a problem."""
    stop_managing: NamedObjects = NamedObjects()
    """Objects to leave in the VCO and no longer manage; one the files still state is \
a problem."""

    def lists(self) -> dict[ListName, frozenset[ResourceKey]]:
        """The objects each list names."""
        return {
            "retire": self.retire.keys(),
            "stop_managing": self.stop_managing.keys(),
        }
