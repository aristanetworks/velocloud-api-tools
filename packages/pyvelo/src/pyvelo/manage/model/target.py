"""The VCO and enterprise a configuration is applied to."""

from collections.abc import Callable, Iterable, Mapping
from typing import Annotated, Final, Literal, NamedTuple, Self

from pydantic import StringConstraints

from pyvelo.manage.model.common import (
    EdgeName,
    ObjectName,
    ResourceKey,
    SortedSet,
    UserModel,
)
from pyvelo.manage.ownership import Kind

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

    @classmethod
    def of(cls, keys: Iterable[ResourceKey]) -> Self:
        """The objects of *keys*."""
        names: dict[str, list[str]] = {}
        for key in keys:
            names.setdefault(LIST_FIELDS[key.kind].name, []).append(key.name)
        return cls.model_validate(names)

    def keys(self) -> frozenset[ResourceKey]:
        """The key of every object named."""
        return frozenset(
            ResourceKey(kind, name)
            for kind, field in LIST_FIELDS.items()
            for name in field.names(self)
        )


class ListField(NamedTuple):
    """The field of `NamedObjects` that names the objects of one kind."""

    name: str
    names: Callable[[NamedObjects], tuple[str, ...]]
    """The names in the field."""


LIST_FIELDS: Final[Mapping[Kind, ListField]] = {
    "AddressGroup": ListField("address_groups", lambda named: named.address_groups),
    "ServiceGroup": ListField("service_groups", lambda named: named.service_groups),
    "Profile": ListField("profiles", lambda named: named.profiles),
    "Edge": ListField("edges", lambda named: named.edges),
}


class Target(UserModel):
    """The VCO and enterprise that a set of files configures."""

    kind: Literal["Target"]
    """Always Target."""
    version: Literal[1] = 1
    """The file format version; always 1."""
    name: FolderName
    """A short name for this target."""
    vco: str
    """The VCO's host name. It selects the saved tokens; with VCO_HOST set it is only \
a label."""
    enterprise: str
    """The enterprise name as the VCO shows it."""
    licence: str | None = None
    """The Edge licence that new Edges get, by name; absent gives them none."""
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
