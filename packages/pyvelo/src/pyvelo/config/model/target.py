"""The VCO and enterprise a configuration is applied to."""

from collections.abc import Mapping
from typing import Final, Literal

from pyvelo.config.model.common import Name, ResourceKey, SortedSet, UserModel
from pyvelo.config.ownership import Kind

RETIRE_FIELDS: Final[Mapping[Kind, str]] = {"Profile": "profiles", "Edge": "edges"}
"""The retire list's field for each kind it can name."""


class Retire(UserModel):
    """Profiles and edges these files created that the next apply deletes."""

    profiles: SortedSet[Name] = ()
    """Profiles to delete, by name; each is gone from profiles/."""
    edges: SortedSet[Name] = ()
    """Edges to delete, by name; each is gone from edges/."""

    def _by_kind(self) -> dict[Kind, tuple[str, ...]]:
        names = {"profiles": self.profiles, "edges": self.edges}
        return {kind: names[field] for kind, field in RETIRE_FIELDS.items()}

    def keys(self) -> frozenset[ResourceKey]:
        """The key of every retired resource."""
        return frozenset(
            ResourceKey(kind, name)
            for kind, names in self._by_kind().items()
            for name in names
        )


LISTED_KINDS: Final = frozenset(RETIRE_FIELDS)
"""The kinds deleted only when the retire list names them."""


class Target(UserModel):
    """The VCO and enterprise that a set of files configures."""

    kind: Literal["Target"]
    """Always Target."""
    version: Literal[1] = 1
    """The file format version; always 1."""
    name: Name
    """A short name for this target."""
    vco: str
    """The VCO host name, such as vco.example.net."""
    enterprise: str
    """The enterprise name as the VCO shows it."""
    licence: str | None = None
    """The Edge licence that new Edges get, by name."""
    retire: Retire = Retire()
    """Profiles and edges to delete; one the files still state is a problem."""
