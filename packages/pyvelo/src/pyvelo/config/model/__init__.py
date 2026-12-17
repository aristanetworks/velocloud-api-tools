"""The resources of the user model, and their JSON Schemas."""

import re
from collections.abc import Mapping
from typing import Final, cast

from pyvelo.config.model.address_group import AddressGroup
from pyvelo.config.model.common import ResourceKey
from pyvelo.config.model.edge import Edge, EdgeSegment
from pyvelo.config.model.profile import Profile, Segment
from pyvelo.config.model.target import Target
from pyvelo.config.ownership import Kind
from pyvelo.core.json import Json

__all__ = [
    "KIND_WORDS",
    "RESOURCES",
    "AddressGroup",
    "Edge",
    "Profile",
    "Resource",
    "ResourceKey",
    "Target",
    "Wanted",
    "json_schemas",
    "kind_named",
    "segments_of",
]

type Resource = AddressGroup | Profile | Edge
type Wanted = Mapping[ResourceKey, Resource]

RESOURCES: Final[Mapping[Kind, type[AddressGroup] | type[Profile] | type[Edge]]] = {
    "AddressGroup": AddressGroup,
    "Profile": Profile,
    "Edge": Edge,
}
"""Each kind's model, in the order plans list them."""
_KINDS: Final[Mapping[str, Kind]] = {kind: kind for kind in RESOURCES}
KIND_WORDS: Final[Mapping[str, Kind]] = {
    re.sub(r"(?<=[a-z])(?=[A-Z])", "-", kind).lower(): kind for kind in RESOURCES
}
"""Each kind as a command line's lowercase word: profile, edge, address-group."""


def kind_named(text: str) -> Kind | None:
    """The kind *text* spells as files and labels write it (`AddressGroup`), if any."""
    return _KINDS.get(text)


def segments_of(resource: Resource) -> Mapping[str, Segment | EdgeSegment]:
    """*resource*'s segments by name; none for a kind without segments."""
    return resource.segments if isinstance(resource, Profile | Edge) else {}


def json_schemas() -> dict[str, Json]:
    """The JSON Schema of each kind of file, by kind."""
    return {
        kind: cast("Json", model.model_json_schema())
        for kind, model in {"Target": Target, **RESOURCES}.items()
    }
