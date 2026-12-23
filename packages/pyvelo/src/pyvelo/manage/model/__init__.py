"""The resources of the user model, and their JSON Schemas."""

import re
from collections.abc import Mapping
from typing import Final, cast

from pyvelo.manage.model.address_group import AddressGroup
from pyvelo.manage.model.common import ResourceKey
from pyvelo.manage.model.edge import Edge, EdgeSegment
from pyvelo.manage.model.profile import Profile, Segment
from pyvelo.manage.model.service_group import ServiceGroup
from pyvelo.manage.model.target import Target
from pyvelo.manage.ownership import Kind
from pyvelo.core.json import Json, is_dict, is_list

__all__ = [
    "KIND_NOUNS",
    "KIND_WORDS",
    "RESOURCES",
    "AddressGroup",
    "Edge",
    "Profile",
    "Resource",
    "ResourceKey",
    "ServiceGroup",
    "Target",
    "Wanted",
    "json_schemas",
    "kind_named",
    "kind_noun",
    "segments_of",
]

type Resource = AddressGroup | ServiceGroup | Profile | Edge
type Wanted = Mapping[ResourceKey, Resource]

RESOURCES: Final[
    Mapping[Kind, type[AddressGroup] | type[ServiceGroup] | type[Profile] | type[Edge]]
] = {
    "AddressGroup": AddressGroup,
    "ServiceGroup": ServiceGroup,
    "Profile": Profile,
    "Edge": Edge,
}
"""Each kind's model, in the order plans list them."""
_KINDS: Final[Mapping[str, Kind]] = {kind: kind for kind in RESOURCES}


def _nouns(kind: Kind) -> tuple[str, str]:
    one = re.sub(r"(?<=[a-z])(?=[A-Z])", " ", kind).lower()
    return one, f"{one}s"


KIND_NOUNS: Final[Mapping[Kind, tuple[str, str]]] = {
    kind: _nouns(kind) for kind in RESOURCES
}
"""Each kind as text names one and many of it: address group, address groups."""
KIND_WORDS: Final[Mapping[str, Kind]] = {
    one.replace(" ", "-"): kind for kind, (one, _) in KIND_NOUNS.items()
}
"""Each kind as a command line's lowercase word: profile, edge, address-group."""


def kind_noun(kind: Kind) -> str:
    """One of *kind* as text, such as address group."""
    return KIND_NOUNS[kind][0]


def kind_named(text: str) -> Kind | None:
    """The kind *text* spells as files and labels write it (`AddressGroup`), if any."""
    return _KINDS.get(text)


def segments_of(resource: Resource) -> Mapping[str, Segment | EdgeSegment]:
    """*resource*'s segments by name; none for a kind without segments."""
    return resource.segments if isinstance(resource, Profile | Edge) else {}


_NULL: Final[Json] = {"type": "null"}


def _without_null(schema: Json) -> Json:
    if is_list(schema):
        return [_without_null(item) for item in schema]
    if not is_dict(schema):
        return schema
    result = {
        key: _without_null(value) for key, value in schema.items() if value is not None
    }
    branches = result.get("anyOf")
    if is_list(branches) and _NULL in branches:
        kept = [branch for branch in branches if branch != _NULL]
        del result["anyOf"]
        if len(kept) == 1 and is_dict(only := kept[0]):
            result = {**only, **result}
        else:
            result["anyOf"] = kept
    return result


def json_schemas() -> dict[str, Json]:
    """The JSON Schema of each kind of file, by kind; a file never states null."""
    return {
        kind: _without_null(cast("Json", model.model_json_schema()))
        for kind, model in {"Target": Target, **RESOURCES}.items()
    }
