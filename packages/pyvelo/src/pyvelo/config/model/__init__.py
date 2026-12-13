"""The resources of the user model, and their JSON Schemas."""

from typing import cast

from pyvelo.config.model.address_group import AddressGroup
from pyvelo.config.model.common import ResourceKey
from pyvelo.config.model.edge import Edge
from pyvelo.config.model.profile import Profile
from pyvelo.config.model.target import Target
from pyvelo.core.json import Json

__all__ = [
    "AddressGroup",
    "Edge",
    "Profile",
    "Resource",
    "ResourceKey",
    "Target",
    "json_schemas",
]

type Resource = AddressGroup | Profile | Edge


def json_schemas() -> dict[str, Json]:
    """The JSON Schema of each kind of file, by kind."""
    return {
        kind.__name__: cast("Json", kind.model_json_schema())
        for kind in (Target, AddressGroup, Profile, Edge)
    }
