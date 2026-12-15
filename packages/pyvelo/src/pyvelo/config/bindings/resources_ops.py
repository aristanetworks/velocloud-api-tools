"""Whole-resource operations; CREATION_* are a new resource's creation steps."""

from collections.abc import Callable, Mapping
from typing import Final

from pyvelo.config.bindings.base import Source
from pyvelo.config.model import AddressGroup, Edge, Profile, Resource, ResourceKey
from pyvelo.config.operations import (
    AssignProfile,
    CreateAddressGroup,
    CreateProfile,
    DeleteAddressGroup,
    DeleteEdge,
    DeleteProfile,
    Operation,
    ProvisionEdge,
    Refused,
    SetDeviceSecretsOff,
    UpdateAddressGroup,
)
from pyvelo.config.ownership import Kind

type FieldOperations = Callable[
    [ResourceKey, str | None, object, object], list[Operation | Refused]
]

CREATION_CALLS: Final[Mapping[Kind, tuple[Callable[[ResourceKey], Operation], ...]]] = {
    "Edge": (SetDeviceSecretsOff,)
}
CREATION_WRITES: Final[Mapping[Kind, tuple[Source, ...]]] = {"Profile": ("firewall",)}


def create_operation(key: ResourceKey, resource: Resource) -> Operation:
    """The operation that creates *resource*."""
    match resource:
        case Profile():
            return CreateProfile(key)
        case Edge():
            if resource.licence is None:
                raise ValueError(f"{key.name}: no licence to provision with")
            return ProvisionEdge(
                key,
                ResourceKey("Profile", resource.profile),
                resource.model,
                resource.licence,
            )
        case AddressGroup():
            return CreateAddressGroup(key, resource.prefixes)


def delete_operation(key: ResourceKey) -> Operation:
    """The operation that deletes the resource *key*."""
    match key.kind:
        case "Profile":
            return DeleteProfile(key)
        case "Edge":
            return DeleteEdge(key)
        case "AddressGroup":
            return DeleteAddressGroup(key)


def assign_operations(
    resource: ResourceKey, _segment: str | None, before: object, after: object
) -> list[Operation | Refused]:
    """Moves an edge to its new profile."""
    if isinstance(before, str) and isinstance(after, str) and before != after:
        return [AssignProfile(resource, ResourceKey("Profile", after))]
    return []


def licence_operations(
    resource: ResourceKey, _segment: str | None, before: object, after: object
) -> list[Operation | Refused]:
    """Refuses a changed licence."""
    if before is not None and after is not None and before != after:
        return [Refused(resource, "changing an Edge's licence is not supported yet")]
    return []


def prefix_operations(
    resource: ResourceKey, _segment: str | None, before: object, after: object
) -> list[Operation | Refused]:
    """Updates an existing address group's prefixes."""
    if before is not None and isinstance(after, tuple) and before != after:
        return [UpdateAddressGroup(resource, after)]
    return []
