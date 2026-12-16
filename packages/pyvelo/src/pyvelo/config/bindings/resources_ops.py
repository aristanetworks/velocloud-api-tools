"""Creates, deletes and resource-field operations; CREATION_* follow a create."""

from collections.abc import Callable, Mapping
from ipaddress import IPv4Network
from typing import Final, TypeIs

from pyvelo.config.bindings.base import Source
from pyvelo.config.bindings.field_ops import ResourceFieldOperations
from pyvelo.config.model import AddressGroup, Edge, Profile, Resource, ResourceKey
from pyvelo.config.operations import Operation, Outcomes, Refused
from pyvelo.config.operations.change import (
    AssignProfile,
    SetDeviceSecretsOff,
    UpdateAddressGroup,
)
from pyvelo.config.operations.create import (
    CreateAddressGroup,
    CreateProfile,
    ProvisionEdge,
)
from pyvelo.config.operations.delete import (
    DeleteAddressGroup,
    DeleteEdge,
    DeleteProfile,
)
from pyvelo.config.ownership import Kind


def _changed[T](before: T | None, after: T | None) -> T | None:
    """*after* when both sides are set and differ, else None."""
    if before is None or after is None or before == after:
        return None
    return after


def _is_name(value: object) -> TypeIs[str]:
    return isinstance(value, str)


def _is_prefixes(value: object) -> TypeIs[tuple[IPv4Network, ...]]:
    if not isinstance(value, tuple):
        return False
    items: tuple[object, ...] = value
    return all(isinstance(item, IPv4Network) for item in items)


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


def _assign(resource: ResourceKey, before: str | None, after: str | None) -> Outcomes:
    if (profile := _changed(before, after)) is not None:
        return [AssignProfile(resource, ResourceKey("Profile", profile))]
    return []


def _licence(resource: ResourceKey, before: str | None, after: str | None) -> Outcomes:
    if _changed(before, after) is not None:
        return [Refused(resource, "changing an Edge's licence is not supported yet")]
    return []


def _prefixes(
    resource: ResourceKey,
    before: tuple[IPv4Network, ...] | None,
    after: tuple[IPv4Network, ...] | None,
) -> Outcomes:
    if (prefixes := _changed(before, after)) is not None:
        return [UpdateAddressGroup(resource, prefixes)]
    return []


assign_operations: Final = ResourceFieldOperations(_is_name, _assign)
"""Moves an edge to its new profile."""
licence_operations: Final = ResourceFieldOperations(_is_name, _licence)
"""Refuses a changed licence."""
prefix_operations: Final = ResourceFieldOperations(_is_prefixes, _prefixes)
"""Updates an existing address group's prefixes."""
