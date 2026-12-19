"""Creates, deletes and resource-field operations; CREATION_* follow a create."""

from collections.abc import Callable, Mapping
from ipaddress import IPv4Network
from typing import Final, TypeIs

from pyvelo.config.bindings.base import Source
from pyvelo.config.bindings.field_ops import FieldOperations, ResourceFieldOperations
from pyvelo.config.model import (
    AddressGroup,
    Edge,
    Profile,
    Resource,
    ResourceKey,
    ServiceGroup,
)
from pyvelo.config.model.common import PortRange, Ports
from pyvelo.config.model.service_group import EntryField, IcmpMatch
from pyvelo.config.operations import Operation, Outcomes, Refused
from pyvelo.config.operations.change import (
    AssignProfile,
    SetDeviceSecretsOff,
    UpdateAddressGroupDomains,
    UpdateAddressGroupPrefixes,
    UpdateServiceGroupIcmp,
    UpdateServiceGroupIcmpv6,
    UpdateServiceGroupTcp,
    UpdateServiceGroupUdp,
)
from pyvelo.config.operations.create import (
    CreateAddressGroup,
    CreateProfile,
    CreateServiceGroup,
    ProvisionEdge,
)
from pyvelo.config.operations.delete import (
    DeleteAddressGroup,
    DeleteEdge,
    DeleteProfile,
    DeleteServiceGroup,
)
from pyvelo.config.ownership import Kind


def _changed[T](before: T | None, after: T | None) -> T | None:
    """*after* when both sides are set and differ, else None."""
    if before is None or after is None or before == after:
        return None
    return after


def _is_name(value: object) -> TypeIs[str]:
    return isinstance(value, str)


def _is_tuple_of[T](item: type[T]) -> Callable[[object], TypeIs[tuple[T, ...]]]:
    def holds(value: object) -> TypeIs[tuple[T, ...]]:
        if not isinstance(value, tuple):
            return False
        items: tuple[object, ...] = value
        return all(isinstance(member, item) for member in items)

    return holds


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
            return CreateAddressGroup(key, resource.prefixes, resource.domains)
        case ServiceGroup():
            return CreateServiceGroup(key, resource.entries())


def delete_operation(key: ResourceKey) -> Operation:
    """The operation that deletes the resource *key*."""
    match key.kind:
        case "Profile":
            return DeleteProfile(key)
        case "Edge":
            return DeleteEdge(key)
        case "AddressGroup":
            return DeleteAddressGroup(key)
        case "ServiceGroup":
            return DeleteServiceGroup(key)


def _assign(resource: ResourceKey, before: str | None, after: str | None) -> Outcomes:
    if (profile := _changed(before, after)) is not None:
        return [AssignProfile(resource, ResourceKey("Profile", profile))]
    return []


def _licence(resource: ResourceKey, before: str | None, after: str | None) -> Outcomes:
    if _changed(before, after) is not None:
        return [Refused(resource, "changing an Edge's licence is not supported yet")]
    return []


def _update[T](
    update: Callable[[ResourceKey, T], Operation],
) -> Callable[[ResourceKey, T | None, T | None], Outcomes]:
    def make(resource: ResourceKey, before: T | None, after: T | None) -> Outcomes:
        if (value := _changed(before, after)) is not None:
            return [update(resource, value)]
        return []

    return make


assign_operations: Final = ResourceFieldOperations(_is_name, _assign)
"""Moves an edge to its new profile."""
licence_operations: Final = ResourceFieldOperations(_is_name, _licence)
"""Refuses a changed licence."""
prefix_operations: Final = ResourceFieldOperations(
    _is_tuple_of(IPv4Network), _update(UpdateAddressGroupPrefixes)
)
"""Updates an existing address group's prefixes."""
domain_operations: Final = ResourceFieldOperations(
    _is_tuple_of(str), _update(UpdateAddressGroupDomains)
)
"""Updates an existing address group's domains."""


def _is_ports(value: object) -> TypeIs[tuple[Ports, ...]]:
    if not isinstance(value, tuple):
        return False
    items: tuple[object, ...] = value
    return all(type(item) is int or isinstance(item, PortRange) for item in items)


SERVICE_GROUP_OPERATIONS: Final[Mapping[EntryField, FieldOperations]] = {
    **{
        update.field: ResourceFieldOperations(_is_ports, _update(update))
        for update in (UpdateServiceGroupTcp, UpdateServiceGroupUdp)
    },
    **{
        update.field: ResourceFieldOperations(_is_tuple_of(IcmpMatch), _update(update))
        for update in (UpdateServiceGroupIcmp, UpdateServiceGroupIcmpv6)
    },
}
"""Updates each entry field of an existing service group, by field."""
