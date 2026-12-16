"""Whole-resource operations; CREATION_* are a new resource's creation steps."""

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from ipaddress import IPv4Network
from typing import Final, Protocol, TypeIs

from pyvelo.config.bindings.base import Source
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


class FieldOperations(Protocol):
    """The operations a change of one binding field needs, from its two values."""

    def __call__(
        self,
        resource: ResourceKey,
        segment: str | None,
        before: object,
        after: object,
        /,
    ) -> Outcomes:
        """The operations that take the field from *before* to *after*."""
        ...


@dataclass(frozen=True)
class ResourceFieldOperations[T]:
    """Operations of a resource field whose values are `T` (checked by *holds*)."""

    holds: Callable[[object], TypeIs[T]]
    make: Callable[[ResourceKey, T | None, T | None], Outcomes]

    def __call__(
        self,
        resource: ResourceKey,
        _segment: str | None,
        before: object,
        after: object,
        /,
    ) -> Outcomes:
        """The operations for the field's two values; the segment is not used."""
        return self.make(
            resource, _narrowed(self.holds, before), _narrowed(self.holds, after)
        )


@dataclass(frozen=True)
class SegmentFieldOperations[T]:
    """Operations of a segment field whose values are `T` (checked by *holds*)."""

    holds: Callable[[object], TypeIs[T]]
    make: Callable[[ResourceKey, str, T | None, T | None], Outcomes]

    def __call__(
        self,
        resource: ResourceKey,
        segment: str | None,
        before: object,
        after: object,
        /,
    ) -> Outcomes:
        """The operations for the field's two values on *segment*."""
        if segment is None:
            raise ValueError(f"{resource.label}: a segment field needs its segment")
        before_value = _narrowed(self.holds, before)
        return self.make(resource, segment, before_value, _narrowed(self.holds, after))


def _narrowed[T](holds: Callable[[object], TypeIs[T]], value: object) -> T | None:
    if value is None or holds(value):
        return value
    raise TypeError(f"unexpected field value of type {type(value).__name__}")


def _changed[T](before: T | None, after: T | None) -> T | None:
    """*after* when both sides are set and differ, else None."""
    if before is None or after is None or before == after:
        return None
    return after


def _is_name(value: object) -> TypeIs[str]:
    return isinstance(value, str)


def _is_prefixes(value: object) -> TypeIs[tuple[IPv4Network, ...]]:
    items: tuple[object, ...] = value if isinstance(value, tuple) else (None,)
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
