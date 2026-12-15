"""Operations in user terms, one call each.

Build: CreateProfile clones the enterprise template. ProvisionEdge provisions an
edge on a profile. SetDeviceSecretsOff turns its secure device secrets off, as the
UI does after provisioning. AssignProfile moves an edge to another profile.
Create/UpdateAddressGroup set a group's prefixes. EnableHub lists a hub on a
profile's segment; EnableBackhaul gives it the backhaul role.
Remove: DisableBackhaul and DisableHub undo those; Delete* removes a resource.
"""

from dataclasses import dataclass, fields
from ipaddress import IPv4Network
from typing import Literal

from pyvelo.config.model import ResourceKey


@dataclass(frozen=True)
class CreateProfile:
    """Create a profile by cloning the enterprise template."""

    resource: ResourceKey


@dataclass(frozen=True)
class ProvisionEdge:
    """Provision an edge on a profile."""

    resource: ResourceKey
    profile: ResourceKey
    model: str
    licence: str


@dataclass(frozen=True)
class SetDeviceSecretsOff:
    """Turn the edge's secure device secrets off."""

    resource: ResourceKey


@dataclass(frozen=True)
class AssignProfile:
    """Move an existing edge to another profile."""

    resource: ResourceKey
    profile: ResourceKey


@dataclass(frozen=True)
class CreateAddressGroup:
    """Create an address group with these prefixes."""

    resource: ResourceKey
    prefixes: tuple[IPv4Network, ...]


@dataclass(frozen=True)
class UpdateAddressGroup:
    """Replace an address group's prefixes."""

    resource: ResourceKey
    prefixes: tuple[IPv4Network, ...]


@dataclass(frozen=True)
class EnableHub:
    """List a hub on the profile's segment."""

    resource: ResourceKey
    hub: ResourceKey
    segment: str


@dataclass(frozen=True)
class EnableBackhaul:
    """Give a listed hub the backhaul role."""

    resource: ResourceKey
    hub: ResourceKey
    segment: str


@dataclass(frozen=True)
class DisableBackhaul:
    """Take the backhaul role from a hub."""

    resource: ResourceKey
    hub: ResourceKey
    segment: str


@dataclass(frozen=True)
class DisableHub:
    """Remove a hub from the profile's segment."""

    resource: ResourceKey
    hub: ResourceKey
    segment: str


@dataclass(frozen=True)
class DeleteEdge:
    """Delete the edge."""

    resource: ResourceKey


@dataclass(frozen=True)
class DeleteProfile:
    """Delete the profile."""

    resource: ResourceKey


@dataclass(frozen=True)
class DeleteAddressGroup:
    """Delete the address group."""

    resource: ResourceKey


@dataclass(frozen=True)
class Refused:
    """A change the engine will not make, with the reason."""

    resource: ResourceKey
    reason: str


type Operation = (
    CreateProfile
    | ProvisionEdge
    | SetDeviceSecretsOff
    | AssignProfile
    | CreateAddressGroup
    | UpdateAddressGroup
    | EnableHub
    | EnableBackhaul
    | DisableBackhaul
    | DisableHub
    | DeleteEdge
    | DeleteProfile
    | DeleteAddressGroup
)
type Phase = Literal["build", "remove"]

_REMOVALS = (DisableBackhaul, DisableHub, DeleteEdge, DeleteProfile, DeleteAddressGroup)


def phase_of(op: Operation) -> Phase:
    """Whether *op* builds or removes."""
    return "remove" if isinstance(op, _REMOVALS) else "build"


def needs(op: Operation) -> frozenset[ResourceKey]:
    """The other resources *op* refers to."""
    return frozenset(
        value
        for field in fields(op)
        if field.name != "resource"
        and isinstance(value := getattr(op, field.name), ResourceKey)
    )
