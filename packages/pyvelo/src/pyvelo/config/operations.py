"""Operations in user terms; each sends one call, and its class is its record.

Family: create, change or delete, by what the call does to the resource's existence.
A class states every cell of its record (operation_record.py); none has a default.
"""

from dataclasses import dataclass
from ipaddress import IPv4Network
from typing import ClassVar, Final, TypeIs, override

from pyvelo.config.flatten import FieldPath
from pyvelo.config.model import ResourceKey
from pyvelo.config.operation_record import (
    Created,
    OperationRecord,
    Phase,
    Shown,
    VerifiedBy,
)
from pyvelo.config.operations_roles import DisableBackhaul, EnableBackhaul, EnableHub


@dataclass(frozen=True)
class CreateProfile(OperationRecord):
    """Create a profile by cloning the enterprise template."""

    phase: ClassVar[Phase] = "build"
    writes: ClassVar[FieldPath | None] = None
    created: ClassVar[Created | None] = "empty"
    verified_by: ClassVar[VerifiedBy] = "created"
    resource: ResourceKey

    @override
    def needs(self) -> frozenset[ResourceKey]:
        return frozenset()

    @override
    def describe(self) -> str:
        return f"create {self.resource.label}"

    @override
    def done(self, shown: Shown) -> bool:
        return False


@dataclass(frozen=True)
class ProvisionEdge(OperationRecord):
    """Provision an edge on a profile."""

    phase: ClassVar[Phase] = "build"
    writes: ClassVar[FieldPath | None] = None
    created: ClassVar[Created | None] = "record"
    verified_by: ClassVar[VerifiedBy] = "created"
    resource: ResourceKey
    profile: ResourceKey
    model: str
    licence: str

    @override
    def needs(self) -> frozenset[ResourceKey]:
        return frozenset({self.profile})

    @override
    def describe(self) -> str:
        text = f"provision {self.resource.label} on {self.profile.name} "
        return text + f"({self.model}, licence {self.licence})"

    @override
    def done(self, shown: Shown) -> bool:
        return False


@dataclass(frozen=True)
class SetDeviceSecretsOff(OperationRecord):
    """Turn the edge's secure device secrets off, as the UI does after provisioning."""

    phase: ClassVar[Phase] = "build"
    writes: ClassVar[FieldPath | None] = None
    created: ClassVar[Created | None] = None
    verified_by: ClassVar[VerifiedBy] = "unread"
    resource: ResourceKey

    @override
    def needs(self) -> frozenset[ResourceKey]:
        return frozenset()

    @override
    def describe(self) -> str:
        return f"turn device secrets off on {self.resource.label}"

    @override
    def done(self, shown: Shown) -> bool:
        return False


@dataclass(frozen=True)
class AssignProfile(OperationRecord):
    """Move an existing edge to another profile."""

    phase: ClassVar[Phase] = "build"
    writes: ClassVar[FieldPath | None] = ("profile",)
    created: ClassVar[Created | None] = None
    verified_by: ClassVar[VerifiedBy] = "written"
    resource: ResourceKey
    profile: ResourceKey

    @override
    def needs(self) -> frozenset[ResourceKey]:
        return frozenset({self.profile})

    @override
    def describe(self) -> str:
        return f"assign {self.resource.label} to {self.profile.name}"

    @override
    def done(self, shown: Shown) -> bool:
        return False


@dataclass(frozen=True)
class CreateAddressGroup(OperationRecord):
    """Create an address group with these prefixes."""

    phase: ClassVar[Phase] = "build"
    writes: ClassVar[FieldPath | None] = None
    created: ClassVar[Created | None] = "whole"
    verified_by: ClassVar[VerifiedBy] = "created"
    resource: ResourceKey
    prefixes: tuple[IPv4Network, ...]

    @override
    def needs(self) -> frozenset[ResourceKey]:
        return frozenset()

    @override
    def describe(self) -> str:
        return f"create {self.resource.label}"

    @override
    def done(self, shown: Shown) -> bool:
        return False


@dataclass(frozen=True)
class UpdateAddressGroup(OperationRecord):
    """Replace an address group's prefixes."""

    phase: ClassVar[Phase] = "build"
    writes: ClassVar[FieldPath | None] = ("prefixes",)
    created: ClassVar[Created | None] = None
    verified_by: ClassVar[VerifiedBy] = "written"
    resource: ResourceKey
    prefixes: tuple[IPv4Network, ...]

    @override
    def needs(self) -> frozenset[ResourceKey]:
        return frozenset()

    @override
    def describe(self) -> str:
        return f"update {self.resource.label}"

    @override
    def done(self, shown: Shown) -> bool:
        return False


@dataclass(frozen=True)
class _Delete(OperationRecord):
    phase: ClassVar[Phase] = "remove"
    writes: ClassVar[FieldPath | None] = None
    created: ClassVar[Created | None] = None
    verified_by: ClassVar[VerifiedBy] = "deleted"
    resource: ResourceKey

    @override
    def needs(self) -> frozenset[ResourceKey]:
        return frozenset()

    @override
    def describe(self) -> str:
        return f"delete {self.resource.label}"

    @override
    def done(self, shown: Shown) -> bool:
        return False


@dataclass(frozen=True)
class DeleteEdge(_Delete):
    """Delete the edge."""


@dataclass(frozen=True)
class DeleteProfile(_Delete):
    """Delete the profile."""


@dataclass(frozen=True)
class DeleteAddressGroup(_Delete):
    """Delete the address group."""


@dataclass(frozen=True)
class Refused:
    """A change the engine will not make, with the reason."""

    resource: ResourceKey
    reason: str


type Create = CreateProfile | ProvisionEdge | CreateAddressGroup
type Change = (
    SetDeviceSecretsOff
    | AssignProfile
    | UpdateAddressGroup
    | EnableHub
    | EnableBackhaul
    | DisableBackhaul
)
type Delete = DeleteEdge | DeleteProfile | DeleteAddressGroup
type Operation = Create | Change | Delete
type Outcomes = list[Operation | Refused]

CREATES: Final = (CreateProfile, ProvisionEdge, CreateAddressGroup)
DELETES: Final = (DeleteEdge, DeleteProfile, DeleteAddressGroup)


def is_create(op: Operation) -> TypeIs[Create]:
    """Whether *op* creates its resource."""
    return isinstance(op, CREATES)


def is_delete(op: Operation) -> TypeIs[Delete]:
    """Whether *op* deletes its resource."""
    return isinstance(op, DELETES)


def phase_of(op: Operation) -> Phase:
    """Whether *op* builds or removes."""
    return op.phase


def needs(op: Operation) -> frozenset[ResourceKey]:
    """The other resources *op* refers to."""
    return op.needs()


def describe(op: Operation) -> str:
    """The text of the step that makes *op*'s call."""
    return op.describe()
