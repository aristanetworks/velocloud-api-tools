"""Operations that change a resource that exists, other than its hub roles."""

from dataclasses import dataclass
from ipaddress import IPv4Network
from typing import ClassVar, override

from pyvelo.config.flatten import FieldPath
from pyvelo.config.model import ResourceKey
from pyvelo.config.operations.record import (
    Created,
    OperationRecord,
    Phase,
    Shown,
    VerifiedBy,
)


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
