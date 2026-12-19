"""Operations that create their resource."""

from dataclasses import dataclass
from ipaddress import IPv4Network
from typing import ClassVar, Final, override

from pyvelo.config.flatten import FieldPath
from pyvelo.config.model import ResourceKey
from pyvelo.config.model.service_group import Entry, EntryField
from pyvelo.config.operations.record import (
    Created,
    OperationRecord,
    Phase,
    Shown,
    VerifiedBy,
)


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
class CreateAddressGroup(OperationRecord):
    """Create an address group with these prefixes and domains."""

    phase: ClassVar[Phase] = "build"
    writes: ClassVar[FieldPath | None] = None
    created: ClassVar[Created | None] = "whole"
    verified_by: ClassVar[VerifiedBy] = "created"
    resource: ResourceKey
    prefixes: tuple[IPv4Network, ...]
    domains: tuple[str, ...]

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
class CreateServiceGroup(OperationRecord):
    """Create a service group with these entries."""

    phase: ClassVar[Phase] = "build"
    writes: ClassVar[FieldPath | None] = None
    created: ClassVar[Created | None] = "whole"
    verified_by: ClassVar[VerifiedBy] = "created"
    resource: ResourceKey
    entries: tuple[tuple[EntryField, tuple[Entry, ...]], ...]
    """Each entry field with its entries, in the order a write lists the rows."""

    @override
    def needs(self) -> frozenset[ResourceKey]:
        return frozenset()

    @override
    def describe(self) -> str:
        return f"create {self.resource.label}"

    @override
    def done(self, shown: Shown) -> bool:
        return False


type Create = CreateProfile | ProvisionEdge | CreateAddressGroup | CreateServiceGroup

CREATES: Final = (CreateProfile, ProvisionEdge, CreateAddressGroup, CreateServiceGroup)
