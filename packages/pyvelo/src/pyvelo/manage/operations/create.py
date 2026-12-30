"""Operations that create their resource."""

from dataclasses import dataclass
from ipaddress import IPv4Network
from typing import ClassVar, Final, override

from pyvelo.manage.flatten import FieldPath
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.model.service_group import ServiceGroup
from pyvelo.manage.operations.record import (
    Created,
    OperationRecord,
    Phase,
    Shown,
    VerifiedBy,
)
from pyvelo.manage.rights import Right


@dataclass(frozen=True)
class CreateProfile(OperationRecord):
    """Create a profile by cloning the enterprise template."""

    phase: ClassVar[Phase] = "build"
    writes: ClassVar[FieldPath | None] = None
    created: ClassVar[Created | None] = "empty"
    verified_by: ClassVar[VerifiedBy] = "created"
    rights: ClassVar[frozenset[Right]] = frozenset(
        {Right("CREATE", "ENTERPRISE_PROFILE")}
    )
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
    rights: ClassVar[frozenset[Right]] = frozenset(
        {Right("CREATE", "EDGE"), Right("READ", "LICENSE")}
    )
    resource: ResourceKey
    profile: ResourceKey
    model: str
    licence: str | None

    @override
    def needs(self) -> frozenset[ResourceKey]:
        return frozenset({self.profile})

    @override
    def describe(self) -> str:
        text = f"provision {self.resource.label} on {self.profile.name} "
        licence = "no licence" if self.licence is None else f"licence {self.licence}"
        return text + f"({self.model}, {licence})"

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
    rights: ClassVar[frozenset[Right]] = frozenset({Right("CREATE", "OBJECT_GROUP")})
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
    rights: ClassVar[frozenset[Right]] = frozenset({Right("CREATE", "OBJECT_GROUP")})
    resource: ResourceKey
    group: ServiceGroup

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
