"""Operations that change a resource that exists, other than its hub roles."""

from abc import ABC
from dataclasses import dataclass
from ipaddress import IPv4Network
from typing import ClassVar, Final, override

from pyvelo.manage.flatten import FieldPath, render_path
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.model.common import Ports
from pyvelo.manage.model.service_group import IcmpField, IcmpMatch, PortField
from pyvelo.manage.operations.record import (
    Created,
    OperationRecord,
    Phase,
    Shown,
    VerifiedBy,
)
from pyvelo.manage.rights import Right


@dataclass(frozen=True)
class SetDeviceSecretsOff(OperationRecord):
    """Turn the edge's secure device secrets off, as the UI does after provisioning."""

    phase: ClassVar[Phase] = "build"
    writes: ClassVar[FieldPath | None] = None
    created: ClassVar[Created | None] = None
    verified_by: ClassVar[VerifiedBy] = "unread"
    rights: ClassVar[frozenset[Right]] = frozenset(
        {Right("UPDATE", "EDGE"), Right("UPDATE", "ENTERPRISE_KEYS")}
    )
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
    rights: ClassVar[frozenset[Right]] = frozenset(
        {Right("UPDATE", "EDGE"), Right("UPDATE", "ENTERPRISE_PROFILE")}
    )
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
class _UpdateObjectGroup(OperationRecord, ABC):
    phase: ClassVar[Phase] = "build"
    created: ClassVar[Created | None] = None
    verified_by: ClassVar[VerifiedBy] = "written"
    rights: ClassVar[frozenset[Right]] = frozenset({Right("UPDATE", "OBJECT_GROUP")})
    resource: ResourceKey

    @override
    def needs(self) -> frozenset[ResourceKey]:
        return frozenset()

    @override
    def describe(self) -> str:
        return f"update {self.resource.label} {render_path(self.writes or ())}"

    @override
    def done(self, shown: Shown) -> bool:
        return False


@dataclass(frozen=True)
class UpdateAddressGroupPrefixes(_UpdateObjectGroup):
    """Replace an address group's prefixes; the run's other changes to it go along."""

    writes: ClassVar[FieldPath | None] = ("prefixes",)
    prefixes: tuple[IPv4Network, ...]


@dataclass(frozen=True)
class UpdateAddressGroupDomains(_UpdateObjectGroup):
    """Replace an address group's domains; the run's other changes to it go along."""

    writes: ClassVar[FieldPath | None] = ("domains",)
    domains: tuple[str, ...]


@dataclass(frozen=True)
class UpdateServiceGroupPorts(_UpdateObjectGroup, ABC):
    """Replace a service group's TCP or UDP entries."""

    field: ClassVar[PortField]
    entries: tuple[Ports, ...]


@dataclass(frozen=True)
class UpdateServiceGroupIcmpTypes(_UpdateObjectGroup, ABC):
    """Replace a service group's ICMP or ICMPv6 entries."""

    field: ClassVar[IcmpField]
    entries: tuple[IcmpMatch, ...]


@dataclass(frozen=True)
class UpdateServiceGroupTcp(UpdateServiceGroupPorts):
    """Replace a service group's TCP entries."""

    field: ClassVar[PortField] = "tcp"
    writes: ClassVar[FieldPath | None] = ("tcp",)


@dataclass(frozen=True)
class UpdateServiceGroupUdp(UpdateServiceGroupPorts):
    """Replace a service group's UDP entries."""

    field: ClassVar[PortField] = "udp"
    writes: ClassVar[FieldPath | None] = ("udp",)


@dataclass(frozen=True)
class UpdateServiceGroupIcmp(UpdateServiceGroupIcmpTypes):
    """Replace a service group's ICMP entries."""

    field: ClassVar[IcmpField] = "icmp"
    writes: ClassVar[FieldPath | None] = ("icmp",)


@dataclass(frozen=True)
class UpdateServiceGroupIcmpv6(UpdateServiceGroupIcmpTypes):
    """Replace a service group's ICMPv6 entries."""

    field: ClassVar[IcmpField] = "icmpv6"
    writes: ClassVar[FieldPath | None] = ("icmpv6",)


type GroupUpdate = (
    UpdateAddressGroupPrefixes
    | UpdateAddressGroupDomains
    | UpdateServiceGroupTcp
    | UpdateServiceGroupUdp
    | UpdateServiceGroupIcmp
    | UpdateServiceGroupIcmpv6
)
GROUP_UPDATES: Final = (
    UpdateAddressGroupPrefixes,
    UpdateAddressGroupDomains,
    UpdateServiceGroupPorts,
    UpdateServiceGroupIcmpTypes,
)
