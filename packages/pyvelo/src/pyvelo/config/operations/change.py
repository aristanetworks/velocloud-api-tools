"""Operations that change a resource that exists, other than its hub roles."""

from abc import ABC
from dataclasses import dataclass
from ipaddress import IPv4Network
from typing import ClassVar, override

from pyvelo.config.flatten import FieldPath, render_path
from pyvelo.config.model import ResourceKey
from pyvelo.config.model.service_group import PROTOCOLS, Entry, EntryField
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
class _UpdateObjectGroup(OperationRecord, ABC):
    phase: ClassVar[Phase] = "build"
    created: ClassVar[Created | None] = None
    verified_by: ClassVar[VerifiedBy] = "written"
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
    """Replace an address group's prefixes, keeping its domains."""

    writes: ClassVar[FieldPath | None] = ("prefixes",)
    prefixes: tuple[IPv4Network, ...]


@dataclass(frozen=True)
class UpdateAddressGroupDomains(_UpdateObjectGroup):
    """Replace an address group's domains, keeping its prefixes."""

    writes: ClassVar[FieldPath | None] = ("domains",)
    domains: tuple[str, ...]


@dataclass(frozen=True)
class UpdateServiceGroupEntries(_UpdateObjectGroup, ABC):
    """Replace one entry field of a service group, keeping its other entries."""

    entries: tuple[Entry, ...]

    @property
    def field(self) -> EntryField:
        """The entry field the update replaces."""
        return entry_field(type(self))


@dataclass(frozen=True)
class UpdateServiceGroupTcp(UpdateServiceGroupEntries):
    """Replace a service group's TCP entries."""

    writes: ClassVar[FieldPath | None] = ("tcp",)


@dataclass(frozen=True)
class UpdateServiceGroupUdp(UpdateServiceGroupEntries):
    """Replace a service group's UDP entries."""

    writes: ClassVar[FieldPath | None] = ("udp",)


@dataclass(frozen=True)
class UpdateServiceGroupIcmp(UpdateServiceGroupEntries):
    """Replace a service group's ICMP entries."""

    writes: ClassVar[FieldPath | None] = ("icmp",)


@dataclass(frozen=True)
class UpdateServiceGroupIcmpv6(UpdateServiceGroupEntries):
    """Replace a service group's ICMPv6 entries."""

    writes: ClassVar[FieldPath | None] = ("icmpv6",)


def entry_field(update: type[UpdateServiceGroupEntries]) -> EntryField:
    """The entry field *update* replaces."""
    return next(field for field in PROTOCOLS if (field,) == update.writes)
