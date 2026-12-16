"""Operations in user terms; each sends one call, and its class is its record.

Record: phase (build or remove), writes (the binding field the call sets),
created (what a create leaves: empty, the record fields, or the whole resource),
verified_by (how the re-read checks the call), needs, describe, and done (whether
the operations a reading shows, `shown`, already hold its effect).
Family: create, change or delete, by what the call does to the resource's existence.
"""

from dataclasses import dataclass
from ipaddress import IPv4Network
from typing import ClassVar, Final, Protocol, TypeIs

from pyvelo.config.flatten import FieldPath
from pyvelo.config.model import ResourceKey
from pyvelo.config.operation_terms import Created, Phase, VerifiedBy
from pyvelo.config.operations_roles import DisableBackhaul, EnableBackhaul, EnableHub

type Shown = frozenset[Operation]


@dataclass(frozen=True)
class CreateProfile:
    """Create a profile by cloning the enterprise template."""

    phase: ClassVar[Phase] = "build"
    writes: ClassVar[FieldPath | None] = None
    created: ClassVar[Created | None] = "empty"
    verified_by: ClassVar[VerifiedBy] = "created"
    resource: ResourceKey

    def needs(self) -> frozenset[ResourceKey]:
        """None."""
        return frozenset()

    def describe(self) -> str:
        """The step's text."""
        return f"create {self.resource.label}"

    def done(self, _shown: Shown) -> bool:
        """Never: a reading shows the profile instead."""
        return False


@dataclass(frozen=True)
class ProvisionEdge:
    """Provision an edge on a profile."""

    phase: ClassVar[Phase] = "build"
    writes: ClassVar[FieldPath | None] = None
    created: ClassVar[Created | None] = "record"
    verified_by: ClassVar[VerifiedBy] = "created"
    resource: ResourceKey
    profile: ResourceKey
    model: str
    licence: str

    def needs(self) -> frozenset[ResourceKey]:
        """The profile."""
        return frozenset({self.profile})

    def describe(self) -> str:
        """The step's text."""
        text = f"provision {self.resource.label} on {self.profile.name} "
        return text + f"({self.model}, licence {self.licence})"

    def done(self, _shown: Shown) -> bool:
        """Never: a reading shows the edge instead."""
        return False


@dataclass(frozen=True)
class SetDeviceSecretsOff:
    """Turn the edge's secure device secrets off, as the UI does after provisioning."""

    phase: ClassVar[Phase] = "build"
    writes: ClassVar[FieldPath | None] = None
    created: ClassVar[Created | None] = None
    verified_by: ClassVar[VerifiedBy] = "unread"
    resource: ResourceKey

    def needs(self) -> frozenset[ResourceKey]:
        """None."""
        return frozenset()

    def describe(self) -> str:
        """The step's text."""
        return f"turn device secrets off on {self.resource.label}"

    def done(self, _shown: Shown) -> bool:
        """Never: sent again while the edge is new."""
        return False


@dataclass(frozen=True)
class AssignProfile:
    """Move an existing edge to another profile."""

    phase: ClassVar[Phase] = "build"
    writes: ClassVar[FieldPath | None] = ("profile",)
    created: ClassVar[Created | None] = None
    verified_by: ClassVar[VerifiedBy] = "written"
    resource: ResourceKey
    profile: ResourceKey

    def needs(self) -> frozenset[ResourceKey]:
        """The profile."""
        return frozenset({self.profile})

    def describe(self) -> str:
        """The step's text."""
        return f"assign {self.resource.label} to {self.profile.name}"

    def done(self, _shown: Shown) -> bool:
        """Never: the profile field compares instead."""
        return False


@dataclass(frozen=True)
class CreateAddressGroup:
    """Create an address group with these prefixes."""

    phase: ClassVar[Phase] = "build"
    writes: ClassVar[FieldPath | None] = None
    created: ClassVar[Created | None] = "whole"
    verified_by: ClassVar[VerifiedBy] = "created"
    resource: ResourceKey
    prefixes: tuple[IPv4Network, ...]

    def needs(self) -> frozenset[ResourceKey]:
        """None."""
        return frozenset()

    def describe(self) -> str:
        """The step's text."""
        return f"create {self.resource.label}"

    def done(self, _shown: Shown) -> bool:
        """Never: a reading shows the group instead."""
        return False


@dataclass(frozen=True)
class UpdateAddressGroup:
    """Replace an address group's prefixes."""

    phase: ClassVar[Phase] = "build"
    writes: ClassVar[FieldPath | None] = ("prefixes",)
    created: ClassVar[Created | None] = None
    verified_by: ClassVar[VerifiedBy] = "written"
    resource: ResourceKey
    prefixes: tuple[IPv4Network, ...]

    def needs(self) -> frozenset[ResourceKey]:
        """None."""
        return frozenset()

    def describe(self) -> str:
        """The step's text."""
        return f"update {self.resource.label}"

    def done(self, _shown: Shown) -> bool:
        """Never: the prefixes field compares instead."""
        return False


@dataclass(frozen=True)
class _Delete:
    phase: ClassVar[Phase] = "remove"
    writes: ClassVar[FieldPath | None] = None
    created: ClassVar[Created | None] = None
    verified_by: ClassVar[VerifiedBy] = "deleted"
    resource: ResourceKey

    def needs(self) -> frozenset[ResourceKey]:
        """None."""
        return frozenset()

    def describe(self) -> str:
        """The step's text."""
        return f"delete {self.resource.label}"

    def done(self, _shown: Shown) -> bool:
        """Never: a reading shows the resource gone instead."""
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


class OperationRecord(Protocol):
    """What the engine knows about an operation, besides its call."""

    phase: ClassVar[Phase]
    writes: ClassVar[FieldPath | None]
    created: ClassVar[Created | None]
    verified_by: ClassVar[VerifiedBy]

    @property
    def resource(self) -> ResourceKey:
        """The resource the call acts on."""
        ...

    def needs(self) -> frozenset[ResourceKey]:
        """The other resources the call refers to."""
        ...

    def describe(self) -> str:
        """The text of the step that makes the call."""
        ...

    def done(self, shown: Shown, /) -> bool:
        """Whether *shown*, what a reading shows done, already holds the effect."""
        ...


def _recorded(op: Operation) -> OperationRecord:
    return op


def is_create(op: Operation) -> TypeIs[Create]:
    """Whether *op* creates its resource."""
    return isinstance(op, CREATES)


def is_delete(op: Operation) -> TypeIs[Delete]:
    """Whether *op* deletes its resource."""
    return isinstance(op, DELETES)


def phase_of(op: Operation) -> Phase:
    """Whether *op* builds or removes."""
    return _recorded(op).phase


def needs(op: Operation) -> frozenset[ResourceKey]:
    """The other resources *op* refers to."""
    return _recorded(op).needs()


def describe(op: Operation) -> str:
    """The text of the step that makes *op*'s call."""
    return _recorded(op).describe()
