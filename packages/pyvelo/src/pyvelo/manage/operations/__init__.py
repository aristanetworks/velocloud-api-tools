"""Operations in user terms; each sends one call, and its class is its record.

Family: create, change, rename or delete, by what the call does to the resource;
each family has its module, and the hub role calls theirs. A class states every cell
of its record (record.py); none has a default.
"""

from dataclasses import dataclass
from typing import Final, TypeAliasType, TypeIs, get_args

from pyvelo.manage.model import ResourceKey
from pyvelo.manage.operations.change import (
    GROUP_UPDATES,
    AssignProfile,
    GroupUpdate,
    SetDeviceSecretsOff,
    UpdateAddressGroupDomains,
    UpdateAddressGroupPrefixes,
    UpdateServiceGroupIcmp,
    UpdateServiceGroupIcmpv6,
    UpdateServiceGroupTcp,
    UpdateServiceGroupUdp,
)
from pyvelo.manage.operations.create import CREATES, Create
from pyvelo.manage.operations.delete import DELETES, Delete
from pyvelo.manage.operations.record import Phase
from pyvelo.manage.operations.rename import RENAMES, Rename
from pyvelo.manage.operations.roles import DisableBackhaul, EnableBackhaul, EnableHub


@dataclass(frozen=True)
class Refused:
    """A change the engine will not make, with the reason."""

    resource: ResourceKey
    reason: str


type Change = (
    SetDeviceSecretsOff
    | AssignProfile
    | UpdateAddressGroupPrefixes
    | UpdateAddressGroupDomains
    | UpdateServiceGroupTcp
    | UpdateServiceGroupUdp
    | UpdateServiceGroupIcmp
    | UpdateServiceGroupIcmpv6
    | EnableHub
    | EnableBackhaul
    | DisableBackhaul
)
type Operation = Create | Change | Rename | Delete
type Outcomes = list[Operation | Refused]

_RENAMES: Final = tuple(RENAMES.values())


def classes_of(family: TypeAliasType) -> frozenset[type[Operation]]:
    """The operation classes that *family*, a union of operations, names."""
    found = set[type[Operation]]()
    for member in get_args(family.__value__):
        found |= classes_of(member) if isinstance(member, TypeAliasType) else {member}
    return frozenset(found)


def is_create(op: Operation) -> TypeIs[Create]:
    """Whether *op* creates its resource."""
    return isinstance(op, CREATES)


def is_delete(op: Operation) -> TypeIs[Delete]:
    """Whether *op* deletes its resource."""
    return isinstance(op, DELETES)


def is_rename(op: Operation) -> TypeIs[Rename]:
    """Whether *op* renames its resource."""
    return isinstance(op, _RENAMES)


def is_group_update(op: Operation) -> TypeIs[GroupUpdate]:
    """Whether *op* replaces fields of an object group that exists."""
    return isinstance(op, GROUP_UPDATES)


def phase_of(op: Operation) -> Phase:
    """Whether *op* builds or removes."""
    return op.phase


def needs(op: Operation) -> frozenset[ResourceKey]:
    """The other resources *op* refers to."""
    return op.needs()


def describe(op: Operation) -> str:
    """The text of the step that makes *op*'s call."""
    return op.describe()
