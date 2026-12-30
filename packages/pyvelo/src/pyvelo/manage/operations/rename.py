"""Operations that rename a resource in place; every one states the same record."""

from abc import ABC
from collections.abc import Mapping
from dataclasses import dataclass
from typing import ClassVar, Final, override

from pyvelo.manage.flatten import FieldPath
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.model.common import NAME
from pyvelo.manage.operations.record import (
    Created,
    OperationRecord,
    Phase,
    Shown,
    VerifiedBy,
)
from pyvelo.manage.ownership import Kind
from pyvelo.manage.rights import Right


@dataclass(frozen=True)
class _Rename(OperationRecord, ABC):
    phase: ClassVar[Phase] = "build"
    writes: ClassVar[FieldPath | None] = NAME
    created: ClassVar[Created | None] = None
    verified_by: ClassVar[VerifiedBy] = "renamed"
    resource: ResourceKey
    """The resource under its new name."""
    old: str
    """The name the VCO shows before the call."""

    @override
    def needs(self) -> frozenset[ResourceKey]:
        return frozenset()

    @override
    def describe(self) -> str:
        return f"rename {self.resource.kind} {self.old} to {self.resource.name}"

    @override
    def done(self, shown: Shown) -> bool:
        return False


@dataclass(frozen=True)
class RenameProfile(_Rename):
    """Rename the profile."""

    rights: ClassVar[frozenset[Right]] = frozenset(
        {Right("UPDATE", "ENTERPRISE_PROFILE")}
    )


@dataclass(frozen=True)
class RenameEdge(_Rename):
    """Rename the edge."""

    rights: ClassVar[frozenset[Right]] = frozenset({Right("UPDATE", "EDGE")})


@dataclass(frozen=True)
class RenameAddressGroup(_Rename):
    """Rename the address group."""

    rights: ClassVar[frozenset[Right]] = frozenset({Right("UPDATE", "OBJECT_GROUP")})


@dataclass(frozen=True)
class RenameServiceGroup(_Rename):
    """Rename the service group."""

    rights: ClassVar[frozenset[Right]] = frozenset({Right("UPDATE", "OBJECT_GROUP")})


type Rename = RenameProfile | RenameEdge | RenameAddressGroup | RenameServiceGroup

RENAMES: Final[Mapping[Kind, type[Rename]]] = {
    "Profile": RenameProfile,
    "Edge": RenameEdge,
    "AddressGroup": RenameAddressGroup,
    "ServiceGroup": RenameServiceGroup,
}
