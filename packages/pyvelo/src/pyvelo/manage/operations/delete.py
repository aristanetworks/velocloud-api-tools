"""Operations that delete their resource; every one states the same record."""

from abc import ABC
from dataclasses import dataclass
from typing import ClassVar, Final, override

from pyvelo.manage.flatten import FieldPath
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.operations.record import (
    Created,
    OperationRecord,
    Phase,
    Shown,
    VerifiedBy,
)
from pyvelo.manage.rights import Right


@dataclass(frozen=True)
class _Delete(OperationRecord, ABC):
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

    rights: ClassVar[frozenset[Right]] = frozenset({Right("DELETE", "EDGE")})


@dataclass(frozen=True)
class DeleteProfile(_Delete):
    """Delete the profile."""

    rights: ClassVar[frozenset[Right]] = frozenset(
        {Right("DELETE", "ENTERPRISE_PROFILE")}
    )


@dataclass(frozen=True)
class DeleteAddressGroup(_Delete):
    """Delete the address group."""

    rights: ClassVar[frozenset[Right]] = frozenset({Right("DELETE", "OBJECT_GROUP")})


@dataclass(frozen=True)
class DeleteServiceGroup(_Delete):
    """Delete the service group."""

    rights: ClassVar[frozenset[Right]] = frozenset({Right("DELETE", "OBJECT_GROUP")})


type Delete = DeleteEdge | DeleteProfile | DeleteAddressGroup | DeleteServiceGroup

DELETES: Final = (DeleteEdge, DeleteProfile, DeleteAddressGroup, DeleteServiceGroup)
