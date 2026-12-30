"""A profile's hub role calls: listing a hub on a segment and its backhaul role."""

from abc import ABC
from dataclasses import dataclass
from typing import ClassVar, TypeIs, override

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
class _Role(OperationRecord, ABC):
    writes: ClassVar[FieldPath | None] = None
    created: ClassVar[Created | None] = None
    verified_by: ClassVar[VerifiedBy] = "shown"
    rights: ClassVar[frozenset[Right]] = frozenset({Right("UPDATE", "EDGE")})
    resource: ResourceKey
    hub: ResourceKey
    segment: str

    @override
    def needs(self) -> frozenset[ResourceKey]:
        return frozenset({self.hub})

    def _text(self, verb: str) -> str:
        return f"{verb} {self.hub.name} on {self.resource.label} ({self.segment})"


@dataclass(frozen=True)
class EnableHub(_Role):
    """List a hub on the profile's segment; done when it has an edgeHub object."""

    phase: ClassVar[Phase] = "build"

    @override
    def describe(self) -> str:
        return self._text("enable hub")

    @override
    def done(self, shown: Shown) -> bool:
        return self in shown


@dataclass(frozen=True)
class EnableBackhaul(_Role):
    """Give a listed hub the backhaul role; done when its edgeHub object has it."""

    phase: ClassVar[Phase] = "build"

    @override
    def describe(self) -> str:
        return self._text("enable backhaul")

    @override
    def done(self, shown: Shown) -> bool:
        return self in shown


@dataclass(frozen=True)
class DisableBackhaul(_Role):
    """Take the backhaul role from a hub; done when no edgeHub object gives it."""

    phase: ClassVar[Phase] = "remove"

    @override
    def describe(self) -> str:
        return self._text("disable backhaul")

    @override
    def done(self, shown: Shown) -> bool:
        return EnableBackhaul(self.resource, self.hub, self.segment) not in shown


type HubRole = EnableHub | EnableBackhaul | DisableBackhaul


def is_hub_role(operation: object) -> TypeIs[HubRole]:
    """Whether *operation* is a hub role call."""
    return isinstance(operation, _Role)
