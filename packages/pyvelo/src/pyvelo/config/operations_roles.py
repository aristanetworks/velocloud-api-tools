"""A profile's hub role calls: listing a hub on a segment and its backhaul role."""

from collections.abc import Collection
from dataclasses import dataclass
from typing import ClassVar

from pyvelo.config.flatten import FieldPath
from pyvelo.config.model import ResourceKey
from pyvelo.config.operation_terms import Created, Phase, VerifiedBy


@dataclass(frozen=True)
class _Role:
    writes: ClassVar[FieldPath | None] = None
    created: ClassVar[Created | None] = None
    verified_by: ClassVar[VerifiedBy] = "shown"
    verb: ClassVar[str]
    resource: ResourceKey
    hub: ResourceKey
    segment: str

    def needs(self) -> frozenset[ResourceKey]:
        """The hub."""
        return frozenset({self.hub})

    def describe(self) -> str:
        """The step's text."""
        return f"{self.verb} {self.hub.name} on {self.resource.label} ({self.segment})"


@dataclass(frozen=True)
class EnableHub(_Role):
    """List a hub on the profile's segment."""

    phase: ClassVar[Phase] = "build"
    verb: ClassVar[str] = "enable hub"

    def done(self, shown: Collection[object]) -> bool:
        """Whether the segment has an edgeHub object for the hub."""
        return self in shown


@dataclass(frozen=True)
class EnableBackhaul(_Role):
    """Give a listed hub the backhaul role."""

    phase: ClassVar[Phase] = "build"
    verb: ClassVar[str] = "enable backhaul"

    def done(self, shown: Collection[object]) -> bool:
        """Whether the hub's edgeHub object has backhaul."""
        return self in shown


@dataclass(frozen=True)
class DisableBackhaul(_Role):
    """Take the backhaul role from a hub."""

    phase: ClassVar[Phase] = "remove"
    verb: ClassVar[str] = "disable backhaul"

    def done(self, shown: Collection[object]) -> bool:
        """Whether no edgeHub object for the hub has backhaul, or there is none."""
        return EnableBackhaul(self.resource, self.hub, self.segment) not in shown
