"""Typed inputs and results for each declared publication."""

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Literal

from pyvelo.client.schemas.configuration import (
    AnyConfigurationModule,
    UpdateConfigurationModule,
)
from pyvelo.client.schemas.enterprise import InsertObjectGroup, UpdateObjectGroup
from pyvelo.config.compiler.actions import Candidate, Condition, Footprint, Occurrence
from pyvelo.config.compiler.baseline import Binding, BoundClaim, ChildBinding
from pyvelo.config.compiler.changes import ChangeSet
from pyvelo.config.compiler.coverage import ReadScope
from pyvelo.config.compiler.envelopes import Reading
from pyvelo.config.compiler.graph import Graph
from pyvelo.config.compiler.keys import Entity
from pyvelo.config.compiler.publish import Hold, Output, VerifiedBindings
from pyvelo.core.identity import AddressGroupIdentity
from pyvelo.core.json import Json

type Request = InsertObjectGroup | UpdateObjectGroup | UpdateConfigurationModule


@dataclass(frozen=True, slots=True, repr=False)
class GroupImage:
    """The expected contents independent of a create response."""

    name: str
    data: list[Json]
    identity: AddressGroupIdentity | None


@dataclass(frozen=True, slots=True, repr=False)
class Postimage:
    """The proposed data and association expansion."""

    data: dict[str, Json]
    refs: dict[str, Json] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class Answer:
    """The transport outcome, separate from the evidence of storage."""

    status: Literal[
        "confirmed", "module_updated", "conflict", "refused", "lost", "skipped"
    ]
    rows: int | None = None
    created_id: int | None = None

    @classmethod
    def module(cls, result: AnyConfigurationModule | None) -> "Answer":
        """The client checks conflicts before returning None."""
        if result is not None:
            raise ValueError("Expected a row-count response")
        return cls("module_updated")


type Divergence = Literal[
    "conflict", "refused", "association_lost", "outside_edit", "postcondition"
]


@dataclass(frozen=True, slots=True)
class Divergent:
    """A conflict or an observed mismatch requires reconciliation."""

    reason: Divergence
    refresh: Footprint


type Uncertainty = Literal["unverified", "lost"]


@dataclass(frozen=True, slots=True)
class Uncertain:
    """A potentially dispatched operation without sufficient independent evidence."""

    reason: Uncertainty
    refresh: Footprint


@dataclass(frozen=True, slots=True, repr=False)
class Visit:
    """Semantic obligations and transient protected fragments for one visit."""

    step: Occurrence
    pins: tuple[Binding, ...]
    before: Graph
    image: GroupImage | Postimage
    skipped: bool

    @property
    def footprint(self) -> Footprint:
        """Include downstream consumers even for conflict responses."""
        return self.step.candidate.footprint

    @property
    def claims(self) -> frozenset[Condition]:
        """Check both direct effects and independently declared remote conditions."""
        return self.step.projected_after.union(self.step.candidate.verification)


@dataclass(frozen=True, slots=True, repr=False)
class Rendered:
    """A transient image and the request needed to reach it, if any."""

    image: GroupImage | Postimage
    request: Request | None
    projected: Reading | None = None


@dataclass(frozen=True, slots=True)
class Publisher:
    """Physical lowering, independent readback and graph predicates for a variant."""

    editor: Callable[
        [Occurrence, Reading, VerifiedBindings, ChangeSet], Rendered | Hold
    ]
    readback: Callable[[Visit, Answer, Reading], Output | Divergent | Uncertain | None]
    matches: Callable[[frozenset[Condition], Graph, Entity], bool]
    scope: Callable[[Candidate], ReadScope | None] = lambda _candidate: None
    children: (
        Callable[[tuple[BoundClaim, ...], Graph, Entity], tuple[ChildBinding, ...]]
        | None
    ) = None
    requires_exclusive: bool = False
