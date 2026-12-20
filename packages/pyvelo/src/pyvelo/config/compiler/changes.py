"""Reviewable comparison evidence and proposed ownership changes."""

from dataclasses import dataclass
from typing import Literal

from pyvelo.config.compiler.baseline import Binding, BoundClaim, Previous
from pyvelo.config.compiler.claims import Claim, Predicate
from pyvelo.config.compiler.coverage import Need
from pyvelo.config.compiler.graph import Graph
from pyvelo.config.compiler.impact import Impact
from pyvelo.config.compiler.issues import Issue, Origin
from pyvelo.config.compiler.keys import Entity, Slot
from pyvelo.config.compiler.losses import LossReport
from pyvelo.config.compiler.values import Fact

type Outcome = Literal[
    "preserve", "release", "hold", "converged", "acquire", "apply", "drift", "conflict"
]


@dataclass(frozen=True, slots=True)
class Decision:
    """One comparison, retaining the evidence even when held."""

    outcome: Outcome
    previous: Previous | None
    wanted: Claim | None
    observed: Fact
    progress: Previous | None = None

    @property
    def blocked(self) -> bool:
        """Whether an unresolved decision prevents applying this change."""
        return self.outcome in ("hold", "drift", "conflict")


@dataclass(frozen=True, slots=True)
class OwnerEdit:
    """A contributor change independent of any publication."""

    slot: Slot
    predicate: Predicate
    before: tuple[Origin, ...]
    after: tuple[Origin, ...]


@dataclass(frozen=True, slots=True)
class Assessment:
    """One independent predicate on a generation-bound slot."""

    slot: Slot
    decision: Decision

    @property
    def owner_edit(self) -> OwnerEdit | None:
        """Expose both releases and changes in shared ownership."""
        old = self.decision.previous
        new = self.decision.wanted
        before = old.origins if old else ()
        after = new.origins if new else ()
        if self.decision.blocked:
            return None
        if new is not None:
            if {o.part for o in before} == {o.part for o in after}:
                return None
            return OwnerEdit(self.slot, new.predicate, before, after)
        if old is not None:
            return OwnerEdit(self.slot, old.predicate, before, after)
        return None


@dataclass(frozen=True, slots=True)
class LedgerEdits:
    """Proposed ownership, verified acquisitions and symbolic allocations."""

    owners: tuple[OwnerEdit, ...]
    bindings: tuple[Binding, ...]
    allocations: tuple[Entity, ...]


@dataclass(frozen=True, slots=True)
class ChangeSet:
    """A read-only candidate graph with its preservation and review requirements."""

    target: Graph
    decisions: tuple[Assessment, ...]
    goals: tuple[BoundClaim, ...]
    protected: frozenset[Slot]
    losses: LossReport
    impact: Impact
    ledger_edits: LedgerEdits
    issues: tuple[Issue, ...]
    missing: tuple[Need, ...]
    observed: Graph
    before: Graph

    @property
    def blocked(self) -> bool:
        """Whether this proposal requires evidence or resolution before planning."""
        return bool(
            self.missing
            or not self.losses.allowed
            or any(i.blocking for i in self.issues)
            or any(d.decision.blocked for d in self.decisions)
        )
