"""Reviewable comparison evidence and proposed ownership changes."""

from dataclasses import dataclass
from typing import Literal

from pyvelo.config.compiler.baseline import Binding, BoundClaim, Previous
from pyvelo.config.compiler.claims import Claim, Missing, Predicate
from pyvelo.config.compiler.coverage import Need
from pyvelo.config.compiler.graph import Graph
from pyvelo.config.compiler.impact import Impact
from pyvelo.config.compiler.issues import Issue, Origin
from pyvelo.config.compiler.keys import (
    Address,
    Entity,
    External,
    Facet,
    Path,
    Slot,
    Subject,
)
from pyvelo.config.compiler.values import Fact, Known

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
    restoration_only: bool = False

    @property
    def owner_edit(self) -> OwnerEdit | None:
        """Expose both releases and changes in shared ownership."""
        old = self.decision.previous
        new = None if self.restoration_only else self.decision.wanted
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
class Loss:
    """An old value whose disappearance requires independent permission."""

    subject: Subject
    path: Path
    cause: Slot
    previous_witness: Known
    row_witness: Known

    def matches(self, claim: Claim) -> bool:
        """Only the precise field on a bound owner may be cleared."""
        return (
            isinstance(self.subject, Entity)
            and claim.address == Address(self.subject.key, self.path, Facet.VALUE)
            and isinstance(claim.predicate, Missing)
        )


@dataclass(frozen=True, slots=True)
class LossReport:
    """Incomplete evidence and missing authorizations independently block loss."""

    required: tuple[Loss, ...]
    missing: tuple[Loss, ...]
    unread: frozenset[Slot]
    selectors: tuple[External, ...]
    incomplete: bool

    @property
    def allowed(self) -> bool:
        """Whether all discovered losses have valid explicit permission."""
        return not (self.missing or self.unread or self.selectors or self.incomplete)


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

    def claims_for(self, entity: Entity | None) -> tuple[BoundClaim, ...]:
        """Collect all reviewed predicates for one owner or the full settlement."""
        return tuple(
            BoundClaim(a.slot, a.decision.wanted)
            for a in self.decisions
            if a.decision.wanted and (entity is None or a.slot.owner == entity)
        )
