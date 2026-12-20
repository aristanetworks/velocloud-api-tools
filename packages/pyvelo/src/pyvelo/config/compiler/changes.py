"""Reviewable comparison evidence and proposed ownership changes."""

from dataclasses import dataclass
from typing import Literal

from pyvelo.config.compiler.baseline import Previous
from pyvelo.config.compiler.claims import Claim, Predicate
from pyvelo.config.compiler.issues import Origin
from pyvelo.config.compiler.keys import Slot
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
