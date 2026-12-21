"""Durable operation evidence, independent of transport payloads."""

from dataclasses import dataclass
from enum import StrEnum
from typing import Literal
from uuid import UUID

from pyvelo.config.compiler.actions import Bind, Operation
from pyvelo.config.compiler.baseline import Binding, BoundClaim, ChildBinding, Previous
from pyvelo.config.compiler.binding import with_children
from pyvelo.config.compiler.coverage import ReadScope, Unit
from pyvelo.config.compiler.envelopes import Witness
from pyvelo.config.compiler.keys import Entity, Slot, Tenant
from pyvelo.config.compiler.publish.contract import Answer
from pyvelo.config.snapshot import Module
from pyvelo.core.identity import AddressGroupIdentity


@dataclass(frozen=True, slots=True)
class RunId:
    """One approved run within a tenant."""

    tenant: Tenant
    value: UUID


@dataclass(frozen=True, slots=True)
class AttemptKey:
    """A distinct dispatch attempt, even when the operation repeats."""

    run: RunId
    occurrence: int
    number: int

    def __post_init__(self) -> None:
        """Require positive occurrence and attempt ordinals."""
        if any(type(i) is not int or i < 1 for i in (self.occurrence, self.number)):
            raise ValueError("Invalid attempt coordinates")


@dataclass(frozen=True, slots=True)
class RecoveryApproval:
    """An authenticated, single-use decision for one unresolved dispatch."""

    key: AttemptKey
    revision: int
    expires_at: int
    proof: UUID


@dataclass(frozen=True, slots=True)
class BindCreated(RecoveryApproval):
    """Approve the exact independently identified object for field management."""

    identity: AddressGroupIdentity


@dataclass(frozen=True, slots=True)
class ConfirmAbsent(RecoveryApproval):
    """Attest that processing ended without an effect, independently of inventory."""


type Resolution = BindCreated | ConfirmAbsent


@dataclass(frozen=True, slots=True)
class TerminalReceipt:
    """Independent confirmation that this exact dispatch cannot take effect."""

    key: AttemptKey
    proof: UUID
    sending_at: float
    observed_at: float
    outcome: Literal["rejected", "canceled"]


@dataclass(frozen=True, slots=True)
class RecoveryEvidence:
    """Authenticated decisions and independently obtained processing results."""

    approvals: frozenset[Resolution] = frozenset()
    receipts: frozenset[TerminalReceipt] = frozenset()

    def terminal(
        self, attempt: "Attempt", approval: ConfirmAbsent, now: float
    ) -> TerminalReceipt | None:
        """A local timeout or a negative listing supplies no processing result."""
        sent = attempt.sending_at
        if (
            sent is None
            or approval not in self.approvals
            or approval.key != attempt.key
        ):
            return None
        return next(
            (
                r
                for r in self.receipts
                if r.key == attempt.key
                and r.proof == approval.proof
                and r.sending_at == sent
                and r.outcome in ("rejected", "canceled")
                and max(sent, attempt.answered_at or sent) < r.observed_at <= now
            ),
            None,
        )


@dataclass(frozen=True, slots=True)
class OutsideEdit:
    """A changed neighboring module, without any of its contents."""

    unit: Unit
    module: Module | None
    before: str
    after: str


class Stage(StrEnum):
    """A committed boundary in the delivery protocol."""

    PREPARED = "prepared"
    SENDING = "sending"
    ANSWERED = "answered"
    UNCERTAIN = "uncertain"
    DIVERGENT = "divergent"
    UNSENT = "unsent"
    ABSENT = "absent"
    VERIFIED = "verified"
    RECORDED = "recorded"


@dataclass(frozen=True, slots=True)
class Expectation:
    """A guarded effect, with fingerprints in place of protected fragments."""

    entity: Entity
    preimage: str
    postimage: str
    outputs: tuple[Bind, ...]
    claims: tuple[BoundClaim, ...]
    unit: Unit | None = None
    protected: str = ""
    pins: tuple[Binding, ...] = ()
    skipped: bool = False
    releases: tuple[Slot, ...] = ()
    acquired: tuple[Binding, ...] = ()
    capabilities: str = ""
    source: str = ""
    unkeyed: tuple[tuple[bool, ...], ...] = ()
    operation: Operation | None = None
    scope: ReadScope | None = None
    goals: tuple[BoundClaim, ...] = ()
    neighbors: tuple[Witness, ...] = ()


@dataclass(frozen=True, slots=True)
class Attempt:
    """Recoverable dispatch intent and the sanitized answer, if received."""

    key: AttemptKey
    expected: Expectation
    stage: Stage = Stage.PREPARED
    answer: Answer | None = None
    sending_at: float | None = None
    answered_at: float | None = None

    def can_resolve(self, approval: Resolution) -> bool:
        """Only terminal absence evidence can clear an explicit negative answer."""
        if self.stage == Stage.PREPARED or self.expected.skipped:
            return False
        if not self.answer or self.answer.status == "lost":
            return True
        return isinstance(approval, ConfirmAbsent) and (
            self.answer.status in ("refused", "conflict")
            or (self.answer.status == "confirmed" and self.answer.rows == 0)
        )

    def permits(self, stage: Stage, *, answer: Answer | None, recovery: bool) -> bool:
        """Forbid replay, including any dispatch by a recovery lease."""
        if stage == Stage.UNSENT:
            return self.stage == Stage.PREPARED
        if recovery:
            return False
        if stage == Stage.SENDING:
            return self.stage == Stage.PREPARED and not self.expected.skipped
        if stage == Stage.ANSWERED and answer:
            if answer.status == "skipped":
                return self.stage == Stage.PREPARED and self.expected.skipped
            return self.stage == Stage.SENDING
        return stage in (Stage.UNCERTAIN, Stage.DIVERGENT) and self.stage in (
            Stage.SENDING,
            Stage.ANSWERED,
        )

    def accepts(
        self, result: "Verified", *, recovery: bool, approval: BindCreated | None = None
    ) -> bool:
        """Require the anticipated binding and an eligible verification boundary."""
        if not result.witness or self.stage == Stage.PREPARED:
            return False
        if not recovery and (
            self.stage != Stage.ANSWERED
            or self.answer is None
            or self.answer.status not in ("confirmed", "module_updated", "skipped")
            or self.answer.rows == 0
        ):
            return False
        facts = {
            (p.slot, p.predicate)
            for p in (*result.previous, *result.progress, *result.restored)
        }
        wanted = (with_children(c, result.children) for c in self.expected.claims)
        if any((c.slot, c.claim.predicate) not in facts for c in wanted):
            return False
        return (
            self._accepts_bindings(result, approval)
            if recovery or not approval
            else False
        )

    def _accepts_bindings(
        self, result: "Verified", approval: BindCreated | None
    ) -> bool:
        created = tuple(p for p in result.bindings if p.custody)
        if approval:
            matches = tuple(
                p for p in result.bindings if p.entity == self.expected.entity
            )
            return (
                approval.key == self.key
                and bool(self.expected.outputs)
                and all(b.entity == self.expected.entity for b in self.expected.outputs)
                and not created
                and len(matches) == 1
                and matches[0].external.resolver_identity == approval.identity
                and (not self.answer or self.answer.status == "lost")
            )
        if not self.expected.outputs:
            return not created
        if len(created) != 1 or not self.answer:
            return False
        identity = created[0].external.resolver_identity
        return (
            created[0].entity == self.expected.entity
            and all(b.entity == created[0].entity for b in self.expected.outputs)
            and isinstance(identity, AddressGroupIdentity)
            and self.answer.status == "confirmed"
            and identity.id == self.answer.created_id
        )


@dataclass(frozen=True, slots=True)
class Obligation:
    """An approved temporary effect that must be restored by its deadline."""

    key: str
    effect: Previous
    deadline: int
    restore: BoundClaim


@dataclass(frozen=True, slots=True)
class Verified:
    """Only the verified semantic portion of a publication receipt."""

    witness: str
    bindings: tuple[Binding, ...] = ()
    previous: tuple[Previous, ...] = ()
    released: tuple[Slot, ...] = ()
    progress: tuple[Previous, ...] = ()
    obligations: tuple[Obligation, ...] = ()
    children: tuple[ChildBinding, ...] = ()
    restored: tuple[Previous, ...] = ()
    outside_edits: tuple[OutsideEdit, ...] = ()
