"""Serialize tenant ownership and bind custody to one verified generation."""

import sqlite3
from collections.abc import Callable, Generator
from contextlib import contextmanager
from dataclasses import dataclass, replace
from hashlib import sha256
from pathlib import Path
from time import time
from types import TracebackType
from typing import Final, Literal, Self
from uuid import UUID

from pyvelo.config.compiler.baseline import (
    Baseline,
    Binding,
    BoundClaim,
    ChildBinding,
    Previous,
)
from pyvelo.config.compiler.claims import Equals
from pyvelo.config.compiler.compare import claim_unit, covers_slot, satisfies
from pyvelo.config.compiler.journal import (
    Attempt,
    AttemptKey,
    BindCreated,
    ConfirmAbsent,
    Expectation,
    OutsideEdit,
    RecoveryEvidence,
    Resolution,
    RunId,
    Stage,
    Verified,
)
from pyvelo.config.compiler.keys import Entity, External, Slot, Tenant
from pyvelo.config.compiler.publish.contract import Answer
from pyvelo.config.compiler.read_registry import inventory_reader
from pyvelo.config.compiler.storage import connect, decode, encode, transaction
from pyvelo.config.compiler.values import Known, Value
from pyvelo.core.identity import SegmentIdentity

type Purpose = Literal["read", "verify", "probe", "write"]

_CALL_LIMIT: Final = 45
_WINDOW: Final = 5.0
_LEASE_SECONDS: Final = 90


@dataclass(frozen=True, slots=True)
class CallSlot:
    """A durable upper bound on the handoff time for one call."""

    number: int
    deadline: float


def _local(value: Value, tenant: Tenant) -> bool:
    if isinstance(value, (External, Entity)):
        return value.tenant == tenant
    if isinstance(value, (tuple, frozenset)):
        return all(_local(x, tenant) for x in value)
    return True


class Busy(Exception):  # noqa: N818 (a lease contention outcome)
    """A lease, authority boundary or generation prevents this transition."""


class OverdueError(Busy):
    """A temporary effect must be restored before unrelated writes."""


class LeaseExpiredError(Busy):
    """The writer no longer holds an unexpired fencing token."""


@dataclass(frozen=True, slots=True)
class Lease:
    """A fencing token at one tenant revision."""

    tenant: Tenant
    workspace: str
    owner: str
    token: int
    revision: int
    recovery: RunId | None = None


@dataclass(slots=True)
class CallWindow:
    """A rolling allowance shared by transports using this database."""

    _db: sqlite3.Connection

    def reserve_call(
        self,
        connection: str,
        clock: Callable[[], float],
        guard: Callable[[], None] | None,
        *,
        purpose: Purpose,
        check_only: bool = False,
    ) -> tuple[float, CallSlot | None]:
        """Charge the installation window atomically or return the remaining delay."""
        connection = sha256(connection.encode()).hexdigest()
        with transaction(self._db):
            now = clock()
            self._db.execute(
                "DELETE FROM calls WHERE connection=? AND sent<=?",
                (connection, now - _WINDOW),
            )
            count, first = self._db.execute(
                "SELECT count(*),min(sent) FROM calls WHERE connection=?", (connection,)
            ).fetchone()
            if count >= _CALL_LIMIT - int(purpose != "verify") - int(purpose == "read"):
                return float(first) + _WINDOW - now, None
            if guard:
                guard()
            if check_only:
                return 0, None
            # Keep a conservative bound if the process dies before reporting handoff.
            deadline = clock() + _WINDOW
            row = self._db.execute(
                "INSERT INTO calls(connection,sent) VALUES(?,?) RETURNING id",
                (connection, deadline),
            ).fetchone()
            return 0, CallSlot(row[0], deadline)

    def settle_call(self, slot: CallSlot) -> None:
        """Tighten a reservation only after the transport has taken the call."""
        with transaction(self._db):
            self._db.execute(
                "UPDATE calls SET sent=min(sent,?) WHERE id=?",
                (slot.deadline, slot.number),
            )


@dataclass(slots=True)
class Ledger(CallWindow):
    """One synchronous owner of a connection to the installation ledger."""

    workspace: str
    clock: Callable[[], float]

    def __enter__(self) -> Self:
        """Keep the connection open for the caller's operations."""
        return self

    def __exit__(
        self,
        kind: type[BaseException] | None,
        error: BaseException | None,
        trace: TracebackType | None,
    ) -> None:
        """Release local resources without clearing an unexpired lease."""
        self.close()

    def close(self) -> None:
        """Disconnect from the shared store."""
        self._db.close()

    def snapshot(self, tenant: Tenant, *, require_settled: bool = False) -> Baseline:
        """Read a consistent view including competing authority."""
        key = encode(tenant)
        with transaction(self._db, write=False):
            row = self._db.execute(
                "SELECT revision FROM tenants WHERE tenant=?", (key,)
            ).fetchone()
            if not row:
                return Baseline(tenant, 0)
            pins = self._bindings(tenant)
            previous = tuple(
                decode(c, Previous)
                for (c,) in self._db.execute(
                    "SELECT DISTINCT claim FROM ownership WHERE tenant=?"
                    " AND workspace=? ORDER BY rowid",
                    (key, self.workspace),
                )
            )
            progress = tuple(
                decode(item, Previous)
                for (item,) in self._db.execute(
                    """SELECT fact FROM progress JOIN runs USING(tenant,run)
                WHERE tenant=? AND workspace=? AND superseded IS NULL""",
                    (key, self.workspace),
                )
            )
            obligations = tuple(claim for _, claim in self._obligations(key))
            children = tuple(
                decode(item, ChildBinding)
                for (item,) in self._db.execute(
                    "SELECT binding FROM children WHERE tenant=? AND workspace=?",
                    (key, self.workspace),
                )
            )
            attempts = self.pending(tenant)
            if require_settled and attempts:
                raise Busy
            pending = tuple(a.expected.entity for a in attempts if a.expected.outputs)
            return Baseline(
                tenant,
                row[0],
                pins,
                previous,
                self._owners(key),
                progress,
                obligations,
                pending,
                children=children,
            )

    def _bindings(self, tenant: Tenant) -> tuple[Binding, ...]:
        pins: list[Binding] = []
        for witness, holder, grant, parent in self._db.execute(
            """SELECT witness,custodian,grant_id,parent FROM bindings
            WHERE tenant=? AND state='live' ORDER BY rowid""",
            (encode(tenant),),
        ):
            if parent != str(tenant.logical_id):
                raise Busy
            managed = holder == self.workspace and bool(grant)
            pins.append(replace(decode(witness, Binding), custody=managed))
        return tuple(pins)

    def _obligations(
        self, key: str, *, foreign: bool = False, overdue: bool = False
    ) -> tuple[tuple[int, BoundClaim], ...]:
        return tuple(
            (row, decode(item, BoundClaim))
            for row, item in self._db.execute(
                """SELECT obligations.rowid,restoration FROM obligations JOIN runs
            USING(tenant,run) WHERE tenant=? AND (workspace<>?)=?
            AND resolution IS NULL AND (NOT ? OR obligations.deadline<=?)""",
                (key, self.workspace, foreign, overdue, self.clock()),
            )
        )

    def overdue(self, tenant: Tenant) -> tuple[BoundClaim, ...]:
        """Expose unpaid restoration work even after the permitted interval."""
        return tuple(c for _, c in self._obligations(encode(tenant), overdue=True))

    def check_restoration(self, tenant: Tenant, expected: Expectation) -> None:
        """After the deadline admit only a reviewed restoration or local proof."""
        if expected.skipped:
            return
        due = self.overdue(tenant)
        if not due:
            return
        repairs = {(c.slot, c.claim.predicate) for c in due}
        if (
            expected.outputs
            or not expected.goals
            or any(
                (c.slot, c.claim.predicate) not in repairs
                or c.slot.owner != expected.entity
                for c in expected.goals
            )
        ):
            raise OverdueError

    def _owners(self, key: str) -> tuple[Slot, ...]:
        return tuple(
            decode(s, Slot)
            for (s,) in self._db.execute(
                """SELECT address FROM ownership WHERE tenant=? AND workspace<>?
                UNION SELECT slot FROM progress JOIN runs USING(tenant,run)
                WHERE tenant=? AND workspace<>? AND superseded IS NULL""",
                (key, self.workspace, key, self.workspace),
            )
        ) + tuple(c.slot for _, c in self._obligations(key, foreign=True))

    def can_retire(self, workspace: str, entity: Entity) -> bool:
        """Require an exact live generation and its recorded custodian."""
        return (
            self._db.execute(
                "SELECT 1 FROM bindings WHERE tenant=? AND entity=?"
                " AND state='live' AND custodian=? AND parent=? AND grant_id<>''",
                (
                    encode(entity.tenant),
                    encode(entity),
                    workspace,
                    str(entity.tenant.logical_id),
                ),
            ).fetchone()
            is not None
        )

    def writer_deadline(self) -> int:
        """Leave time to persist an answer after a full client timeout."""
        return int(self.clock()) + _LEASE_SECONDS

    def acquire(
        self,
        tenant: Tenant,
        revision: int,
        owner: str,
        expires_at: int,
        *,
        recovery: RunId | None = None,
    ) -> Lease:
        """Fence stale readers even if a previous writer made no changes."""
        key = encode(tenant)
        with transaction(self._db):
            now = self.clock()
            pending = self.pending(tenant)
            if pending and (
                not recovery or any(a.key.run != recovery for a in pending)
            ):
                raise Busy
            if recovery and (
                recovery.tenant != tenant
                or not self._db.execute(
                    "SELECT 1 FROM runs WHERE tenant=? AND run=? AND workspace=?",
                    (key, str(recovery.value), self.workspace),
                ).fetchone()
            ):
                raise Busy
            if (
                not owner.strip()
                or type(revision) is not int
                or type(expires_at) is not int
                or expires_at <= now
            ):
                raise Busy
            self._db.execute("INSERT OR IGNORE INTO tenants(tenant) VALUES(?)", (key,))
            row = self._db.execute(
                """UPDATE tenants SET token=token+1,holder=?,deadline=?,
                workspace=?,recovery=?
                WHERE tenant=? AND revision=? AND deadline<=? RETURNING token""",
                (
                    owner,
                    expires_at,
                    self.workspace,
                    str(recovery.value) if recovery else None,
                    key,
                    revision,
                    now,
                ),
            ).fetchone()
            if not row:
                raise Busy
            return Lease(tenant, self.workspace, owner, row[0], revision, recovery)

    def _check(self, lease: Lease, *, exact: bool = True) -> str:
        key = encode(lease.tenant)
        row = self._db.execute(
            """SELECT revision FROM tenants WHERE tenant=? AND token=?
            AND holder=? AND workspace=? AND recovery IS ? AND deadline>?""",
            (
                key,
                lease.token,
                lease.owner,
                self.workspace,
                str(lease.recovery.value) if lease.recovery else None,
                self.clock(),
            ),
        ).fetchone()
        if (
            not row
            or lease.workspace != self.workspace
            or (exact and row[0] != lease.revision)
        ):
            raise LeaseExpiredError
        return key

    def check(self, lease: Lease) -> None:
        """Check the fence and data revision immediately before dispatch."""
        self._check(lease)

    def renew(self, lease: Lease, expires_at: int) -> None:
        """Extend only the unexpired holder's deadline."""
        with transaction(self._db):
            key = self._check(lease)
            self._db.execute(
                "UPDATE tenants SET deadline=max(deadline,?) WHERE tenant=?",
                (expires_at, key),
            )

    def release(self, lease: Lease) -> None:
        """Release the same token after any number of verified advances."""
        with transaction(self._db):
            key = self._check(lease, exact=False)
            self._db.execute(
                "UPDATE tenants SET holder=NULL,deadline=0 WHERE tenant=?", (key,)
            )

    @contextmanager
    def _write(self, lease: Lease) -> Generator[str]:
        try:
            with transaction(self._db):
                key = self._check(lease)
                yield key
                self._check(lease, exact=False)
        except sqlite3.IntegrityError as exc:
            raise Busy from exc

    def _pin(self, key: str, binding: Binding, *, grant: UUID | None = None) -> None:
        entity = binding.entity
        identity = binding.external.resolver_identity
        if (
            (binding.custody and not grant)
            or encode(entity.tenant) != key
            or binding.external.tenant != entity.tenant
            or not isinstance(identity, inventory_reader(entity.key.kind).identity)
        ):
            raise Busy
        native = binding.external.native_id
        logical = str(identity.logical_id) if identity.logical_id is not None else None
        self._db.execute(
            """INSERT INTO bindings(tenant,entity,kind,native,logical,
            segment,witness,custodian,parent,grant_id)
            VALUES(?,?,?,?,?,?,?,?,?,?)""",
            (
                key,
                encode(entity),
                entity.key.kind,
                native,
                logical,
                identity.segment_id if isinstance(identity, SegmentIdentity) else None,
                encode(binding),
                self.workspace if binding.custody else None,
                str(entity.tenant.logical_id),
                str(grant) if binding.custody else None,
            ),
        )

    @staticmethod
    def _overlap(slot: Slot, owners: tuple[Slot, ...]) -> bool:
        return any(covers_slot(s, slot) or covers_slot(slot, s) for s in owners)

    def _claim(
        self, key: str, record: Previous, revision: int, owners: tuple[Slot, ...]
    ) -> None:
        slot = record.slot
        if (
            encode(slot.owner.tenant) != key
            or not isinstance(slot.owner, Entity)
            or not self._db.execute(
                "SELECT 1 FROM bindings WHERE tenant=? AND entity=? AND state='live'",
                (key, encode(slot.owner)),
            ).fetchone()
            or (
                isinstance(record.verified, Known)
                and not _local(record.verified.value, slot.owner.tenant)
            )
            or not satisfies(record.predicate, record.verified)
            or self._overlap(slot, owners)
        ):
            raise Busy
        claim = encode(record)
        for part in {o.part for o in record.origins} or {""}:
            self._db.execute(
                "INSERT INTO ownership VALUES(?,?,?,?,?,?)",
                (
                    key,
                    self.workspace,
                    encode((part, claim_unit(record.predicate))),
                    encode(slot),
                    claim,
                    revision,
                ),
            )

    def adopt(
        self,
        lease: Lease,
        bindings: tuple[Binding, ...],
        previous: tuple[Previous, ...],
    ) -> int:
        """Import field-only pins and already verified ownership atomically."""
        with self._write(lease) as key:
            self._idle(lease)
            for pin in bindings:
                if pin.custody:
                    raise Busy
                self._pin(key, pin)
            owners = self._owners(key)
            for record in previous:
                self._claim(key, record, lease.revision + 1, owners)
            self._advance(lease)
        return lease.revision + 1

    def grant_custody(self, lease: Lease, pin: Binding, approval: UUID) -> int:
        """Record the caller-authenticated administrator grant for this exact pin."""
        with self._write(lease) as key:
            self._idle(lease)
            if not approval.int or any(
                s.owner == pin.entity for s in self._owners(key)
            ):
                raise Busy
            changed = self._db.execute(
                """UPDATE bindings SET custodian=?,grant_id=?
                WHERE tenant=? AND entity=? AND witness=? AND state='live'
                AND custodian IS NULL AND parent=?""",
                (
                    self.workspace,
                    str(approval),
                    key,
                    encode(pin.entity),
                    encode(pin),
                    str(lease.tenant.logical_id),
                ),
            )
            if not changed.rowcount:
                raise Busy
            self._advance(lease)
        return lease.revision + 1

    def _idle(self, lease: Lease) -> None:
        if lease.recovery or self.pending(lease.tenant):
            raise Busy

    def pending(self, tenant: Tenant) -> tuple[Attempt, ...]:
        """Return unresolved attempts, including sends with no durable answer."""
        rows = self._db.execute(
            """SELECT run,occurrence,number,intent,stage,answer,
            sending_at,answered_at FROM attempts
            WHERE tenant=? AND stage NOT IN ('recorded','unsent','absent')
            ORDER BY rowid""",
            (encode(tenant),),
        )
        return tuple(
            Attempt(
                AttemptKey(RunId(tenant, UUID(run)), occurrence, number),
                decode(intent, Expectation),
                Stage(stage),
                decode(answer, Answer) if answer else None,
                sent,
                received,
            )
            for run, occurrence, number, intent, stage, answer, sent, received in rows
        )

    def begin(
        self, lease: Lease, run: RunId, source: str, digest: str, approval: str
    ) -> None:
        """Bind the authorization scope and starting revision before preparation."""
        with self._write(lease) as key:
            self._idle(lease)
            if run.tenant != lease.tenant:
                raise Busy
            self._db.execute(
                "INSERT INTO runs VALUES(?,?,?,?,?,?,?,?,?,?)",
                (
                    key,
                    str(run.value),
                    self.workspace,
                    source,
                    digest,
                    lease.revision,
                    lease.revision,
                    approval,
                    "approved",
                    lease.token,
                ),
            )

    def finish(self, lease: Lease, run: RunId, *, stored: bool) -> None:
        """Close an approval so it can no longer authorize another preparation."""
        with self._write(lease) as tenant:
            if run.tenant != lease.tenant or (stored and self.pending(run.tenant)):
                raise Busy
            if not self._db.execute(
                """UPDATE runs SET status=? WHERE tenant=? AND run=?
                AND workspace=? AND token=? AND expected=? AND status='approved'""",
                (
                    "stored" if stored else "stopped",
                    tenant,
                    str(run.value),
                    self.workspace,
                    lease.token,
                    lease.revision,
                ),
            ).rowcount:
                raise Busy

    def prepare(self, lease: Lease, attempt: Attempt) -> None:
        """Commit one symbolic effect under the approved lease."""
        key = attempt.key
        with self._write(lease) as tenant:
            self._idle(lease)
            if (
                attempt.stage != Stage.PREPARED
                or attempt.answer is not None
                or key.run.tenant != lease.tenant
                or attempt.expected.entity.tenant != lease.tenant
            ):
                raise Busy
            self.check_restoration(lease.tenant, attempt.expected)
            inserted = self._db.execute(
                """INSERT INTO attempts(tenant,run,occurrence,number,stage,token,intent)
                SELECT tenant,run,?,?,'prepared',token,? FROM runs WHERE tenant=?
                AND run=? AND workspace=? AND expected=? AND token=?
                AND status='approved'
                AND NOT EXISTS (SELECT 1 FROM attempts a WHERE a.tenant=runs.tenant
                AND a.run=runs.run AND a.occurrence=? AND a.stage='recorded')""",
                (
                    key.occurrence,
                    key.number,
                    encode(attempt.expected),
                    tenant,
                    str(key.run.value),
                    self.workspace,
                    lease.revision,
                    lease.token,
                    key.occurrence,
                ),
            )
            if not inserted.rowcount:
                raise Busy

    def _current(self, lease: Lease, key: AttemptKey) -> Attempt:
        pending = self.pending(lease.tenant)
        if (
            len(pending) != 1
            or pending[0].key != key
            or (lease.recovery is not None and key.run != lease.recovery)
        ):
            raise Busy
        return pending[0]

    def _transition(
        self,
        lease: Lease,
        key: AttemptKey,
        stage: Stage,
        *,
        answer: Answer | None = None,
    ) -> None:
        with self._write(lease) as tenant:
            current = self._current(lease, key)
            if stage == Stage.SENDING:
                self.check_restoration(lease.tenant, current.expected)
            if not current.permits(
                stage, answer=answer, recovery=lease.recovery is not None
            ):
                raise Busy
            self._db.execute(
                """UPDATE attempts SET stage=?,answer=coalesce(?,answer),
                sending_at=coalesce(?,sending_at),answered_at=coalesce(?,answered_at)
                WHERE tenant=? AND run=? AND occurrence=? AND number=?""",
                (
                    stage,
                    encode(answer) if answer else None,
                    self.clock() if stage == Stage.SENDING else None,
                    self.clock() if stage == Stage.ANSWERED else None,
                    tenant,
                    str(key.run.value),
                    key.occurrence,
                    key.number,
                ),
            )

    def sending(self, lease: Lease, key: AttemptKey) -> None:
        """Commit the point beyond which a crash can mean a lost answer."""
        self._transition(lease, key, Stage.SENDING)

    def answer(self, lease: Lease, key: AttemptKey, answer: Answer) -> None:
        """Save only the delivery status and typed response coordinates."""
        self._transition(lease, key, Stage.ANSWERED, answer=answer)

    def unsent(self, lease: Lease, key: AttemptKey) -> None:
        """Close an attempt that never crossed the transport boundary."""
        self._transition(lease, key, Stage.UNSENT)

    @contextmanager
    def dispatching(
        self, lease: Lease, key: AttemptKey, started: Callable[[], bool]
    ) -> Generator[None]:
        """Only the original sender can attest a canceled handoff to the transport."""
        self.check(lease)
        if lease.recovery or self._current(lease, key).stage != Stage.PREPARED:
            raise Busy
        try:
            yield
        finally:
            if not started():
                try:
                    self._withdraw(lease, key, lease)
                except Busy:
                    recovery = self.acquire(
                        lease.tenant,
                        lease.revision,
                        lease.owner,
                        self.writer_deadline(),
                        recovery=key.run,
                    )
                    try:
                        self._withdraw(recovery, key, lease)
                    finally:
                        self.release(recovery)

    def _withdraw(self, lease: Lease, key: AttemptKey, original: Lease) -> None:
        with self._write(lease) as tenant:
            if lease != original and (
                lease.recovery != key.run or lease.token != original.token + 1
            ):
                raise Busy
            changed = self._db.execute(
                """UPDATE attempts SET stage='unsent' WHERE tenant=? AND run=?
                AND occurrence=? AND number=? AND token=?
                AND stage IN ('prepared','sending')""",
                (
                    tenant,
                    str(key.run.value),
                    key.occurrence,
                    key.number,
                    original.token,
                ),
            )
            if not changed.rowcount:
                raise Busy

    def stop(self, lease: Lease, key: AttemptKey, *, divergent: bool) -> None:
        """Keep unresolved evidence while fencing successors."""
        self._transition(lease, key, Stage.DIVERGENT if divergent else Stage.UNCERTAIN)

    def _apply(self, lease: Lease, key: AttemptKey, result: Verified) -> None:
        tenant = encode(lease.tenant)
        revision = lease.revision + 1
        for pin in result.bindings:
            self._pin(tenant, pin, grant=key.run.value)
        for child in result.children:
            if child.entity.tenant != lease.tenant:
                raise Busy
            self._db.execute(
                "INSERT OR REPLACE INTO children VALUES(?,?,?,?,?)",
                (
                    tenant,
                    self.workspace,
                    encode(child.entity),
                    encode(child.authored),
                    encode(child),
                ),
            )
        changed = set(result.released).union(p.slot for p in result.previous)
        for slot in changed:
            self._db.execute(
                "DELETE FROM ownership WHERE tenant=? AND workspace=? AND address=?",
                (tenant, self.workspace, encode(slot)),
            )
        owners = self._owners(tenant)
        outstanding = self._obligations(tenant)
        for record in result.previous:
            self._claim(tenant, record, revision, owners)
            self._resolve(outstanding, record, result.witness)
        for record in result.restored:
            if not any(
                restore.slot == record.slot
                and restore.claim.predicate == record.predicate
                for _, restore in outstanding
            ) or not satisfies(record.predicate, record.verified):
                raise Busy
            self._resolve(outstanding, record, result.witness)
        for slot in changed.union(p.slot for p in (*result.progress, *result.restored)):
            self._db.execute(
                """UPDATE progress SET superseded=? WHERE tenant=? AND slot=?
                AND superseded IS NULL AND run IN
                (SELECT run FROM runs WHERE tenant=? AND workspace=?)""",
                (revision, tenant, encode(slot), tenant, self.workspace),
            )
        self._temporary(lease, key, result, owners)

    def _temporary(
        self, lease: Lease, key: AttemptKey, result: Verified, owners: tuple[Slot, ...]
    ) -> None:
        run = str(key.run.value)
        tenant = encode(lease.tenant)
        for fact in result.progress:
            if (
                fact.slot.owner.tenant != lease.tenant
                or self._overlap(fact.slot, owners)
                or not satisfies(fact.predicate, fact.verified)
                or (
                    isinstance(fact.verified, Known)
                    and not _local(fact.verified.value, lease.tenant)
                )
            ):
                raise Busy
            self._db.execute(
                "INSERT INTO progress VALUES(?,?,?,?,?,NULL)",
                (tenant, run, key.occurrence, encode(fact.slot), encode(fact)),
            )
        for obligation in result.obligations:
            if (
                obligation.effect not in result.progress
                or obligation.restore.slot.owner.tenant != lease.tenant
                or self._overlap(obligation.restore.slot, owners)
                or (
                    isinstance(obligation.restore.claim.predicate, Equals)
                    and not _local(
                        obligation.restore.claim.predicate.value, lease.tenant
                    )
                )
            ):
                raise Busy
            self._db.execute(
                "INSERT INTO obligations VALUES(?,?,?,?,?,?,NULL)",
                (
                    tenant,
                    run,
                    obligation.key,
                    encode(obligation.effect),
                    obligation.deadline,
                    encode(obligation.restore),
                ),
            )

    def _resolve(
        self,
        outstanding: tuple[tuple[int, BoundClaim], ...],
        record: Previous,
        witness: str,
    ) -> None:
        for row, restore in outstanding:
            if restore.slot == record.slot and satisfies(
                restore.claim.predicate, record.verified
            ):
                self._db.execute(
                    "UPDATE obligations SET resolution=? WHERE rowid=?", (witness, row)
                )

    def _authorize(self, lease: Lease, attempt: Attempt, approval: Resolution) -> None:
        key = attempt.key
        if (
            lease.recovery != key.run
            or approval.key != key
            or approval.revision != lease.revision
            or approval.expires_at <= self.clock()
            or not approval.proof.int
            or not attempt.can_resolve(approval)
        ):
            raise Busy
        self._db.execute(
            """UPDATE attempts SET resolution=? WHERE tenant=? AND run=?
            AND occurrence=? AND number=? AND resolution IS NULL""",
            (
                str(approval.proof),
                self._check(lease),
                str(key.run.value),
                key.occurrence,
                key.number,
            ),
        )

    def confirm_absence(
        self,
        lease: Lease,
        key: AttemptKey,
        witness: str,
        *,
        approval: ConfirmAbsent | None = None,
        evidence: RecoveryEvidence,
    ) -> None:
        """Close a proven terminal failure and invalidate prior execution grants."""
        with self._write(lease) as tenant:
            attempt = self._current(lease, key)
            if lease.recovery != key.run or witness != attempt.expected.preimage:
                raise Busy
            proof = None
            if approval:
                proof = evidence.terminal(attempt, approval, self.clock())
                if not proof:
                    raise Busy
                self._authorize(lease, attempt, approval)
            elif not attempt.answer or attempt.answer.status != "refused":
                raise Busy
            run = str(key.run.value)
            self._db.execute(
                """UPDATE attempts SET stage='absent',result=?,revision=?,terminal=?
                WHERE tenant=? AND run=? AND occurrence=? AND number=?""",
                (
                    witness,
                    lease.revision + 1,
                    encode(proof) if proof else None,
                    tenant,
                    run,
                    key.occurrence,
                    key.number,
                ),
            )
            if not self._db.execute(
                """UPDATE runs SET status='stopped',expected=?
                WHERE tenant=? AND run=? AND expected=? AND workspace=?""",
                (lease.revision + 1, tenant, run, lease.revision, self.workspace),
            ).rowcount:
                raise Busy
            self._advance(lease)

    def outside_edits(self, run: RunId) -> tuple[OutsideEdit, ...]:
        """Retain the explanation even if recovery stops before returning the review."""
        rows = self._db.execute(
            """SELECT result FROM attempts JOIN runs USING(tenant,run)
            WHERE tenant=? AND run=? AND workspace=? AND stage='recorded'
            ORDER BY occurrence""",
            (encode(run.tenant), str(run.value), self.workspace),
        )
        return tuple(
            edit
            for (result,) in rows
            for edit in decode(result, Verified).outside_edits
        )

    def record(
        self,
        lease: Lease,
        key: AttemptKey,
        result: Verified,
        *,
        approval: BindCreated | None = None,
    ) -> int:
        """Commit proof, bindings, residual work and the new revision exactly once."""
        with transaction(self._db):
            tenant = self._check(lease, exact=False)
            coordinates = (tenant, str(key.run.value), key.occurrence, key.number)
            row = self._db.execute(
                """SELECT result,revision,resolution FROM attempts WHERE tenant=?
                AND run=? AND occurrence=? AND number=? AND stage='recorded'""",
                coordinates,
            ).fetchone()
            proof = encode(result)
            if (
                row
                and key.run.tenant == lease.tenant
                and row[0] == proof
                and row[2] == (str(approval.proof) if approval else None)
            ):
                return int(row[1])
            if row:
                raise Busy
            try:
                return self._settle(lease, key, result, proof, approval)
            except sqlite3.IntegrityError as exc:
                raise Busy from exc

    def _settle(
        self,
        lease: Lease,
        key: AttemptKey,
        result: Verified,
        proof: str,
        approval: BindCreated | None,
    ) -> int:
        tenant = self._check(lease)
        attempt = self._current(lease, key)
        if approval:
            self._authorize(lease, attempt, approval)
        if not attempt.accepts(
            result, recovery=lease.recovery is not None, approval=approval
        ):
            raise Busy
        run = str(key.run.value)
        revision = lease.revision + 1
        coordinates = (tenant, run, key.occurrence, key.number)
        self._db.execute(
            """UPDATE attempts SET stage='verified',result=?
            WHERE tenant=? AND run=? AND occurrence=? AND number=?""",
            (proof, *coordinates),
        )
        self._apply(lease, key, result)
        if not self._db.execute(
            """UPDATE runs SET expected=? WHERE tenant=? AND run=?
            AND expected=? AND workspace=?""",
            (revision, tenant, run, lease.revision, self.workspace),
        ).rowcount:
            raise Busy
        self._advance(lease)
        self._db.execute(
            """UPDATE attempts SET stage='recorded',revision=?
            WHERE tenant=? AND run=? AND occurrence=? AND number=?""",
            (revision, *coordinates),
        )
        self._check(lease, exact=False)
        return revision

    def _advance(self, lease: Lease) -> None:
        self._db.execute(
            "UPDATE tenants SET revision=revision+1 WHERE tenant=?",
            (self._check(lease),),
        )


def open_ledger(
    path: Path,
    *,
    workspace: str = "default",
    clock: Callable[[], float] = time,
    read_only: bool = False,
) -> Ledger:
    """Open one workspace's view of the shared installation."""
    if not workspace.strip():
        raise ValueError("Missing workspace")
    return Ledger(connect(path, read_only=read_only), workspace, clock)
