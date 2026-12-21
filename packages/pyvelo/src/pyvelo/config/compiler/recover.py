"""Prove interrupted effects from fresh evidence and recompile the remaining intent."""

from contextlib import suppress
from dataclasses import dataclass, replace
from typing import Literal

from pyvelo.config.bindings.desired import PutError
from pyvelo.config.compiler.actions import Blocked
from pyvelo.config.compiler.baseline import Binding
from pyvelo.config.compiler.compose import Intent
from pyvelo.config.compiler.dag import to_dag
from pyvelo.config.compiler.decode import decode
from pyvelo.config.compiler.envelopes import Reading, limitation
from pyvelo.config.compiler.execute import EXECUTION_FAILURES, evidence, fresh
from pyvelo.config.compiler.graph import Graph
from pyvelo.config.compiler.ground import ground
from pyvelo.config.compiler.issues import IssueCode
from pyvelo.config.compiler.journal import (
    Attempt,
    BindCreated,
    ConfirmAbsent,
    Expectation,
    OutsideEdit,
    Resolution,
    RunId,
    Stage,
)
from pyvelo.config.compiler.keys import External
from pyvelo.config.compiler.ledger import Busy, Lease, Ledger
from pyvelo.config.compiler.publish.contract import GroupImage
from pyvelo.config.compiler.publish.firewall import stored_module, stored_rules
from pyvelo.config.compiler.queries import inventory_needs
from pyvelo.config.compiler.reconcile import reconcile
from pyvelo.config.compiler.review import Review, digest_of
from pyvelo.config.compiler.solve import solve
from pyvelo.config.compiler.transport import (
    ExecutionPort,
    image_digest,
    preimage,
    protected_digest,
)
from pyvelo.config.snapshot import EDGE_MODULES_IF_PRESENT, PROFILE_MODULES
from pyvelo.core.identity import AddressGroupId, AddressGroupIdentity, ResolutionError
from pyvelo.core.json import is_list, whole
from pyvelo.resolvers.inventory import continuity


@dataclass(frozen=True, slots=True)
class Recovery:
    """Only independently proven effects can release the tenant fence."""

    outcome: Literal["unsent", "record", "partial", "pending", "changed", "quarantine"]
    binding: Binding | None = None
    outside_edits: tuple[OutsideEdit, ...] = ()

    @property
    def requires_review(self) -> bool:
        """A changed footprint cannot inherit approval."""
        return self.outcome in ("changed", "partial", "quarantine")


def _module(expected: Expectation, reading: Reading) -> Recovery:
    if (
        not reading.identities
        or expected.unit is None
        or protected_digest(reading, expected.unit, None) != expected.protected
    ):
        return Recovery("changed")
    image = stored_module(reading, expected.unit, expected.pins)
    if not image:
        return Recovery("partial")
    if expected.unkeyed:
        data = stored_rules(image.data, expected.unkeyed)
        if data is None:
            return Recovery("partial")
        image = replace(image, data=data)
    if image_digest(image, reading.capabilities) != expected.postimage:
        return Recovery("partial")
    previous = {w.unit: w.revision for w in expected.neighbors}
    current = {w.unit: w.revision for w in reading.witnesses if w.unit != expected.unit}
    if current.keys() != previous.keys():
        return Recovery("changed")
    names = {m.unit: m.row.get("name") for m in reading.modules}
    edits = tuple(
        OutsideEdit(
            unit,
            next(
                (
                    n
                    for n in PROFILE_MODULES | EDGE_MODULES_IF_PRESENT
                    if n == names[unit]
                ),
                None,
            ),
            revision,
            current[unit],
        )
        for unit, revision in previous.items()
        if current[unit] != revision
    )
    return Recovery("record", outside_edits=edits)


def _identity(attempt: Attempt, reading: Reading) -> AddressGroupIdentity | None:
    expected = attempt.expected
    if not reading.identities:
        return None
    addresses = reading.identities.address_groups
    if expected.outputs:
        answer = attempt.answer
        if not answer or answer.status != "confirmed" or not answer.created_id:
            return None
        return addresses.lookup_key(AddressGroupId(answer.created_id))
    (binding,) = (p for p in expected.pins if p.entity == expected.entity)
    old = binding.external.resolver_identity
    if not isinstance(old, AddressGroupIdentity):
        return None
    identity = addresses.lookup_key(AddressGroupId(old.id))
    return identity if continuity(old, identity) == "same" else None


def _group(
    attempt: Attempt, reading: Reading, approval: BindCreated | None = None
) -> Recovery:
    expected = attempt.expected
    if approval:
        if not expected.outputs or not reading.identities:
            raise ValueError("Missing create evidence")
        identity = reading.identities.address_groups.lookup_key(
            AddressGroupId(approval.identity.id)
        )
        if identity != approval.identity:
            return Recovery("quarantine")
    else:
        identity = _identity(attempt, reading)
    if not identity:
        return Recovery("quarantine" if expected.outputs else "changed")
    if (
        protected_digest(
            reading, None, AddressGroupId(identity.id), created=bool(expected.outputs)
        )
        != expected.protected
    ):
        return Recovery("changed")
    (row,) = (
        r
        for r in reading.inventory.rows("address_groups")
        if whole(r.get("id")) == identity.id
    )
    data = row.get("data")
    if (
        not is_list(data)
        or image_digest(GroupImage(identity.name, data, identity), reading.capabilities)
        != expected.postimage
    ):
        return Recovery("partial")
    if not expected.outputs:
        return Recovery("record")
    owner = expected.entity
    return Recovery(
        "record",
        Binding(owner, External(owner.tenant, identity), custody=approval is None),
    )


def recover(attempt: Attempt, fresh: Reading, graph: Graph) -> Recovery:
    """Classify a single attempt without granting permission to replay it."""
    if attempt.stage in (Stage.PREPARED, Stage.UNSENT):
        return Recovery("unsent")
    tenant = attempt.key.run.tenant
    if (
        fresh.inventory.tenant != tenant
        or not fresh.identities
        or not fresh.coverage_complete
        or not fresh.witnesses_match
        or not all(
            graph.covers(n)
            for n in (*inventory_needs(tenant, fresh.scope), *graph.sources)
        )
        or graph != decode(fresh, fresh.identities)
        or any(i.blocking for i in graph.issues)
    ):
        return Recovery("pending")
    try:
        scoped = fresh.restrict(attempt.expected.scope)
        if scoped != fresh:
            graph = decode(scoped, fresh.identities)
        return _observed(attempt, scoped, graph)
    except (ValueError, ResolutionError):
        return Recovery("pending")


def _observed(attempt: Attempt, fresh: Reading, graph: Graph) -> Recovery:
    expected = attempt.expected
    if digest_of(fresh.capabilities) != expected.capabilities:
        return Recovery("changed")
    if expected.skipped and expected.operation is None:
        return Recovery(
            "record" if digest_of(graph) == expected.postimage else "changed"
        )
    if not expected.skipped and preimage(graph, fresh) == expected.preimage:
        return Recovery("pending")
    try:
        return _module(expected, fresh) if expected.unit else _group(attempt, fresh)
    except (ValueError, ResolutionError, PutError):
        return Recovery("partial")


def _blocked(code: IssueCode) -> Blocked:
    return Blocked("need_observation", (), issues=(limitation(code),))


@dataclass(frozen=True, slots=True)
class _Reconciliation:
    lease: Lease
    ledger: Ledger
    port: ExecutionPort
    intent: Intent

    def resolve(
        self, observation: tuple[Reading, Graph], approval: Resolution | None
    ) -> Blocked | None:
        reading, graph = observation
        pending = self.ledger.pending(self.lease.tenant)
        if not pending:
            return _blocked("review_required") if approval else None
        (attempt,) = pending
        expected = attempt.expected
        recovery = recover(attempt, reading, graph)
        if approval and (
            approval.key != attempt.key
            or expected.source != digest_of(self.intent)
            or expected.capabilities != digest_of(reading.capabilities)
            or approval not in self.port.recovery.approvals
        ):
            raise Busy
        rejected = attempt.answer and attempt.answer.status == "refused"
        if isinstance(approval, ConfirmAbsent) or (
            rejected and not approval and recovery.outcome == "pending"
        ):
            if recovery.outcome != "pending" or isinstance(approval, BindCreated):
                raise Busy
            self.ledger.confirm_absence(
                self.lease,
                attempt.key,
                preimage(graph, reading),
                approval=approval,
                evidence=self.port.recovery,
            )
            return None
        if approval:
            if recovery.outcome != "quarantine":
                raise Busy
            recovery = _group(attempt, reading, approval)
        if recovery.outcome == "unsent":
            self.ledger.unsent(self.lease, attempt.key)
        elif recovery.outcome == "record":
            self.record(attempt, graph, recovery, approval)
        else:
            return _unresolved(attempt, recovery)
        return None

    def record(
        self,
        attempt: Attempt,
        graph: Graph,
        recovery: Recovery,
        approval: BindCreated | None,
    ) -> None:
        expected = attempt.expected
        if expected.operation is None and expected.protected != digest_of(
            self.port.contract(graph).select(expected.scope)
        ):
            raise Busy
        if expected.source and expected.source != digest_of(self.intent):
            raise Busy
        result = evidence(
            expected,
            graph,
            self.intent,
            self.ledger.snapshot(self.lease.tenant),
            recovery.binding,
        )
        if recovery.outside_edits:
            result = replace(result, outside_edits=recovery.outside_edits, released=())
        self.ledger.record(self.lease, attempt.key, result, approval=approval)


def _unresolved(attempt: Attempt, recovery: Recovery) -> Blocked:
    if attempt.expected.outputs:
        return _blocked("uncertain_create")
    if recovery.outcome == "partial":
        return _blocked("partial_effect")
    return _blocked("stale" if recovery.requires_review else "pending_effect")


async def resume(
    run: RunId,
    ledger: Ledger,
    port: ExecutionPort,
    intent: Intent,
    *,
    approval: Resolution | None = None,
) -> Review | Blocked:
    """Acquire a recovery-only lease and return a new review without dispatching."""
    if (
        port.budget.ledger is not ledger
        or not intent.target
        or intent.target.key != ledger.workspace
    ):
        return _blocked("tenant_mismatch")
    lease = None
    try:
        base = ledger.snapshot(run.tenant)
        lease = ledger.acquire(
            run.tenant,
            base.revision,
            str(run.value),
            ledger.writer_deadline(),
            recovery=run,
        )
        active = lease

        def renew() -> None:
            ledger.renew(active, ledger.writer_deadline())

        pending = ledger.pending(run.tenant)
        scope = pending[0].expected.scope if pending else None
        observation = await fresh(
            port, run.tenant, verification=True, scope=scope, renew=renew
        )
        ledger.check(lease)
        resolution = _Reconciliation(lease, ledger, port, intent)
        if blocked := resolution.resolve(observation, approval):
            return blocked
        if scope:
            active = replace(lease, revision=ledger.snapshot(run.tenant).revision)
            observation = await fresh(port, run.tenant, verification=True, renew=renew)
        _, graph = observation
        current = port.contract(graph)
        base = ledger.snapshot(run.tenant)
        changes = reconcile(intent, graph, base)
        solution = solve(ground(changes, graph, current.contracts), current.limits)
        if isinstance(solution, Blocked):
            return solution
        return Review(
            intent, base, changes, to_dag(solution), current, ledger.outside_edits(run)
        )
    except EXECUTION_FAILURES:
        return _blocked("review_required")
    finally:
        if lease:
            with suppress(Busy):
                ledger.release(lease)
