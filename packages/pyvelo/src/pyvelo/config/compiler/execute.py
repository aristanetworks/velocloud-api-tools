"""Execute a reviewed publication path and expose only verified effects."""

import sqlite3
from collections.abc import Callable, Generator
from contextlib import contextmanager, suppress
from dataclasses import dataclass, replace
from typing import Final, Literal
from uuid import uuid4

import anyio
import httpx2

from pyvelo.client.exceptions import VcoError
from pyvelo.config.compiler import registry
from pyvelo.config.compiler.actions import Bind, Occurrence
from pyvelo.config.compiler.admission import Admission, Job, Outcome, Reason
from pyvelo.config.compiler.baseline import Baseline, Binding, BoundClaim, Previous
from pyvelo.config.compiler.binding import with_children
from pyvelo.config.compiler.budget import (
    BudgetError,
    Dispatch,
    InvalidTransportError,
    RecheckRequiredError,
    UnsentError,
)
from pyvelo.config.compiler.changes import ChangeSet
from pyvelo.config.compiler.claims import Predicate
from pyvelo.config.compiler.compose import Intent
from pyvelo.config.compiler.coverage import ReadScope, Scope, Unit
from pyvelo.config.compiler.decode import decode
from pyvelo.config.compiler.envelopes import Reading
from pyvelo.config.compiler.graph import Graph
from pyvelo.config.compiler.issues import Issue, IssueCode
from pyvelo.config.compiler.journal import (
    Attempt,
    AttemptKey,
    Expectation,
    RunId,
    Verified,
)
from pyvelo.config.compiler.keys import Entity, Slot, Tenant
from pyvelo.config.compiler.ledger import (
    Busy,
    Lease,
    LeaseExpiredError,
    Ledger,
    OverdueError,
)
from pyvelo.config.compiler.publish import Hold, NoChange, Output, VerifiedBindings
from pyvelo.config.compiler.publish.contract import Answer, Divergent, GroupImage
from pyvelo.config.compiler.publish.firewall import unkeyed_rules
from pyvelo.config.compiler.publish.materialize import (
    Contract,
    Expected,
    Prepared,
    child_bindings,
    materialize,
)
from pyvelo.config.compiler.publish.verify import Verified as Publication
from pyvelo.config.compiler.publish.verify import verify
from pyvelo.config.compiler.queries import inventory_needs
from pyvelo.config.compiler.reconcile import reconcile
from pyvelo.config.compiler.review import (
    Grant,
    Review,
    check_grant,
    check_review,
    digest_of,
)
from pyvelo.config.compiler.transport import (
    ExecutionPort,
    image_digest,
    preimage,
    protected_digest,
)
from pyvelo.config.compiler.values import Absent, Known
from pyvelo.core.identity import (
    AddressGroupId,
    ProfileId,
    ProfileIdentity,
    ResolutionError,
)


class RefusalError(Exception):
    """A sanitized reason, safe to include in a receipt."""

    def __init__(self, reason: Reason) -> None:
        """Retain only the public diagnostic code."""
        self.reason: Reason = reason
        super().__init__(reason)


def _reason(error: Exception) -> Reason:
    if isinstance(error, RefusalError):
        return error.reason
    for kind, code in _FAILURES:
        if isinstance(error, kind):
            return code
    return "invalid"


_FAILURES: Final[tuple[tuple[type[Exception], Reason], ...]] = (
    (LeaseExpiredError, "lease_expired"),
    (UnsentError, "connection_failed"),
    (BudgetError, "budget_wait"),
    (OverdueError, "obligation_overdue"),
    (Busy, "busy"),
    (sqlite3.Error, "storage"),
    (TimeoutError, "timeout"),
    (httpx2.TimeoutException, "timeout"),
    (VcoError, "read_failed"),
    (httpx2.HTTPError, "read_failed"),
    (ResolutionError, "unbound"),
    (InvalidTransportError, "invalid_transport"),
)


EXECUTION_FAILURES: Final = (
    RefusalError,
    UnsentError,
    Busy,
    ValueError,
    ResolutionError,
    VcoError,
    httpx2.HTTPError,
    TimeoutError,
    sqlite3.Error,
)


@dataclass(frozen=True, slots=True)
class Receipt:
    """Durable progress is separate from dispatch and delivery."""

    run: RunId
    outcomes: tuple[Outcome, ...]
    sent: int
    obligations: tuple[BoundClaim, ...]
    revision: int
    stored: bool
    delivery: Literal["unverified"] = "unverified"
    reason: Reason | None = None
    overdue: tuple[BoundClaim, ...] = ()

    @property
    def recorded(self) -> tuple[int, ...]:
        """Verified occurrences committed to the ledger."""
        return tuple(
            n for n, o in enumerate(self.outcomes, 1) if o.status == "verified"
        )

    @property
    def uncertain(self) -> tuple[int, ...]:
        """Occurrences which may have reached the remote system."""
        return tuple(
            n for n, o in enumerate(self.outcomes, 1) if o.status == "uncertain"
        )

    def started(self, ordinal: int) -> bool:
        """Whether an occurrence passed admission and reached execution."""
        return 0 < ordinal <= len(self.outcomes) and self.outcomes[
            ordinal - 1
        ].status not in ("refused", "blocked")


def _blocking(issues: tuple[Issue, ...]) -> IssueCode:
    for issue in issues:
        if issue.blocking:
            return issue.code
    return "incomplete_coverage"


@contextmanager
def _read_failures() -> Generator[None]:
    """Translate concurrent reader failures without masking unexpected exceptions."""
    try:
        yield
    except ExceptionGroup as errors:
        _, unexpected = errors.split(EXECUTION_FAILURES)
        if unexpected:
            raise
        error = errors.exceptions[0]
        while isinstance(error, ExceptionGroup):
            error = error.exceptions[0]
        raise RefusalError(_reason(error)) from errors


async def fresh(
    port: ExecutionPort,
    tenant: Tenant,
    *,
    verification: bool,
    scope: ReadScope | None = None,
    renew: Callable[[], None] | None = None,
) -> tuple[Reading, Graph]:
    """Require fresh identity and coverage for the complete affected closure."""
    needs = inventory_needs(tenant, scope)
    dispatch = Dispatch("verify" if verification else "read", renew=renew)
    with _read_failures(), port.budget.dispatch(dispatch):
        reading = (
            await port.read(needs, scope=scope) if scope else await port.read(needs)
        )
    dispatch.refresh()
    if (
        not reading.identities
        or not reading.coverage_complete
        or not reading.witnesses_match
        or reading.inventory.tenant != tenant
    ):
        raise RefusalError(_blocking(reading.issues))
    identities = reading.identities
    reading = reading.restrict(scope)
    graph = decode(reading, identities)
    if any(i.blocking for i in graph.issues) or not all(
        graph.covers(n) for n in (*needs, *graph.sources)
    ):
        raise RefusalError(_blocking(graph.issues))
    return reading, graph


def _expect(expected: Expected, reading: Reading, *, last: bool) -> Expectation:
    step = expected.step
    entity = step.candidate.operation.entity
    unit = step.unit if isinstance(step.unit, Unit) else None
    reading = reading.restrict(expected.before.scope)
    image = expected.image
    group = (
        AddressGroupId(image.identity.id)
        if isinstance(image, GroupImage) and image.identity
        else None
    )
    changes = expected.contract.plan.changes
    return Expectation(
        entity,
        preimage(expected.before, reading),
        image_digest(image, reading.capabilities),
        tuple(e for e in step.candidate.effects if isinstance(e, Bind)),
        tuple(
            with_children(c, expected.contract.baseline.children)
            for c in changes.claims_for(entity)
        ),
        unit,
        protected_digest(reading, unit, group),
        expected.pins,
        expected.skipped,
        tuple(e.slot for e in changes.ledger_edits.owners if not e.after)
        if last
        else (),
        tuple(b for b in changes.ledger_edits.bindings if b.entity == entity),
        digest_of(reading.capabilities),
        digest_of(expected.contract.plan.intent),
        unkeyed_rules(image.data)
        if not isinstance(image, GroupImage)
        and not expected.skipped
        and "rule_id" in reading.capabilities.transforms
        else (),
        step.candidate.operation,
        expected.before.scope,
        tuple(
            with_children(c, expected.contract.baseline.children)
            for c in changes.goals
            if c.slot.owner == entity
        ),
        tuple(w for w in reading.witnesses if w.unit != unit) if unit else (),
    )


def settled_claims(
    changes: ChangeSet, owner: Entity | None, *, restoration: bool = False
) -> tuple[Previous, ...]:
    """Accept only desired predicates proved by the post-publication observation."""
    result: list[Previous] = []
    for item in changes.decisions:
        decision = item.decision
        if (
            item.restoration_only != restoration
            or not decision.wanted
            or (owner is not None and item.slot.owner != owner)
        ):
            continue
        if decision.outcome != "converged" or not isinstance(
            decision.observed, (Known, Absent)
        ):
            raise Busy
        result.append(
            Previous(
                item.slot,
                decision.wanted.predicate,
                decision.observed,
                origins=decision.wanted.origins,
            )
        )
    return tuple(result)


def evidence(
    expected: Expectation,
    graph: Graph,
    intent: Intent,
    base: Baseline,
    output: Binding | None,
) -> Verified:
    """Rebind verified children and project only settled claims into storage."""
    acquired = tuple(b for b in expected.acquired if b not in base.bindings)
    bindings = acquired + ((output,) if output else ())
    # Other reviewed pins can resolve references. Their own settlement requires
    # a read that covers them, even when the current step only reads groups.
    pins = tuple(dict.fromkeys((*base.bindings, *expected.pins, *bindings)))
    pinned = replace(base, bindings=pins, pending=(), reviewed=())
    children = ()
    if expected.operation:
        children = child_bindings(
            expected.operation, expected.claims, graph, intent, pinned
        )
        pinned = replace(pinned, children=(*children, *pinned.children))
    if graph.scope and expected.operation:
        key = expected.entity.key
        intent = replace(
            intent,
            claims=tuple(c for c in intent.claims if c.address.owner == key),
            lifecycle=tuple(c for c in intent.lifecycle if c.key == key),
            authorities=tuple(c for c in intent.authorities if c.key == key),
        )
        pinned = replace(
            pinned,
            previous=tuple(
                p for p in pinned.previous if p.slot.owner == expected.entity
            ),
            obligations=tuple(
                c for c in pinned.obligations if c.slot.owner == expected.entity
            ),
        )
        if not graph.scope.profiles:
            intent = replace(
                intent,
                target=replace(intent.target, inventory=()) if intent.target else None,
            )
            pinned = replace(
                pinned,
                bindings=tuple(
                    b for b in pinned.bindings if b.entity == expected.entity
                ),
            )
    changes = reconcile(intent, graph, pinned)
    if changes.blocked:
        raise Busy
    owner = expected.entity if expected.operation else None
    return Verified(
        digest_of(graph),
        bindings,
        settled_claims(changes, owner),
        expected.releases,
        children=children,
        restored=settled_claims(changes, owner, restoration=True),
    )


def _scope(step: Occurrence) -> ReadScope | None:
    return registry.FEATURES.publisher(step.candidate.operation).scope(step.candidate)


def review_scope(plan: Review) -> ReadScope | None:
    """Include every reviewed profile and its entire assignment region."""
    scopes = {_scope(s) for s in plan.dag.nodes.values()}
    if not scopes:
        return plan.changes.observed.scope
    if None in scopes:
        return None
    profiles = {p for s in scopes if s for p in s.profiles}
    acquired = plan.changes.ledger_edits.bindings
    pins = (*plan.baseline.bindings, *acquired)
    owners = {a.slot.owner for a in plan.changes.decisions}
    for pin in pins:
        identity = pin.external.resolver_identity
        if isinstance(identity, ProfileIdentity) and (
            pin in acquired or pin.entity in owners
        ):
            profiles.add(ProfileId(identity.id))
    if profiles:
        return ReadScope(frozenset(profiles))
    return (
        ReadScope() if all(b.entity.key.kind == "AddressGroup" for b in pins) else None
    )


@dataclass(slots=True)
class RunContext:
    """One serialized writer and its continuous chain of postconditions."""

    lease: Lease
    run: RunId
    grant: Grant
    ledger: Ledger
    port: ExecutionPort
    contract: Contract
    outputs: tuple[Output, ...] = ()
    sent: int = 0
    latest: Graph | None = None

    @property
    def plan(self) -> Review:
        """The approval cannot be replaced between publications."""
        return self.contract.plan

    def guard(self) -> None:
        """Check the grant and lease at the final transport boundary."""
        self.ledger.check(self.lease)
        if check_grant(self.plan, self.grant):
            raise RefusalError("review_required")

    def validate(self, graph: Graph) -> None:
        """Compare exactly the witnesses read for this admission."""
        self.guard()
        current = self.port.contract(graph)
        if not current.complete or current.select(
            graph.scope
        ) != self.contract.current.select(graph.scope):
            raise RefusalError("stale")

    def revalidate(self) -> None:
        """Recheck policy and scope just before charging the final slot."""
        if self.latest is None:
            raise RefusalError("incomplete_coverage")
        self.validate(self.latest)

    def renew(self) -> None:
        """Renew while the current fence still holds."""
        self.ledger.renew(self.lease, self.ledger.writer_deadline())

    def advance(self, key: AttemptKey, result: Verified) -> None:
        """Release a new revision only after durable settlement."""
        revision = self.ledger.record(self.lease, key, result)
        self.lease = replace(self.lease, revision=revision)


async def _dispatch(
    prepared: Prepared | NoChange[Expected],
    key: AttemptKey,
    context: RunContext,
    expected: Expectation,
) -> Answer:
    store = context.ledger
    if isinstance(prepared, NoChange):
        answer = Answer("skipped")
    else:

        def guard() -> None:
            context.guard()
            store.check_restoration(context.lease.tenant, expected)

        dispatch = Dispatch(
            "write",
            guard,
            (context.lease, key),
            context.renew,
            revalidate=context.revalidate,
        )
        try:
            with (
                store.dispatching(context.lease, key, lambda: dispatch.started),
                context.port.budget.dispatch(dispatch),
            ):
                answer = await context.port.send(prepared)
            if not dispatch.started:
                raise Busy
        except anyio.get_cancelled_exc_class() as exc:
            if dispatch.started:
                raise
            raise RefusalError("canceled") from exc
        finally:
            if dispatch.started:
                context.sent += 1
    store.answer(context.lease, key, answer)
    return answer


async def _visit(step: Occurrence, context: RunContext, number: int) -> Outcome:
    context.renew()
    plan = context.plan
    tenant = context.lease.tenant
    scope = _scope(step)
    guard_scope = review_scope(plan) if not context.contract.verified else scope
    reading, context.latest = await fresh(
        context.port, tenant, verification=False, scope=guard_scope, renew=context.renew
    )
    context.validate(context.latest)
    if not reading.identities:
        raise Busy
    pins = VerifiedBindings(
        reading.identities,
        (*plan.baseline.bindings, *plan.changes.ledger_edits.bindings),
        context.outputs,
    )
    prepared = materialize(step, reading, pins, context.contract)
    if isinstance(prepared, Hold):
        return Outcome("refused", reason=prepared.code)
    key = AttemptKey(context.run, step.ordinal, number)
    expected = _expect(
        prepared.expected,
        reading,
        last=len(context.contract.verified) + 1 == len(plan.dag.nodes),
    )
    context.ledger.prepare(context.lease, Attempt(key, expected))
    answer = await _dispatch(prepared, key, context, expected)
    after, graph = await fresh(
        context.port, tenant, verification=True, scope=scope, renew=context.renew
    )
    checked = verify(prepared.expected, answer, graph, after)
    if not isinstance(checked, Publication):
        divergent = isinstance(checked, Divergent)
        context.ledger.stop(context.lease, key, divergent=divergent)
        return Outcome("divergent" if divergent else "uncertain", reason=checked.reason)
    base = context.ledger.snapshot(tenant)
    result = evidence(
        expected,
        graph,
        plan.intent,
        base,
        checked.output.binding if checked.output else None,
    )
    context.advance(key, result)
    context.latest = graph
    context.contract = checked.contract
    if checked.output:
        context.outputs = (*context.outputs, checked.output)
    return Outcome("verified", output=checked.output)


async def run_one(step: Occurrence, context: RunContext) -> Outcome:
    """Contain expected failures without erasing a possible dispatch."""
    before = context.sent
    try:
        for number in range(1, 4):
            try:
                return await _visit(step, context, number)
            except RecheckRequiredError:
                continue
        return Outcome("refused", reason="budget_wait")
    except EXECUTION_FAILURES as exc:
        return Outcome(
            "uncertain" if context.sent > before else "refused", reason=_reason(exc)
        )


async def _finish(context: RunContext) -> bool:
    plan = context.plan
    context.renew()
    closure = review_scope(plan)
    # A complete last readback already follows the last write. A narrower
    # verification or a local-only run still needs the complete final reading.
    if context.latest is None or context.latest.scope != closure:
        reading, context.latest = await fresh(
            context.port,
            context.lease.tenant,
            verification=True,
            scope=closure,
            renew=context.renew,
        )
        if reading.capabilities != plan.evidence.contracts:
            raise RefusalError("stale")
    context.validate(context.latest)
    base = context.ledger.snapshot(context.lease.tenant)
    base = replace(base, reviewed=plan.baseline.reviewed)
    residual = reconcile(plan.intent, context.latest, base)
    if residual.blocked or residual.goals or base.pending:
        return False
    if (
        residual.ledger_edits.owners
        or residual.ledger_edits.bindings
        or base.obligations
        or _changed(residual, base)
    ):
        context.guard()
        _local(context, residual)
    settled = context.ledger.snapshot(context.lease.tenant)
    return not (settled.obligations or context.ledger.pending(context.lease.tenant))


def _changed(changes: ChangeSet, base: Baseline) -> bool:
    def signature(p: Previous) -> tuple[Slot, Predicate, Known | None]:
        return (
            p.slot,
            p.predicate,
            p.verified if isinstance(p.verified, Known) else None,
        )

    return set(map(signature, settled_claims(changes, None))) != set(
        map(signature, base.previous)
    )


def _local(context: RunContext, changes: ChangeSet) -> None:
    key = AttemptKey(context.run, len(context.plan.dag.nodes) + 1, 1)
    edits = changes.ledger_edits
    owner = (
        changes.decisions[0].slot.owner
        if changes.decisions
        else edits.bindings[0].entity
    )
    if not isinstance(owner, Entity):
        raise Busy
    claims = changes.claims_for(None)
    releases = tuple(e.slot for e in edits.owners if not e.after)
    witness = digest_of(changes.observed)
    expected = Expectation(
        owner,
        witness,
        witness,
        (),
        claims,
        protected=digest_of(context.contract.current.select(changes.observed.scope)),
        capabilities=digest_of(context.contract.current.contracts),
        skipped=True,
        releases=releases,
        acquired=edits.bindings,
        source=digest_of(context.plan.intent),
        scope=changes.observed.scope,
    )
    context.ledger.prepare(context.lease, Attempt(key, expected))
    context.ledger.answer(context.lease, key, Answer("skipped"))
    context.advance(
        key,
        Verified(
            witness,
            edits.bindings,
            settled_claims(changes, None),
            releases,
            restored=settled_claims(changes, None, restoration=True),
        ),
    )


def _start(
    plan: Review, grant: Grant, ledger: Ledger, port: ExecutionPort, run: RunId
) -> RunContext:
    base = plan.baseline
    target = plan.intent.target
    if not target or ledger.workspace != target.key or ledger is not port.budget.ledger:
        raise RefusalError("tenant_mismatch")
    if issues := check_review(plan, plan.evidence, grant):
        raise RefusalError(issues[0].code)
    if replace(ledger.snapshot(run.tenant), reviewed=base.reviewed) != base:
        raise RefusalError("stale")
    lease = ledger.acquire(
        run.tenant, base.revision, str(run.value), ledger.writer_deadline()
    )
    return RunContext(lease, run, grant, ledger, port, Contract(plan))


async def execute(
    plan: Review, grant: Grant, ledger: Ledger, port: ExecutionPort
) -> Receipt:
    """Run this approval once and stop before any unsafe successor."""
    run = RunId(plan.baseline.tenant, uuid4())
    outcomes: tuple[Outcome, ...] = ()
    reason: Reason | None = None
    context = None
    stored = False
    try:
        context = _start(plan, grant, ledger, port, run)
        ledger.begin(
            context.lease,
            run,
            plan.intent.manifest_digest,
            plan.digest,
            digest_of(grant.effects),
        )
        capacities: dict[Scope, int] = {
            s: 1
            for n in plan.dag.nodes.values()
            for s in n.candidate.footprint.capacity_claims
        }
        admission = Admission(plan.dag, capacities, limit=1)

        async def visit(job: Job) -> Outcome:
            return await run_one(job.step, context)

        outcomes = tuple((await admission.run(visit)).values())
        if all(o.status == "verified" for o in outcomes):
            stored = await _finish(context)
        if not stored:
            reason = (
                next(
                    (o.reason for o in outcomes if o.reason and o.status != "blocked"),
                    None,
                )
                or "invalid_final"
            )
        ledger.finish(context.lease, run, stored=stored)
    except EXECUTION_FAILURES as exc:
        stored = False
        reason = _reason(exc)
        if not outcomes:
            outcomes = tuple(Outcome("refused", reason=reason) for _ in plan.dag.nodes)
    finally:
        if context:
            with suppress(Busy):
                ledger.release(context.lease)
    base = ledger.snapshot(run.tenant)
    return Receipt(
        run,
        outcomes,
        context.sent if context else 0,
        base.obligations,
        base.revision,
        stored,
        reason=reason,
        overdue=ledger.overdue(run.tenant),
    )
