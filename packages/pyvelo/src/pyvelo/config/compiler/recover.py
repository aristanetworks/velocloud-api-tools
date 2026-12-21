"""Prove interrupted effects from fresh evidence and recompile the remaining intent."""

from contextlib import suppress
from dataclasses import dataclass
from typing import Literal

from pyvelo.config.bindings.desired import PutError
from pyvelo.config.compiler.actions import Blocked
from pyvelo.config.compiler.baseline import Binding
from pyvelo.config.compiler.compose import Intent
from pyvelo.config.compiler.dag import to_dag
from pyvelo.config.compiler.decode import decode
from pyvelo.config.compiler.envelopes import Reading, limitation
from pyvelo.config.compiler.execute import evidence, fresh
from pyvelo.config.compiler.graph import Graph
from pyvelo.config.compiler.ground import ground
from pyvelo.config.compiler.issues import IssueCode
from pyvelo.config.compiler.journal import Attempt, Expectation, RunId, Stage
from pyvelo.config.compiler.keys import External
from pyvelo.config.compiler.ledger import Busy, Lease, Ledger
from pyvelo.config.compiler.publish import VerifiedBindings
from pyvelo.config.compiler.publish.associations import ModuleBase, validate_refs
from pyvelo.config.compiler.publish.contract import GroupImage, Postimage
from pyvelo.config.compiler.queries import inventory_needs
from pyvelo.config.compiler.reconcile import reconcile
from pyvelo.config.compiler.review import Review, digest_of, review
from pyvelo.config.compiler.solve import solve
from pyvelo.config.compiler.transport import (
    ExecutionPort,
    image_digest,
    protected_digest,
)
from pyvelo.core.identity import AddressGroupId, AddressGroupIdentity, ResolutionError
from pyvelo.core.json import is_dict, is_list, whole
from pyvelo.resolvers.inventory import continuity


@dataclass(frozen=True, slots=True)
class Recovery:
    """Only independently proven effects can release the tenant fence."""

    outcome: Literal["unsent", "record", "partial", "pending", "changed", "quarantine"]
    binding: Binding | None = None

    @property
    def requires_review(self) -> bool:
        """A changed footprint cannot inherit approval."""
        return self.outcome in ("changed", "partial", "quarantine")


def _module(expected: Expectation, reading: Reading) -> Recovery:
    if (
        not reading.identities
        or protected_digest(reading, expected.unit, None) != expected.protected
    ):
        return Recovery("changed")
    (module,) = (m for m in reading.modules if m.unit == expected.unit)
    data = module.row.get("data")
    refs = module.row.get("refs")
    if not is_dict(data) or not is_dict(refs):
        return Recovery("partial")
    validate_refs(
        ModuleBase.for_write(module, reading),
        VerifiedBindings(reading.identities, expected.pins),
    )
    if (
        image_digest(
            Postimage(data, refs), churn="ref_id" in reading.capabilities.transforms
        )
        != expected.postimage
    ):
        return Recovery("partial")
    return Recovery("record")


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


def _group(attempt: Attempt, reading: Reading) -> Recovery:
    expected = attempt.expected
    identity = _identity(attempt, reading)
    if not identity:
        return Recovery("quarantine" if expected.outputs else "changed")
    if (
        protected_digest(reading, None, AddressGroupId(identity.id))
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
        or image_digest(GroupImage(identity.name, data, identity)) != expected.postimage
    ):
        return Recovery("partial")
    if not expected.outputs:
        return Recovery("record")
    owner = expected.entity
    return Recovery(
        "record", Binding(owner, External(owner.tenant, identity), custody=True)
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
        or not all(graph.covers(n) for n in inventory_needs(tenant))
        or graph != decode(fresh, fresh.identities)
        or any(i.blocking for i in graph.issues)
    ):
        return Recovery("pending")
    return _observed(attempt, fresh, graph)


def _observed(attempt: Attempt, fresh: Reading, graph: Graph) -> Recovery:
    expected = attempt.expected
    if expected.skipped and not expected.capabilities:
        return Recovery(
            "record" if digest_of(graph) == expected.postimage else "changed"
        )
    if digest_of(fresh.capabilities) != expected.capabilities:
        return Recovery("changed")
    if digest_of(graph) == expected.preimage and not expected.skipped:
        return Recovery("pending")
    try:
        return _module(expected, fresh) if expected.unit else _group(attempt, fresh)
    except (ValueError, ResolutionError, PutError):
        return Recovery("partial")


def _blocked(code: IssueCode) -> Blocked:
    return Blocked("need_observation", (), issues=(limitation(code),))


def _resolve(
    lease: Lease, ledger: Ledger, reading: Reading, graph: Graph, intent: Intent
) -> Blocked | None:
    for attempt in ledger.pending(lease.tenant):
        recovery = recover(attempt, reading, graph)
        if recovery.outcome == "unsent":
            ledger.unsent(lease, attempt.key)
        elif recovery.outcome == "record":
            expected = attempt.expected
            if expected.source and expected.source != digest_of(intent):
                return _blocked("review_required")
            result = evidence(
                expected, graph, intent, ledger.snapshot(lease.tenant), recovery.binding
            )
            ledger.record(lease, attempt.key, result)
        elif attempt.expected.outputs:
            return _blocked("uncertain_create")
        elif recovery.outcome == "partial":
            return _blocked("partial_effect")
        else:
            return _blocked("stale" if recovery.requires_review else "pending_effect")
    return None


async def resume(
    run: RunId, ledger: Ledger, port: ExecutionPort, intent: Intent
) -> Review | Blocked:
    """Acquire a recovery-only lease and return a new review without dispatching."""
    if (
        port.budget.ledger is not ledger
        or not intent.target
        or intent.target.key != ledger.workspace
    ):
        return _blocked("tenant_mismatch")
    base = ledger.snapshot(run.tenant)
    lease = None
    try:
        lease = ledger.acquire(
            run.tenant,
            base.revision,
            str(run.value),
            int(ledger.clock()) + 60,
            recovery=run,
        )
        reading, graph = await fresh(port, run.tenant, verification=True)
        ledger.check(lease)
        if blocked := _resolve(lease, ledger, reading, graph, intent):
            return blocked
        base = ledger.snapshot(run.tenant)
        changes = reconcile(intent, graph, base)
        current = port.contract(graph)
        solution = solve(ground(changes, graph, current.contracts), current.limits)
        if isinstance(solution, Blocked):
            return solution
        return review(intent, base, changes, to_dag(solution), current)
    except (Busy, ValueError, ResolutionError):
        return _blocked("review_required")
    finally:
        if lease:
            with suppress(Busy):
                ledger.release(lease)
