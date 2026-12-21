import asyncio
import sqlite3
from contextlib import closing
from dataclasses import replace
from pathlib import Path
from typing import Literal
from uuid import UUID

import pytest
from compiler_examples import (
    ADDRESSES,
    GROUP,
    NEW,
    PREFIX,
    claim_for,
    create_group,
    load_reading,
)
from compiler_execution import Port, approve, installed
from compiler_graphs import EMPTY
from compiler_publication import publication
from compiler_readings import TENANT
from fake_vco import UPDATE
from fake_vco_groups import INSERT_GROUP
from pyvelo.config.bindings.helpers import rows_at
from pyvelo.config.compiler.actions import Blocked
from pyvelo.config.compiler.baseline import BoundClaim
from pyvelo.config.compiler.binding import align
from pyvelo.config.compiler.claims import Equals, ExactMembers
from pyvelo.config.compiler.compare import compare, satisfies
from pyvelo.config.compiler.coverage import Need, ReadScope, Unit
from pyvelo.config.compiler.decode import decode
from pyvelo.config.compiler.envelopes import Reading
from pyvelo.config.compiler.execute import execute, fresh
from pyvelo.config.compiler.journal import (
    Attempt,
    AttemptKey,
    BindCreated,
    ConfirmAbsent,
    Expectation,
    Obligation,
    RunId,
    TerminalReceipt,
    Verified,
)
from pyvelo.config.compiler.keys import Facet, Field
from pyvelo.config.compiler.ledger import Lease, Ledger, open_ledger
from pyvelo.config.compiler.publish.contract import Answer
from pyvelo.config.compiler.recover import recover, resume
from pyvelo.config.compiler.review import Review
from pyvelo.config.compiler.values import Known
from pyvelo.core.identity import AddressGroupIdentity

type Boundary = Literal[
    "prepared", "sending", "sent", "answered", "verified", "recorded"
]


def _interrupt(
    patch: pytest.MonkeyPatch, ordinal: int, stage: Boundary, path: Path
) -> None:
    prepare = Ledger.prepare
    sending = Ledger.sending
    answer = Ledger.answer
    record = Ledger.record

    def stop(index: int, point: Boundary) -> None:
        if index == ordinal and stage == point:
            path.with_suffix(".restart").touch(mode=0o600)
            with (
                closing(sqlite3.connect(path)) as db,
                closing(sqlite3.connect(path.with_suffix(".restart"))) as restart,
            ):
                db.backup(restart)
            raise asyncio.CancelledError

    def prepared(store: Ledger, lease: Lease, attempt: Attempt) -> None:
        prepare(store, lease, attempt)
        stop(attempt.key.occurrence, "prepared")

    def marked(store: Ledger, lease: Lease, key: AttemptKey) -> None:
        sending(store, lease, key)
        stop(key.occurrence, "sending")

    def answered(store: Ledger, lease: Lease, key: AttemptKey, result: Answer) -> None:
        stop(key.occurrence, "sent")
        answer(store, lease, key, result)
        stop(key.occurrence, "answered")

    def verified(store: Ledger, lease: Lease, key: AttemptKey, result: Verified) -> int:
        stop(key.occurrence, "verified")
        revision = record(store, lease, key, result)
        stop(key.occurrence, "recorded")
        return revision

    patch.setattr(Ledger, "prepare", prepared)
    patch.setattr(Ledger, "sending", marked)
    patch.setattr(Ledger, "answer", answered)
    patch.setattr(Ledger, "record", verified)


@pytest.mark.parametrize("ordinal", [1, 2])
@pytest.mark.parametrize(
    "stage", ["prepared", "sending", "sent", "answered", "verified", "recorded"]
)
async def test_reopen_at_each_boundary_never_blindly_replays_an_insert(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, ordinal: int, stage: Boundary
) -> None:
    path = tmp_path / "ledger"
    with open_ledger(path, workspace="test", clock=lambda: 1) as store:
        plan, port = await installed(store)
        with monkeypatch.context() as patch:
            _interrupt(patch, ordinal, stage, path)
            interrupted = await execute(plan, approve(plan), store, port)
    with open_ledger(
        path.with_suffix(".restart"), workspace="test", clock=lambda: 100
    ) as reopened:
        restarted = Port(reopened, port.case)
        before_resume = port.fake.count(INSERT_GROUP)
        result = await resume(interrupted.run, reopened, restarted, plan.intent)
        assert port.fake.count(INSERT_GROUP) == before_resume
        if stage == "sending" or (ordinal == 1 and stage == "sent"):
            assert isinstance(result, Blocked)
            assert result.issues[0].code == (
                "uncertain_create" if ordinal == 1 else "pending_effect"
            )
            assert reopened.pending(TENANT)
            assert before_resume == int(ordinal == 2 or stage == "sent")
            return
        assert isinstance(result, Review)
        assert not result.admission
        assert not reopened.pending(TENANT)
        expected_count = 3 - ordinal if stage == "prepared" else 2 - ordinal
        assert len(result.dag.nodes) == expected_count
        if expected_count == 1:
            assert result.dag.nodes[1].candidate.operation.variant == "publish_firewall"
        complete = await execute(result, approve(result), reopened, restarted)
        assert complete.stored
        assert port.fake.count(INSERT_GROUP) == 1
        assert port.fake.count(UPDATE) == 1
        base = reopened.snapshot(TENANT)
        assert base.revision == 3
        _, graph = await fresh(restarted, TENANT, verification=True)
        wanted = align(plan.intent, graph, base).claims
        assert {(p.slot, p.predicate, p.origins) for p in base.previous} == {
            (c.slot, c.claim.predicate, c.claim.origins) for c in wanted
        }
        assert all(satisfies(p.predicate, p.verified) for p in base.previous)
        assert len(base.previous) == len(plan.intent.claims)
        assert reopened.can_retire("test", NEW)


async def test_same_name_after_lost_insert_is_quarantined_even_with_new_intent(
    tmp_path: Path,
) -> None:
    with open_ledger(tmp_path / "ledger", workspace="test") as store:
        plan, port = await installed(store)
        port.fake.lose_next(INSERT_GROUP)
        lost = await execute(plan, approve(plan), store, port)
        reading, graph = await fresh(port, TENANT, verification=True)
        (attempt,) = store.pending(TENANT)
        assert recover(attempt, reading, graph).outcome == "quarantine"
        changed = replace(plan.intent, manifest_digest="changed")
        assert isinstance(await resume(lost.run, store, port, changed), Blocked)
        assert port.fake.count(INSERT_GROUP) == 1


async def test_answer_is_insufficient_after_a_partial_effect(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "ledger"
    with open_ledger(path, workspace="test") as store:
        plan, port = await installed(store)
        with monkeypatch.context() as patch:
            _interrupt(patch, 1, "answered", path)
            receipt = await execute(plan, approve(plan), store, port)
        (attempt,) = store.pending(TENANT)
        assert attempt.answer
        assert attempt.answer.created_id
        reading, graph = await fresh(port, TENANT, verification=True)
        assert recover(attempt, reading, graph).outcome == "record"
        reordered = replace(
            reading, modules=reading.modules[::-1], witnesses=reading.witnesses[::-1]
        )
        assert reordered.identities
        assert (
            recover(attempt, reordered, decode(reordered, reordered.identities)).outcome
            == "record"
        )
        port.fake.store.objects[attempt.answer.created_id]["data"] = []
        altered, current = await fresh(port, TENANT, verification=True)
        assert recover(attempt, altered, current).outcome == "partial"
        assert isinstance(await resume(receipt.run, store, port, plan.intent), Blocked)
        assert not store.can_retire("test", NEW)


async def test_recovery_preserves_rule_id_assignment_after_a_save(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "ledger"
    with open_ledger(path, workspace="test") as store:
        plan, port = await installed(store)
        with monkeypatch.context() as patch:
            _interrupt(patch, 2, "answered", path)
            receipt = await execute(plan, approve(plan), store, port)
        (attempt,) = store.pending(TENANT)
        unit = attempt.expected.unit
        assert unit
        row = port.fake.store.rows[unit.module_id]
        rules = rows_at(rows_at(row, "data", "segments")[0], "outbound")
        rules[0]["ruleLogicalId"] = str(UUID(int=1007))
        result = await resume(receipt.run, store, port, plan.intent)
        assert isinstance(result, Review)
        assert not result.dag.nodes
        assert not result.admission


async def test_recovery_accepts_network_normalization_but_protects_group_metadata(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "ledger"
    case = publication(
        await load_reading(),
        replace(EMPTY, claims=(claim_for(ADDRESSES, ExactMembers((PREFIX,))),)),
    )
    with open_ledger(path, workspace="test") as store:
        plan, port = await installed(store, case)
        with monkeypatch.context() as patch:
            _interrupt(patch, 1, "answered", path)
            await execute(plan, approve(plan), store, port)
        (attempt,) = store.pending(TENANT)
        identity = next(
            b.external.resolver_identity
            for b in attempt.expected.pins
            if b.entity == GROUP
        )
        assert isinstance(identity, AddressGroupIdentity)
        row = port.fake.store.objects[identity.id]
        row["data"][0]["ip"] = "203.0.113.4"
        reading, graph = await fresh(port, TENANT, verification=True)
        assert recover(attempt, reading, graph).outcome == "record"
        row["description"] = "changed"
        reading, graph = await fresh(port, TENANT, verification=True)
        assert recover(attempt, reading, graph).requires_review


@pytest.mark.parametrize("change", ["manifest", "capabilities", "permissions", "none"])
async def test_interrupted_release_still_requires_the_reviewed_inputs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, change: str
) -> None:
    path = tmp_path / "ledger"
    case = publication(await load_reading(), EMPTY)
    with open_ledger(path, workspace="test") as store:
        plan, port = await installed(store, case)
        with monkeypatch.context() as patch:
            _interrupt(patch, 1, "answered", path)
            with pytest.raises(asyncio.CancelledError):
                await execute(plan, approve(plan), store, port)
        (attempt,) = store.pending(TENANT)
        intent = plan.intent
        if change == "manifest":
            intent = replace(intent, manifest_digest="changed")
        elif change == "capabilities":
            case.reader.capabilities = replace(
                case.reader.capabilities, conditional_version=False
            )
        elif change == "permissions":
            port.case = replace(
                case,
                plan=replace(plan, evidence=replace(plan.evidence, permissions="read")),
            )
        result = await resume(attempt.key.run, store, port, intent)
        if change == "none":
            assert isinstance(result, Review)
            assert not store.snapshot(TENANT).previous
            return
        assert isinstance(result, Blocked)
        assert store.snapshot(TENANT).previous == plan.baseline.previous


@pytest.mark.parametrize("repeated", [False, True])
async def test_completed_restoration_survives_changed_manifest_and_settles_locally(
    tmp_path: Path,
    *,
    repeated: bool,
) -> None:
    case = publication(await load_reading(), EMPTY)
    with open_ledger(tmp_path / "ledger", workspace="test") as store:
        plan, port = await installed(store, case)
        run = RunId(TENANT, UUID(int=33))
        lease = store.acquire(TENANT, 1, "worker", int(store.clock()) + 60)
        store.begin(lease, run, "old", "digest", "scope")
        step = AttemptKey(run, 1, 1)
        (prior,) = plan.baseline.previous
        restore = BoundClaim(ADDRESSES, claim_for(ADDRESSES, prior.predicate))
        effect = replace(
            prior,
            predicate=ExactMembers((PREFIX,)),
            verified=Known(frozenset({PREFIX})),
        )
        store.prepare(lease, Attempt(step, Expectation(GROUP, "pre", "post", (), ())))
        store.sending(lease, step)
        store.answer(lease, step, Answer("confirmed", 1))
        store.record(
            lease,
            step,
            Verified(
                "verified",
                progress=(effect,),
                obligations=(Obligation("restore", effect, 9999999999, restore),),
            ),
        )
        store.release(lease)
        renewed = await resume(
            run,
            store,
            port,
            replace(
                EMPTY,
                manifest_digest="changed",
                claims=(restore.claim,) if repeated else (),
            ),
        )
        assert isinstance(renewed, Review)
        assert renewed.baseline.obligations == (restore,)
        receipt = await execute(renewed, approve(renewed), store, port)
        assert not receipt.sent
        assert receipt.stored
        assert not receipt.obligations
        after = store.snapshot(TENANT)
        assert not after.progress
        assert after.previous == ((prior,) if repeated else ())
        again = await resume(receipt.run, store, port, renewed.intent)
        assert isinstance(again, Review)
        assert not again.changes.ledger_edits.owners
        unchanged = await execute(again, approve(again), store, port)
        assert unchanged.stored
        assert unchanged.revision == after.revision


async def test_reopened_progress_allows_only_the_verified_intermediate_membership(
    tmp_path: Path,
) -> None:
    example = await load_reading()
    (prior,) = example.base.previous
    assert isinstance(prior.predicate, ExactMembers)
    members = (*prior.predicate.members, PREFIX)
    temporary = replace(
        prior, predicate=ExactMembers(members), verified=Known(frozenset(members))
    )
    final = BoundClaim(ADDRESSES, claim_for(ADDRESSES, ExactMembers((PREFIX,))))
    path = tmp_path / "db"
    run = RunId(TENANT, UUID(int=89))
    with open_ledger(path, workspace="test", clock=lambda: 1) as store:
        await installed(store, publication(example, EMPTY))
        lease = store.acquire(TENANT, 1, "worker", 8)
        store.begin(lease, run, "old", "digest", "scope")
        key = AttemptKey(run, 1, 1)
        addition = BoundClaim(ADDRESSES, claim_for(ADDRESSES, temporary.predicate))
        store.prepare(
            lease, Attempt(key, Expectation(GROUP, "pre", "post", (), (addition,)))
        )
        store.sending(lease, key)
        store.answer(lease, key, Answer("confirmed", 1))
        store.record(
            lease,
            key,
            Verified(
                "effect",
                progress=(temporary,),
                obligations=(Obligation("cutover", temporary, 17, final),),
            ),
        )
    with open_ledger(path, workspace="test", clock=lambda: 9) as reopened:
        base = reopened.snapshot(TENANT)
        assert base.previous == (prior,)
        assert base.obligations == (final,)
        for fact, outcome in (
            (temporary.verified, "apply"),
            (prior.verified, "conflict"),
        ):
            graph = replace(example.graph, facts={ADDRESSES: fact})
            (assessment,) = compare((final,), graph, base)
            assert assessment.decision.outcome == outcome


async def test_resume_stops_and_preserves_pending_work_on_read_timeout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def unavailable(
        _port: Port, _needs: tuple[Need, ...], *, scope: ReadScope | None = None
    ) -> Reading:
        assert scope is not None
        raise TimeoutError

    with open_ledger(tmp_path / "db", workspace="test") as store:
        plan, port = await installed(store)
        port.fake.lose_next(INSERT_GROUP)
        receipt = await execute(plan, approve(plan), store, port)
        pending = store.pending(TENANT)
        monkeypatch.setattr(Port, "read", unavailable)
        result = await resume(receipt.run, store, port, plan.intent)
        assert isinstance(result, Blocked)
        assert store.pending(TENANT) == pending
        assert port.fake.count(INSERT_GROUP) == 1


@pytest.mark.parametrize("ordinal", [1, 2])
async def test_unrelated_module_edits_do_not_quarantine_a_confirmed_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, ordinal: int
) -> None:
    path = tmp_path / "db"
    with open_ledger(path, workspace="test") as store:
        plan, port = await installed(store)
        with monkeypatch.context() as patch:
            _interrupt(patch, ordinal, "answered", path)
            receipt = await execute(plan, approve(plan), store, port)
        unit = plan.dag.nodes[2].unit
        assert isinstance(unit, Unit)
        outside = next(
            stack.edge
            for stack in port.fake.store.stacks.values()
            if stack.profile != unit.configuration_id
        )
        port.fake.store.module_row(outside, "deviceSettings")["data"]["note"] = (
            "changed"
        )
        restored = await resume(receipt.run, store, port, plan.intent)
        assert isinstance(restored, Review)
        assert len(restored.dag.nodes) == 2 - ordinal
        assert not store.pending(TENANT)
        assert port.fake.count(INSERT_GROUP) == 1


async def test_approved_identity_resolves_a_lost_create_without_granting_custody(
    tmp_path: Path,
) -> None:
    path = tmp_path / "db"
    with open_ledger(path, workspace="test", clock=lambda: 1) as store:
        plan, port = await installed(store)
        port.fake.lose_next(INSERT_GROUP)
        lost = await execute(plan, approve(plan), store, port)
        (attempt,) = store.pending(TENANT)
        reading, _ = await fresh(port, TENANT, verification=True)
        assert reading.identities
        known = {b.external.resolver_identity for b in plan.baseline.bindings}
        (created,) = (
            i for i in reading.identities.address_groups.identities() if i not in known
        )
        approval = BindCreated(attempt.key, lost.revision, 200, UUID(int=41), created)
    with open_ledger(path, workspace="test", clock=lambda: 100) as reopened:
        restarted = Port(reopened, port.case)
        rejected = await resume(
            lost.run, reopened, restarted, plan.intent, approval=approval
        )
        assert isinstance(rejected, Blocked)
        absent = ConfirmAbsent(attempt.key, lost.revision, 200, UUID(int=42))
        restarted.approvals.add(absent)
        assert isinstance(
            await resume(lost.run, reopened, restarted, plan.intent, approval=absent),
            Blocked,
        )
        for invalid in (
            replace(approval, identity=replace(created, logical_id=UUID(int=1234567))),
            replace(approval, expires_at=100),
            replace(approval, revision=0),
            replace(approval, key=replace(attempt.key, number=2)),
        ):
            restarted.approvals.add(invalid)
            blocked = await resume(
                lost.run, reopened, restarted, plan.intent, approval=invalid
            )
            assert isinstance(blocked, Blocked)
            assert reopened.pending(TENANT) == (attempt,)
        restarted.approvals.add(approval)
        remaining = await resume(
            lost.run, reopened, restarted, plan.intent, approval=approval
        )
        assert isinstance(remaining, Review)
        assert not reopened.pending(TENANT)
        assert not reopened.can_retire("test", NEW)
        assert len(remaining.dag.nodes) == 1
        assert not port.fake.count(UPDATE)
        assert isinstance(
            await resume(lost.run, reopened, restarted, plan.intent, approval=approval),
            Blocked,
        )
        assert (
            await execute(remaining, approve(remaining), reopened, restarted)
        ).stored
        assert port.fake.count(INSERT_GROUP) == port.fake.count(UPDATE) == 1


@pytest.mark.parametrize("ordinal", [1, 2])
async def test_only_terminal_absence_and_new_review_can_release_a_dispatch(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    ordinal: int,
) -> None:
    path = tmp_path / "ledger"
    with open_ledger(path, workspace="test", clock=lambda: 1) as store:
        plan, port = await installed(store)
        with monkeypatch.context() as patch:
            _interrupt(patch, ordinal, "sending", path)
            receipt = await execute(plan, approve(plan), store, port)
    with open_ledger(
        path.with_suffix(".restart"), workspace="test", clock=lambda: 100
    ) as reopened:
        restarted = Port(reopened, port.case)
        (attempt,) = reopened.pending(TENANT)
        approval = ConfirmAbsent(attempt.key, receipt.revision, 200, UUID(int=42))
        for candidate in (None, approval):
            result = await resume(
                receipt.run, reopened, restarted, plan.intent, approval=candidate
            )
            assert isinstance(result, Blocked)
            assert reopened.pending(TENANT) == (attempt,)
        restarted.approvals.add(approval)
        assert attempt.sending_at == 1
        proof = TerminalReceipt(
            attempt.key, approval.proof, attempt.sending_at, 99, "rejected"
        )
        for invalid in (
            None,
            replace(proof, sending_at=0),
            replace(proof, observed_at=1),
            replace(proof, observed_at=101),
            replace(proof, key=replace(proof.key, occurrence=3)),
        ):
            if invalid:
                restarted.receipts.add(invalid)
            assert isinstance(
                await resume(
                    receipt.run, reopened, restarted, plan.intent, approval=approval
                ),
                Blocked,
            )
            assert reopened.pending(TENANT) == (attempt,)
        restarted.receipts.add(proof)
        remaining = await resume(
            receipt.run, reopened, restarted, plan.intent, approval=approval
        )
        assert isinstance(remaining, Review)
        assert remaining.baseline.revision == receipt.revision + 1
        assert not reopened.pending(TENANT)
        assert port.fake.count(INSERT_GROUP) == ordinal - 1
        assert not port.fake.count(UPDATE)
        assert (
            await execute(plan, approve(plan), reopened, restarted)
        ).reason == "stale"
        assert (
            await execute(remaining, approve(remaining), reopened, restarted)
        ).stored
        assert port.fake.count(INSERT_GROUP) == port.fake.count(UPDATE) == 1


@pytest.mark.parametrize("ordinal", [1, 2])
async def test_explicit_rejection_and_unchanged_readback_allow_a_fresh_review(
    tmp_path: Path, ordinal: int
) -> None:
    with open_ledger(tmp_path / "db", workspace="test", clock=lambda: 1) as store:
        plan, port = await installed(store)
        method = INSERT_GROUP if ordinal == 1 else UPDATE
        port.fake.fail_next(method)
        stopped = await execute(plan, approve(plan), store, port)
        (attempt,) = store.pending(TENANT)
        assert attempt.answer == Answer("refused")
        reviewed = await resume(stopped.run, store, port, plan.intent)
        assert isinstance(reviewed, Review)
        assert not store.pending(TENANT)
        assert port.fake.count(method) == 1
        assert (await execute(reviewed, approve(reviewed), store, port)).stored
        assert port.fake.count(method) == 2


async def test_interrupted_local_settlement_recovers_with_the_same_group_evidence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    example = await load_reading()
    (prior,) = example.base.previous
    base = replace(example.base, bindings=example.base.bindings[:1], previous=())
    create = create_group()
    intent = replace(
        create, claims=(*create.claims, claim_for(ADDRESSES, prior.predicate))
    )
    case = publication(replace(example, base=base), intent)
    path = tmp_path / "db"
    with open_ledger(path, workspace="test") as store:
        plan, port = await installed(store, case)
        with monkeypatch.context() as patch:
            _interrupt(patch, 2, "answered", path)
            with pytest.raises(asyncio.CancelledError):
                await execute(plan, approve(plan), store, port)
        (attempt,) = store.pending(TENANT)
        assert attempt.expected.skipped
        renewed = await resume(attempt.key.run, store, port, intent)
        assert isinstance(renewed, Review)
        assert not renewed.dag.nodes
        assert not store.pending(TENANT)
        assert prior in store.snapshot(TENANT).previous
        assert port.fake.count(INSERT_GROUP) == 1


async def test_overdue_repair_can_preserve_an_already_converged_name(
    tmp_path: Path,
) -> None:
    example = await load_reading()
    (effect,) = example.base.previous
    restore = BoundClaim(ADDRESSES, claim_for(ADDRESSES, ExactMembers((PREFIX,))))
    slot = replace(ADDRESSES, path=(Field("name"),), facet=Facet.VALUE)
    name = example.base.bindings[0].external.resolver_identity.name
    intent = replace(EMPTY, claims=(claim_for(slot, Equals(name)), restore.claim))
    now = 1
    with open_ledger(tmp_path / "db", workspace="test", clock=lambda: now) as store:
        _, port = await installed(store, publication(example, EMPTY))
        run = RunId(TENANT, UUID(int=22))
        key = AttemptKey(run, 1, 1)
        lease = store.acquire(TENANT, 1, "worker", 60)
        store.begin(lease, run, "old", "digest", "scope")
        store.prepare(lease, Attempt(key, Expectation(GROUP, "pre", "post", (), ())))
        store.sending(lease, key)
        store.answer(lease, key, Answer("confirmed", 1))
        store.record(
            lease,
            key,
            Verified(
                "witness",
                progress=(effect,),
                obligations=(Obligation("repair", effect, 17, restore),),
            ),
        )
        store.release(lease)
        now = 17
        plan = await resume(run, store, port, intent)
        assert isinstance(plan, Review)
        assert plan.changes.goals == (restore,)
        assert len(plan.changes.claims_for(GROUP)) == 2
        receipt = await execute(plan, approve(plan), store, port)
        assert receipt.stored
        assert receipt.sent == 1
        assert not receipt.overdue


@pytest.mark.parametrize("alter_target", [False, True])
async def test_in_scope_edit_is_reported_separately_from_a_verified_save(
    tmp_path: Path, *, alter_target: bool
) -> None:
    path = tmp_path / "db"
    with open_ledger(path, workspace="test") as store:
        plan, port = await installed(store)
        unit = plan.dag.nodes[2].unit
        assert isinstance(unit, Unit)
        affected = next(
            stack.edge
            for stack in port.fake.store.stacks.values()
            if stack.profile == unit.configuration_id
        )
        sibling = port.fake.store.module_row(affected, "deviceSettings")

        def outside_edit() -> None:
            if port.fake.count(UPDATE):
                sibling["data"]["note"] = "external value"

        port.after_send = outside_edit
        stopped = await execute(plan, approve(plan), store, port)
        assert stopped.reason == "outside_edit"
        assert stopped.recorded == (1,)
        if alter_target:
            port.fake.store.rows[unit.module_id]["data"]["note"] = "target changed"
    with open_ledger(path, workspace="test") as reopened:
        restarted = Port(reopened, port.case)
        result = await resume(stopped.run, reopened, restarted, plan.intent)
        assert port.fake.count(UPDATE) == 1
        if alter_target:
            assert isinstance(result, Blocked)
            assert reopened.pending(TENANT)
            return
        assert isinstance(result, Review)
        assert not reopened.pending(TENANT)
        assert not result.dag.nodes
        (edit,) = result.outside_edits
        assert edit.unit.configuration_id == affected
        assert edit.unit.module_id == sibling["id"]
        assert edit.before != edit.after
        assert "deviceSettings" in result.render()
        assert "external value" not in result.render()
        assert result.digest != replace(result, outside_edits=()).digest
        assert (await execute(result, approve(result), reopened, restarted)).stored
        assert port.fake.count(UPDATE) == 1
        assert sibling["data"]["note"] == "external value"
