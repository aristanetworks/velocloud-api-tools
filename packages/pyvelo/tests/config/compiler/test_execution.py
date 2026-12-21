import asyncio
import sqlite3
import time
from contextlib import closing
from dataclasses import replace
from pathlib import Path
from uuid import UUID

import anyio
import httpx2
import pytest
from api_tokens import TOKEN
from compiler_examples import (
    ADDRESSES,
    PREFIX,
    PROFILE,
    claim_for,
    create_group,
    load_reading,
    positioned,
)
from compiler_execution import Port, approve, installed
from compiler_graphs import EMPTY, ORIGIN
from compiler_publication import CAPS, publication
from compiler_readings import TENANT, consistent_reader
from fake_vco_groups import INSERT_GROUP
from pyvelo.client import VcoClient
from pyvelo.config.compiler.baseline import Baseline, Binding
from pyvelo.config.compiler.budget import Dispatch
from pyvelo.config.compiler.claims import ExactMembers
from pyvelo.config.compiler.compose import Selection
from pyvelo.config.compiler.coverage import Need, ReadScope, Unit
from pyvelo.config.compiler.decode import decode
from pyvelo.config.compiler.envelopes import PageBatch, Reading
from pyvelo.config.compiler.execute import execute
from pyvelo.config.compiler.journal import AttemptKey
from pyvelo.config.compiler.keys import Entity, External, Key
from pyvelo.config.compiler.ledger import Lease, Ledger, open_ledger
from pyvelo.config.compiler.observe import ClientReader
from pyvelo.config.compiler.queries import inventory_needs
from pyvelo.config.compiler.reconcile import reconcile
from pyvelo.config.compiler.recover import resume
from pyvelo.config.compiler.registry import Selector
from pyvelo.config.compiler.review import Review
from pyvelo.config.compiler.values import Known
from pyvelo.core.identity import ProfileIdentity
from pyvelo.testing import make_transport


async def test_two_verified_publications_converge_and_cannot_be_replayed(
    tmp_path: Path,
) -> None:
    with open_ledger(tmp_path / "ledger", workspace="test") as store:
        plan, port = await installed(store)
        healthy = await execute(plan, approve(plan), store, port)
        assert healthy.recorded == (1, 2)
        assert healthy.stored
        assert healthy.delivery == "unverified"
        assert healthy.revision == 3
        with closing(sqlite3.connect(tmp_path / "ledger")) as db:
            assert db.execute("SELECT status,expected FROM runs").fetchone() == (
                "stored",
                3,
            )
        assert healthy.sent == 2
        assert not store.pending(TENANT)
        assert port.fake.count(INSERT_GROUP) == 1
        with port.budget.dispatch(Dispatch("verify")):
            fresh = await port.read(inventory_needs(TENANT))
        assert fresh.identities
        base = store.snapshot(TENANT)
        residual = reconcile(plan.intent, decode(fresh, fresh.identities), base)
        assert not residual.blocked
        assert not residual.goals
        assert not residual.ledger_edits.owners
        assert not (await execute(plan, approve(plan), store, port)).sent


async def test_changed_guard_or_unapproved_effect_never_reaches_dispatch(
    tmp_path: Path,
) -> None:
    with open_ledger(tmp_path / "ledger", workspace="test") as store:
        plan, port = await installed(store)
        invalid = replace(approve(plan), effects=frozenset())
        assert not (await execute(plan, invalid, store, port)).sent
        port.limit = 4
        stale = await execute(plan, approve(plan), store, port)
        assert stale.sent == 0
        assert stale.reason == "stale"
        assert not stale.stored
        assert not port.fake.count(INSERT_GROUP)
        assert store.snapshot(TENANT) == plan.baseline


async def test_lost_create_blocks_publication_and_another_execution(
    tmp_path: Path,
) -> None:
    with open_ledger(tmp_path / "ledger", workspace="test") as store:
        plan, port = await installed(store)
        port.fake.lose_next(INSERT_GROUP)
        lost = await execute(plan, approve(plan), store, port)
        assert lost.uncertain == (1,)
        assert not lost.started(2)
        assert lost.outcomes[1].by == (1,)
        assert store.snapshot(TENANT).previous == plan.baseline.previous
        assert store.pending(TENANT)[0].stage == "uncertain"
        assert not (await execute(plan, approve(plan), store, port)).sent
        assert port.fake.count(INSERT_GROUP) == 1


async def test_pre_send_expiry_is_definitively_unsent(tmp_path: Path) -> None:
    with open_ledger(tmp_path / "ledger", workspace="test") as store:
        plan, port = await installed(store)
        port.before_send = lambda: setattr(store, "clock", lambda: 10**12)
        receipt = await execute(plan, approve(plan), store, port)
        assert not receipt.sent
        assert not port.fake.count(INSERT_GROUP)
        assert not store.pending(TENANT)


async def test_expiry_after_dispatch_leaves_a_fenced_attempt(tmp_path: Path) -> None:
    with open_ledger(tmp_path / "ledger", workspace="test") as store:
        plan, port = await installed(store)
        port.after_send = lambda: setattr(store, "clock", lambda: 10**12)
        receipt = await execute(plan, approve(plan), store, port)
        assert receipt.uncertain == (1,)
        assert receipt.reason == "lease_expired"
        assert store.pending(TENANT)[0].stage == "sending"
        assert not receipt.started(2)
        assert len(store.snapshot(TENANT).bindings) == 3


async def test_release_changes_only_local_ownership(tmp_path: Path) -> None:
    case = publication(await load_reading(), EMPTY)
    with open_ledger(tmp_path / "ledger", workspace="test") as store:
        plan, port = await installed(store, case)
        receipt = await execute(plan, approve(plan), store, port)
        assert receipt.stored
        assert receipt.sent == 0
        assert receipt.revision == 2
        assert not store.snapshot(TENANT).previous
        assert store.snapshot(TENANT).bindings == plan.baseline.bindings


async def test_refused_create_does_not_authorize_a_second_call(tmp_path: Path) -> None:
    with open_ledger(tmp_path / "ledger", workspace="test") as store:
        plan, port = await installed(store)
        port.fake.fail_next(INSERT_GROUP)
        stopped = await execute(plan, approve(plan), store, port)
        assert stopped.sent == 1
        assert stopped.outcomes[0].status == "divergent"
        assert not stopped.recorded
        assert not stopped.started(2)
        assert port.fake.count(INSERT_GROUP) == 1


@pytest.mark.parametrize("after", [True, False])
async def test_cancelled_dispatch_preserves_its_delivery_boundary(
    tmp_path: Path, *, after: bool
) -> None:
    def cancel() -> None:
        raise asyncio.CancelledError

    with open_ledger(tmp_path / "ledger", workspace="test") as store:
        plan, port = await installed(store)
        if after:
            port.after_send = cancel
        else:
            port.before_send = cancel
        receipt = await execute(plan, approve(plan), store, port)
        assert not receipt.started(2)
        assert port.fake.count(INSERT_GROUP) == int(after)
        assert bool(store.pending(TENANT)) == after
        assert receipt.started(1) == after
        assert not receipt.stored


async def test_unmetered_client_is_refused_before_a_write(tmp_path: Path) -> None:
    with open_ledger(tmp_path / "ledger", workspace="test") as store:
        plan, port = await installed(store)
        port.writer = port.fake.client()
        receipt = await execute(plan, approve(plan), store, port)
        assert not port.fake.count(INSERT_GROUP)
        assert not receipt.stored


async def test_changed_capabilities_stop_a_release(tmp_path: Path) -> None:
    case = publication(await load_reading(), EMPTY)
    with open_ledger(tmp_path / "ledger", workspace="test") as store:
        plan, port = await installed(store, case)
        case.reader.capabilities = replace(
            case.reader.capabilities, conditional_version=False
        )
        receipt = await execute(plan, approve(plan), store, port)
        assert not receipt.stored
        assert store.snapshot(TENANT) == case.baseline


async def test_independently_converged_value_becomes_the_verified_baseline(
    tmp_path: Path,
) -> None:
    example = await load_reading()
    (original,) = example.base.previous
    old = replace(
        original, predicate=ExactMembers((PREFIX,)), verified=Known(frozenset({PREFIX}))
    )
    intent = replace(EMPTY, claims=(claim_for(ADDRESSES, original.predicate),))
    case = publication(
        replace(example, base=replace(example.base, previous=(old,))), intent
    )
    with open_ledger(tmp_path / "ledger", workspace="test") as store:
        plan, port = await installed(store, case)
        result = await execute(plan, approve(plan), store, port)
        assert not result.sent
        assert result.stored
        assert store.snapshot(TENANT).previous == (original,)


async def test_lease_expires_between_sending_marker_and_dispatch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sending = Ledger.sending

    def expire(store: Ledger, lease: Lease, key: AttemptKey) -> None:
        sending(store, lease, key)
        store.clock = lambda: 10**12

    with open_ledger(tmp_path / "ledger", workspace="test") as store:
        plan, port = await installed(store)
        monkeypatch.setattr(Ledger, "sending", expire)
        receipt = await execute(plan, approve(plan), store, port)
        assert not receipt.sent
        assert not store.pending(TENANT)
        assert not port.fake.count(INSERT_GROUP)


async def test_a_budget_wait_invalidates_the_prepared_mutation(tmp_path: Path) -> None:
    with open_ledger(tmp_path / "ledger", workspace="test") as store:
        plan, port = await installed(store)

        def fill() -> None:
            for _ in range(44):
                store.reserve_call(
                    TENANT.connection_key, lambda: port.now, None, purpose="probe"
                )

        async def change(seconds: float) -> None:
            port.limit = 4
            await port.delay(seconds)

        port.before_send = fill
        port.budget.sleep = change
        receipt = await execute(plan, approve(plan), store, port)
        assert not port.fake.count(INSERT_GROUP)
        assert not receipt.sent
        assert not store.pending(TENANT)


async def test_cancelled_inventory_worker_stops_before_a_mutation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def cancelled(_reader: ClientReader, _need: Need) -> PageBatch:
        raise asyncio.CancelledError

    with open_ledger(tmp_path / "ledger", workspace="test") as store:
        plan, port = await installed(store)
        monkeypatch.setattr(ClientReader, "fetch", cancelled)
        stopped = await execute(plan, approve(plan), store, port)
        assert not stopped.sent
        assert not stopped.stored


async def test_a_second_publication_retains_verified_rule_identities(
    tmp_path: Path,
) -> None:
    reader = consistent_reader()
    reader.capabilities = CAPS
    for row in reader.fake.store.rows.values():
        if row["name"] == "firewall":
            row.setdefault("refs", {})
    example = await load_reading(reader)
    second = Entity(TENANT, Key("Profile", "another"), 1)
    owner = next(
        s.owner
        for s in example.graph.facts
        if isinstance(s.owner, External)
        and isinstance(s.owner.resolver_identity, ProfileIdentity)
        and s.owner != example.base.bindings[1].external
    )
    base = replace(
        example.base, bindings=(*example.base.bindings, Binding(second, owner))
    )
    intent = positioned()
    extra = tuple(
        replace(c, address=replace(c.address, owner=second.key))
        for c in intent.claims
        if c.address.owner == PROFILE.key
    )
    edges = example.edges.union(
        r.source.owner for r in example.graph.incoming(owner) if r.role == "assignment"
    )
    case = publication(
        replace(example, base=base, edges=edges),
        replace(intent, claims=(*intent.claims, *extra)),
    )
    case = replace(case, reader=reader)
    with open_ledger(tmp_path / "db", workspace="test") as store:
        plan, port = await installed(store, case)
        data = port.fake.store
        other = 777777
        data.add_configuration(
            {
                "id": other,
                "name": "Unrelated",
                "logicalId": str(UUID(int=other)),
                "modules": [],
            }
        )
        data.add_edge(
            other,
            logical_id=str(UUID(int=other + 1)),
            name="unrelated",
            model_number="EDGE510",
        )
        data.add_stack(other + 2, other, edge_id=other)
        receipt = await execute(plan, approve(plan), store, port)
        assert receipt.recorded == (1, 2, 3)
        assert receipt.stored
        assert {c.entity for c in store.snapshot(TENANT).children} == {PROFILE, second}


@pytest.mark.parametrize(("window", "concurrency"), [(1, None), (None, 1)])
async def test_writer_with_an_independent_wait_queue_is_refused(
    tmp_path: Path, window: int | None, concurrency: int | None
) -> None:
    with open_ledger(tmp_path / "db", workspace="test") as store:
        plan, port = await installed(store)
        port.writer = VcoClient(
            TENANT.connection_key,
            TOKEN,
            max_retries=0,
            max_requests_per_window=window,
            max_concurrent_requests=concurrency,
            transport=port.budget.wrap(
                TENANT.connection_key, make_transport(port.fake)
            ),
        )
        receipt = await execute(plan, approve(plan), store, port)
        assert not port.fake.count(INSERT_GROUP)
        assert not receipt.sent
        assert not store.pending(TENANT)


async def test_approved_existing_binding_can_settle_without_a_remote_edit(
    tmp_path: Path,
) -> None:
    example = await load_reading()
    pin, *rest = example.base.bindings
    (prior,) = example.base.previous
    assert EMPTY.target
    selected = Selection(
        pin.entity.key, Selector(name=pin.external.resolver_identity.name), ORIGIN
    )
    intent = replace(
        EMPTY,
        target=replace(EMPTY.target, inventory=(selected,)),
        claims=(claim_for(ADDRESSES, prior.predicate),),
    )
    base = replace(example.base, bindings=tuple(rest), previous=(), reviewed=(pin,))
    case = publication(replace(example, base=base), intent)
    with open_ledger(tmp_path / "db", workspace="test") as store:
        lease = store.acquire(TENANT, 0, "setup", int(store.clock()) + 60)
        store.adopt(lease, base.bindings, ())
        store.release(lease)
        assert not case.dag.nodes
        receipt = await execute(case.plan, approve(case.plan), store, Port(store, case))
        assert not receipt.sent
        assert receipt.stored
        after = store.snapshot(TENANT)
        assert pin in after.bindings
        assert after.previous == (prior,)


@pytest.mark.parametrize("extra", [0, 500, 1000])
async def test_execution_reads_only_the_affected_profile_and_its_consumers(
    tmp_path: Path,
    extra: int,
) -> None:
    with open_ledger(tmp_path / "db", workspace="test") as store:
        plan, port = await installed(store)
        unit = plan.dag.nodes[2].unit
        assert isinstance(unit, Unit)
        store_data = port.fake.store
        other = next(
            stack
            for stack in store_data.stacks.values()
            if stack.profile != unit.configuration_id
        )
        outside = other.edge
        for number in range(10000, 10000 + extra):
            store_data.add_edge(
                number,
                logical_id=str(UUID(int=number)),
                name=f"unrelated-{number}",
                model_number="EDGE510",
            )
            store_data.add_configuration(
                {
                    "id": number,
                    "modules": [],
                    "name": store_data.configurations[outside]["name"],
                }
            )
            store_data.add_stack(number, other.profile, edge_id=number)

        def change() -> None:
            port.fake.store.module_row(outside, "deviceSettings")["data"]["note"] = (
                "changed"
            )

        port.after_send = change
        result = await execute(plan, approve(plan), store, port)
        assert result.stored
        assert len(port.fake.calls) <= 63
        profiles = port.fake.count("configuration/getConfiguration")
        assert profiles == 3
        assert port.fake.count("edge/getEdgeConfigurationStack") == profiles * len(
            port.case.edges
        )


async def test_group_only_execution_never_hydrates_a_profile(tmp_path: Path) -> None:
    example = await load_reading()
    case = publication(replace(example, base=Baseline(TENANT, 1)), create_group())
    with open_ledger(tmp_path / "db", workspace="test") as store:
        plan, port = await installed(store, case)
        result = await execute(plan, approve(plan), store, port)
        assert result.stored
        assert port.fake.count(INSERT_GROUP) == 1
        assert port.fake.count("configuration/getConfiguration") == 0
        assert port.fake.count("edge/getEdgeConfigurationStack") == 0


async def test_a_wait_rebuilds_the_request_and_sends_once(tmp_path: Path) -> None:
    with open_ledger(tmp_path / "db", workspace="test") as store:
        plan, port = await installed(store)
        seen: list[int] = []

        def delay_first() -> None:
            seen.append(len(port.fake.calls))
            if len(seen) == 1:
                for _ in range(44):
                    store.reserve_call(
                        TENANT.connection_key,
                        lambda: port.now,
                        None,
                        purpose="probe",
                    )

        port.before_send = delay_first
        result = await execute(plan, approve(plan), store, port)
        assert result.stored
        assert result.sent == 2
        assert len(seen) == 3
        assert seen[1] > seen[0]
        assert port.fake.count(INSERT_GROUP) == 1


async def test_journal_latency_does_not_consume_the_dispatch_window(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    sending = Ledger.sending

    def slow(store: Ledger, lease: Lease, key: AttemptKey) -> None:
        sending(store, lease, key)
        time.sleep(0.15)

    case = publication(
        replace(await load_reading(), base=Baseline(TENANT, 1)), create_group()
    )
    with open_ledger(tmp_path / "db", workspace="test") as store:
        plan, port = await installed(store, case)
        port.budget.clock = time.time
        port.budget.sleep = anyio.sleep
        monkeypatch.setattr(Ledger, "sending", slow)
        result = await execute(plan, approve(plan), store, port)
        assert result.stored
        assert result.sent == 1


@pytest.mark.parametrize("calls", [121, 221, 321, 621])
async def test_a_long_read_renews_its_writer_lease(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, calls: int
) -> None:
    read = Port.read

    async def long_read(
        port: Port, needs: tuple[Need, ...], *, scope: ReadScope | None = None
    ) -> Reading:
        result = await read(port, needs, scope=scope)
        for _ in range(calls - port.case.reader.budget.admitted):
            await port.budget.reserve(TENANT.connection_key, "read")
        return result

    with open_ledger(tmp_path / "db", workspace="test") as store:
        plan, port = await installed(store)
        store.clock = lambda: port.now
        monkeypatch.setattr(Port, "read", long_read)
        result = await execute(plan, approve(plan), store, port)
        assert result.stored
        assert result.recorded == (1, 2)
        assert result.sent == 2
        assert not store.pending(TENANT)


@pytest.mark.parametrize("failed", [1, 2])
async def test_connection_failure_before_request_is_unsent_and_replanned(
    tmp_path: Path, failed: int
) -> None:
    with open_ledger(tmp_path / "db", workspace="test") as store:
        plan, port = await installed(store)
        calls = 0

        def connect(request: httpx2.Request) -> httpx2.Response:
            nonlocal calls
            calls += 1
            if calls == failed:
                raise httpx2.ConnectError("unavailable")
            return port.fake(request)

        port.writer = port.fake.client(
            transport=port.budget.wrap(
                TENANT.connection_key, httpx2.MockTransport(connect)
            )
        )
        stopped = await execute(plan, approve(plan), store, port)
        assert stopped.sent == failed - 1
        assert stopped.outcomes[failed - 1].reason == "connection_failed"
        assert stopped.reason == "connection_failed"
        assert not store.pending(TENANT)
        with closing(sqlite3.connect(tmp_path / "db")) as db:
            assert db.execute(
                "SELECT stage FROM attempts WHERE occurrence=?", (failed,)
            ).fetchone() == ("unsent",)
        again = await resume(stopped.run, store, port, plan.intent)
        assert isinstance(again, Review)
        assert len(again.dag.nodes) == 3 - failed
        assert calls == failed
        completed = await execute(again, approve(again), store, port)
        assert completed.stored
        assert port.fake.count(INSERT_GROUP) == 1


async def test_read_error_after_send_is_not_an_unsent_connection_failure(
    tmp_path: Path,
) -> None:
    with open_ledger(tmp_path / "db", workspace="test") as store:
        plan, port = await installed(store)

        def disconnect(request: httpx2.Request) -> httpx2.Response:
            port.fake(request)
            raise httpx2.ReadError("disconnected")

        port.writer = port.fake.client(
            transport=port.budget.wrap(
                TENANT.connection_key, httpx2.MockTransport(disconnect)
            )
        )
        receipt = await execute(plan, approve(plan), store, port)
        assert receipt.uncertain == (1,)
        assert receipt.reason == "lost"
        assert store.pending(TENANT)
        assert port.fake.count(INSERT_GROUP) == 1


async def test_budget_starvation_has_a_bounded_refusal_reason(tmp_path: Path) -> None:
    with open_ledger(tmp_path / "db", workspace="test") as store:
        plan, port = await installed(store)

        def saturate() -> None:
            for _ in range(44):
                store.reserve_call(
                    TENANT.connection_key, lambda: port.now, None, purpose="probe"
                )

        port.before_send = saturate
        receipt = await execute(plan, approve(plan), store, port)
        assert not receipt.sent
        assert receipt.outcomes[0].reason == "budget_wait"
        assert not store.pending(TENANT)


async def test_permission_revoked_after_preparation_prevents_dispatch(
    tmp_path: Path,
) -> None:
    with open_ledger(tmp_path / "db", workspace="test") as store:
        plan, port = await installed(store)

        def revoke() -> None:
            port.case = replace(
                port.case,
                plan=replace(plan, evidence=replace(plan.evidence, permissions="read")),
            )

        port.before_send = revoke
        receipt = await execute(plan, approve(plan), store, port)
        assert receipt.reason == "stale"
        assert receipt.sent == 0
        assert not store.pending(TENANT)


async def test_lease_loss_during_concurrent_reads_is_reported(tmp_path: Path) -> None:
    with open_ledger(tmp_path / "ledger", workspace="test") as store:
        plan, port = await installed(store)

        def expire() -> float:
            return 100 if len(port.fake.calls) >= 3 else 1

        store.clock = expire
        receipt = await execute(plan, approve(plan), store, port)
        assert receipt.reason == "lease_expired"
        assert not receipt.sent
        assert not store.pending(TENANT)


@pytest.mark.parametrize("change", ["before", "after", "none"])
async def test_group_creation_checks_an_accompanying_profile_acquisition(
    tmp_path: Path, change: str
) -> None:
    example = await load_reading()
    pin = example.base.bindings[1]
    identity = pin.external.resolver_identity
    assert isinstance(identity, ProfileIdentity)
    create = create_group()
    assert create.target
    selected = Selection(pin.entity.key, Selector(name=identity.name), ORIGIN)
    intent = replace(create, target=replace(create.target, inventory=(selected,)))
    base = Baseline(TENANT, 1, reviewed=(pin,))
    case = publication(replace(example, base=base), intent)
    with open_ledger(tmp_path / "db", workspace="test") as store:
        lease = store.acquire(TENANT, 0, "setup", int(store.clock()) + 60)
        store.adopt(lease, (), ())
        store.release(lease)
        assert case.plan.changes.ledger_edits.bindings == (pin,)
        port = Port(store, case)

        def change_identity() -> None:
            port.fake.store.configurations[identity.id]["logicalId"] = str(
                UUID(int=67891)
            )

        if change == "before":
            change_identity()
        elif change == "after":
            port.after_send = change_identity
        receipt = await execute(case.plan, approve(case.plan), store, port)
        assert receipt.sent == int(change != "before")
        assert receipt.stored == (change == "none")
        assert (pin in store.snapshot(TENANT).bindings) == (change == "none")


async def test_slow_send_starts_with_a_fresh_lease_and_records_the_answer(
    tmp_path: Path,
) -> None:
    now = 1

    def build() -> None:
        nonlocal now
        now += 45

    def respond(request: httpx2.Request) -> httpx2.Response:
        nonlocal now
        now += 60
        return port.fake(request)

    with open_ledger(tmp_path / "ledger", workspace="test", clock=lambda: now) as store:
        plan, port = await installed(store)
        port.before_send = build
        port.writer = port.fake.client(
            transport=port.budget.wrap(
                TENANT.connection_key, httpx2.MockTransport(respond)
            )
        )
        result = await execute(plan, approve(plan), store, port)
        assert result.stored
        assert result.sent == 2
        assert not store.pending(TENANT)
        with closing(sqlite3.connect(tmp_path / "ledger")) as db:
            assert db.execute(
                "SELECT sending_at,answered_at FROM attempts ORDER BY occurrence"
            ).fetchall() == [(46, 106), (151, 211)]
