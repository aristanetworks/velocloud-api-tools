import asyncio
import sqlite3
from collections.abc import Generator
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path
from uuid import uuid4

import anyio
import anyio.lowlevel
import httpx2
import pytest
from compiler_planning import OWNER, Step, put, setting
from pyvelo.config.compiler import ledger
from pyvelo.config.compiler.actions import (
    Candidate,
    Footprint,
    Limits,
    Occurrence,
    Operation,
)
from pyvelo.config.compiler.admission import Admission, Job, Outcome, ready
from pyvelo.config.compiler.budget import Budget, Dispatch
from pyvelo.config.compiler.dag import Dag
from pyvelo.config.compiler.journal import Attempt, AttemptKey, Expectation, RunId
from pyvelo.config.compiler.ledger import Lease, Ledger, open_ledger
from pyvelo.config.compiler.storage import transaction

_SLOT = setting("vlans")


def _dag() -> Dag:
    candidate = Candidate(
        Operation(Step.PUBLISH, OWNER),
        (),
        (put(_SLOT, 1),),
        Footprint(capacity_claims=frozenset({_SLOT})),
    )
    one = Occurrence(1, candidate, frozenset(), frozenset())
    return Dag(
        {1: one, 2: replace(one, ordinal=2, deps=(1,)), 3: replace(one, ordinal=3)},
        (),
        Limits(),
    )


def test_admission_validates_edges_and_reserves_active_capacity() -> None:
    dag = _dag()
    assert ready(dag, {}, {_SLOT: 2}) == (1,)
    for bad in (0, True, -1):
        with pytest.raises(ValueError, match="Invalid"):
            Admission(dag, {_SLOT: bad})
    for deps in ((9,), (1, 1), (2,)):
        invalid = replace(dag, nodes={**dag.nodes, 2: replace(dag.nodes[2], deps=deps)})
        with pytest.raises(ValueError, match="Invalid"):
            Admission(invalid, {_SLOT: 1})


async def test_unsafe_outcome_blocks_children_and_stops_other_writers() -> None:
    started: list[int] = []

    async def handler(job: Job) -> Outcome:
        started.append(job.step.ordinal)
        return Outcome("uncertain")

    pool = Admission(_dag(), {_SLOT: 1})
    outcomes = await pool.run(handler)
    assert started == [1]
    assert outcomes[2].by == (1,)
    assert outcomes[3].status == "refused"
    assert pool.free == {_SLOT: 1}


async def test_worker_cancellation_releases_claims_without_stranding_the_driver() -> (
    None
):
    async def handler(job: Job) -> Outcome:
        assert job.step.ordinal == 1
        raise asyncio.CancelledError

    pool = Admission(_dag(), {_SLOT: 1})
    with anyio.fail_after(2):
        outcomes = await pool.run(handler)
    assert outcomes[1].status == "uncertain"
    assert pool.free == {_SLOT: 1}


async def test_shared_window_counts_dispatches_and_prioritizes_verification(
    tmp_path: Path,
) -> None:
    now = 10.0
    calls: list[float] = []
    order: list[str] = []

    async def delay(seconds: float) -> None:
        nonlocal now
        until = now + seconds
        await anyio.lowlevel.checkpoint()
        now = max(now, until)

    def send(_: httpx2.Request) -> httpx2.Response:
        calls.append(now)
        return httpx2.Response(200)

    with open_ledger(tmp_path / "db") as first, open_ledger(tmp_path / "db") as other:
        budget = Budget(first, clock=lambda: now, sleep=delay)
        peer = Budget(other, clock=lambda: now, sleep=delay)
        transport = budget.wrap("connection", httpx2.MockTransport(send))
        for _ in range(43):
            with budget.dispatch(Dispatch("read")):
                await transport.handle_async_request(httpx2.Request("GET", "/"))
        await peer.reserve("connection", "probe")
        await peer.reserve("other", "read")

        async def visit(dispatch: Dispatch) -> None:
            with budget.dispatch(dispatch):
                await transport.handle_async_request(httpx2.Request("GET", "/"))
            order.append(dispatch.purpose)

        async with anyio.create_task_group() as tasks:
            tasks.start_soon(visit, Dispatch("read"))
            tasks.start_soon(visit, Dispatch("verify"))
        assert order == ["verify", "read"]
        assert calls[-2:] == [10.0, 15.1]
        assert len([t for t in calls if t < 15]) == 44


def _journal(store: Ledger) -> tuple[Lease, AttemptKey]:
    lease = store.acquire(OWNER.tenant, 0, "writer", int(store.clock()) + 60)
    run = RunId(OWNER.tenant, uuid4())
    key = AttemptKey(run, 1, 1)
    store.begin(lease, run, "source", "digest", "scope")
    store.prepare(lease, Attempt(key, Expectation(OWNER, "pre", "post", (), ())))
    return lease, key


async def test_cancellation_before_and_after_dispatch(tmp_path: Path) -> None:
    async def stall(_: float) -> None:
        await anyio.sleep_forever()

    async def send(_: httpx2.Request) -> httpx2.Response:
        await anyio.sleep_forever()
        raise AssertionError

    with open_ledger(tmp_path / "db") as store:
        budget = Budget(store, clock=lambda: 1, sleep=stall, max_pending=1)
        transport = budget.wrap(OWNER.tenant.connection_key, httpx2.MockTransport(send))
        for _ in range(43):
            await budget.reserve(OWNER.tenant.connection_key, "read")
        journal = _journal(store)
        for expected in (True, False):
            dispatch = Dispatch("write", lambda: None, journal)
            with anyio.move_on_after(0.02), budget.dispatch(dispatch):
                await transport.handle_async_request(httpx2.Request("POST", "/"))
            assert dispatch.started == expected
            assert budget.pending == 0


async def test_guard_time_does_not_shorten_the_window(tmp_path: Path) -> None:
    now = 10.0

    def guard() -> None:
        nonlocal now
        now = 11.0

    async def delay(seconds: float) -> None:
        nonlocal now
        now += seconds

    with open_ledger(tmp_path / "db") as store:
        budget = Budget(store, clock=lambda: now, sleep=delay)
        transport = budget.wrap(
            OWNER.tenant.connection_key,
            httpx2.MockTransport(lambda _: httpx2.Response(200)),
        )
        with budget.dispatch(Dispatch("write", guard, _journal(store))):
            await transport.handle_async_request(httpx2.Request("POST", "/"))
        for _ in range(44):
            await budget.reserve(OWNER.tenant.connection_key, "read")
        assert now == 16.1


async def test_expired_dispatch_reservation_never_reaches_the_transport(
    tmp_path: Path,
) -> None:
    now = 1.0
    calls: list[int] = []

    def clock() -> float:
        nonlocal now
        now += 1
        return now

    def send(_: httpx2.Request) -> httpx2.Response:
        calls.append(1)
        return httpx2.Response(200)

    with open_ledger(tmp_path / "db") as store:
        budget = Budget(store, clock=clock)
        transport = budget.wrap(OWNER.tenant.connection_key, httpx2.MockTransport(send))
        with (
            budget.dispatch(Dispatch("write", lambda: None, _journal(store))),
            pytest.raises(TimeoutError),
        ):
            await transport.handle_async_request(httpx2.Request("POST", "/"))
        assert not calls


async def test_write_needs_a_committed_journal_marker_even_with_a_guard(
    tmp_path: Path,
) -> None:
    calls: list[int] = []

    def send(_: httpx2.Request) -> httpx2.Response:
        calls.append(1)
        return httpx2.Response(200)

    with open_ledger(tmp_path / "db") as store:
        budget = Budget(store)
        transport = budget.wrap("connection", httpx2.MockTransport(send))
        with (
            budget.dispatch(Dispatch("write", lambda: None)),
            pytest.raises(ValueError, match="journal"),
        ):
            await transport.handle_async_request(httpx2.Request("POST", "/"))
        assert not calls


async def test_slow_slot_commit_does_not_expire_an_unhanded_write(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    now = 10.0
    calls: list[float] = []

    @contextmanager
    def delayed(db: sqlite3.Connection, *, write: bool = True) -> Generator[None]:
        nonlocal now
        with transaction(db, write=write):
            yield
        if db.execute("SELECT count(*) FROM calls").fetchone()[0]:
            now += 0.25

    def send(_: httpx2.Request) -> httpx2.Response:
        calls.append(now)
        return httpx2.Response(200)

    monkeypatch.setattr(ledger, "transaction", delayed)
    with open_ledger(tmp_path / "db") as store:
        budget = Budget(store, clock=lambda: now)
        transport = budget.wrap(OWNER.tenant.connection_key, httpx2.MockTransport(send))
        with budget.dispatch(Dispatch("write", lambda: None, _journal(store))):
            await transport.handle_async_request(httpx2.Request("POST", "/"))
        assert calls == [10.25]
