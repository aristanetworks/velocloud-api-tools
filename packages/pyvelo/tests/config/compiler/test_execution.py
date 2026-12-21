import asyncio
from dataclasses import replace
from pathlib import Path

import pytest
from compiler_examples import load_reading
from compiler_execution import approve, installed
from compiler_graphs import EMPTY
from compiler_publication import publication
from compiler_readings import TENANT
from fake_vco_groups import INSERT_GROUP
from pyvelo.config.compiler.budget import Dispatch
from pyvelo.config.compiler.decode import decode
from pyvelo.config.compiler.execute import execute
from pyvelo.config.compiler.ledger import open_ledger
from pyvelo.config.compiler.queries import inventory_needs
from pyvelo.config.compiler.reconcile import reconcile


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
        assert not receipt.stored
