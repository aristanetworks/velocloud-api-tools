import sqlite3
from contextlib import closing
from dataclasses import replace
from pathlib import Path
from uuid import UUID

import pytest
from compiler_examples import ADDRESSES, GROUP, PREFIX, claim_for
from compiler_readings import TENANT
from pyvelo.config.compiler.actions import Bind
from pyvelo.config.compiler.baseline import Binding, BoundClaim, Previous
from pyvelo.config.compiler.claims import Contains, Equals
from pyvelo.config.compiler.journal import (
    Attempt,
    AttemptKey,
    Expectation,
    Obligation,
    RunId,
    Verified,
)
from pyvelo.config.compiler.keys import External, Facet, Field
from pyvelo.config.compiler.ledger import Busy, open_ledger
from pyvelo.config.compiler.publish.contract import Answer
from pyvelo.config.compiler.values import Known
from pyvelo.core.identity import AddressGroupIdentity

_RUN = RunId(TENANT, UUID(int=2))
_KEY = AttemptKey(_RUN, 1, 1)
_EXPECTED = Expectation(GROUP, "pre", "post", (), ())
_RECORD = Previous(ADDRESSES, Contains(PREFIX), Known(frozenset({PREFIX})))
_RESTORE = BoundClaim(ADDRESSES, claim_for(ADDRESSES, _RECORD.predicate))
_PIN = Binding(GROUP, External(TENANT, AddressGroupIdentity("g", 23, UUID(int=7))))
_RESULT = Verified("proof", bindings=(_PIN,), previous=(_RECORD,))


def test_sending_is_durable_and_prevents_ordinary_takeover(tmp_path: Path) -> None:
    path = tmp_path / "progress"
    with open_ledger(path, clock=lambda: 1) as store:
        lease = store.acquire(TENANT, 0, "a", 3)
        store.begin(lease, _RUN, "manifest", "digest", "scope")
        store.prepare(lease, Attempt(_KEY, _EXPECTED))
        with pytest.raises(Busy):
            store.record(lease, _KEY, _RESULT)
        store.sending(lease, _KEY)
        with pytest.raises(Busy):
            store.sending(lease, _KEY)
    with open_ledger(path, clock=lambda: 4) as reopened:
        assert reopened.pending(TENANT)[0].stage == "sending"
        assert not reopened.snapshot(TENANT).previous
        with pytest.raises(Busy):
            reopened.acquire(TENANT, 0, "b", 7)
        recovery = reopened.acquire(TENANT, 0, "b", 7, recovery=_RUN)
        with pytest.raises(Busy):
            reopened.prepare(recovery, Attempt(replace(_KEY, number=2), _EXPECTED))
        with pytest.raises(Busy):
            reopened.answer(lease, _KEY, Answer("confirmed", 1))


def test_settlement_rolls_back_all_edits_and_repeats_only_matching_proof(
    tmp_path: Path,
) -> None:
    path = tmp_path / "progress"
    with open_ledger(path, clock=lambda: 1) as store:
        before = store.snapshot(TENANT)
        lease = store.acquire(TENANT, 0, "a", 8)
        store.begin(lease, _RUN, "manifest", "digest", "scope")
        store.prepare(lease, Attempt(_KEY, _EXPECTED))
        store.sending(lease, _KEY)
        store.answer(lease, _KEY, Answer("confirmed", 1))
        with closing(sqlite3.connect(path)) as other:
            other.execute("""CREATE TRIGGER fail BEFORE UPDATE OF revision ON tenants
                BEGIN SELECT RAISE(ABORT,'interrupted'); END""")
            with pytest.raises(Busy):
                store.record(lease, _KEY, _RESULT)
            other.execute("DROP TRIGGER fail")
    with open_ledger(path, clock=lambda: 2) as reopened:
        assert reopened.snapshot(TENANT).previous == before.previous
        assert reopened.pending(TENANT)[0].answer == Answer("confirmed", 1)
        recorded = reopened.record(lease, _KEY, _RESULT)
        assert recorded == before.revision + 1
        assert reopened.record(lease, _KEY, _RESULT) == recorded
        with pytest.raises(Busy):
            reopened.record(lease, _KEY, replace(_RESULT, witness="changed"))
        assert reopened.snapshot(TENANT).previous == (_RECORD,)
        assert not reopened.pending(TENANT)


def test_temporary_facts_and_restoration_survive_restart(tmp_path: Path) -> None:
    path = tmp_path / "progress"
    with open_ledger(path, clock=lambda: 1) as store:
        lease = store.acquire(TENANT, 0, "a", 8)
        store.begin(lease, _RUN, "manifest", "digest", "scope")
        store.prepare(lease, Attempt(_KEY, _EXPECTED))
        store.sending(lease, _KEY)
        store.answer(lease, _KEY, Answer("confirmed", 1))
        effect = Obligation("restore", _RECORD, 17, _RESTORE)
        result = Verified("witness", progress=(_RECORD,), obligations=(effect,))
        store.record(lease, _KEY, result)
    with open_ledger(path, clock=lambda: 9) as store:
        base = store.snapshot(TENANT)
        assert not base.previous
        assert base.progress == (_RECORD,)
        assert base.obligations == (_RESTORE,)


def test_recovery_cannot_erase_a_possible_send_by_changing_local_state(
    tmp_path: Path,
) -> None:
    with open_ledger(tmp_path / "progress", clock=lambda: 1) as store:
        lease = store.acquire(TENANT, 0, "writer", 5)
        store.begin(lease, _RUN, "source", "digest", "scope")
        store.prepare(lease, Attempt(_KEY, _EXPECTED))
        store.sending(lease, _KEY)
        with pytest.raises(Busy):
            store.unsent(lease, _KEY)
        store.release(lease)
        recovery = store.acquire(TENANT, 0, "writer", 5, recovery=_RUN)
        with pytest.raises(Busy):
            store.unsent(replace(recovery, recovery=None), _KEY)
        assert store.pending(TENANT)[0].stage == "sending"


def test_create_binding_requires_the_confirmed_identity_and_all_expected_claims(
    tmp_path: Path,
) -> None:
    with open_ledger(tmp_path / "progress", clock=lambda: 1) as store:
        lease = store.acquire(TENANT, 0, "writer", 5)
        store.begin(lease, _RUN, "source", "digest", "scope")
        expected = replace(
            _EXPECTED,
            outputs=(Bind(GROUP, "numeric_id"), Bind(GROUP, "logical_id")),
            claims=(_RESTORE,),
        )
        store.prepare(lease, Attempt(_KEY, expected))
        store.sending(lease, _KEY)
        store.answer(lease, _KEY, Answer("confirmed", created_id=24))
        result = replace(_RESULT, bindings=(replace(_PIN, custody=True),))
        with pytest.raises(Busy):
            store.record(lease, _KEY, result)
        right = Binding(
            GROUP,
            External(TENANT, AddressGroupIdentity("g", 24, UUID(int=9))),
            custody=True,
        )
        with pytest.raises(Busy):
            store.record(lease, _KEY, replace(result, bindings=(right,), previous=()))


def test_restoration_is_scoped_and_rejects_foreign_references(tmp_path: Path) -> None:
    with open_ledger(tmp_path / "db", clock=lambda: 1) as store:
        lease = store.acquire(TENANT, 0, "writer", 5)
        store.begin(lease, _RUN, "source", "digest", "scope")
        store.prepare(lease, Attempt(_KEY, _EXPECTED))
        store.sending(lease, _KEY)
        store.answer(lease, _KEY, Answer("confirmed", 1))
        contradicted = replace(_RECORD, verified=Known(frozenset()))
        with pytest.raises(Busy):
            store.record(lease, _KEY, Verified("proof", progress=(contradicted,)))
        foreign = replace(GROUP, tenant=replace(TENANT, enterprise_id=91))
        fact = Previous(ADDRESSES, Equals(foreign), Known(foreign))
        with pytest.raises(Busy):
            store.record(lease, _KEY, Verified("proof", progress=(fact,)))
        effect = Obligation("restore", _RECORD, 17, _RESTORE)
        store.record(
            lease, _KEY, Verified("proof", progress=(_RECORD,), obligations=(effect,))
        )
    with open_ledger(tmp_path / "db", workspace="other") as other:
        assert not other.snapshot(TENANT).obligations
        assert ADDRESSES in other.snapshot(TENANT).owners


@pytest.mark.parametrize("conflict", ["effect", "restoration"])
def test_temporary_work_cannot_overlap_another_workspace(
    tmp_path: Path, conflict: str
) -> None:
    path = tmp_path / "db"
    with open_ledger(path, workspace="first", clock=lambda: 1) as owner:
        first = owner.acquire(TENANT, 0, "owner", 8)
        owner.adopt(first, (_PIN,), (_RECORD,))
        owner.release(first)
    with open_ledger(path, workspace="second", clock=lambda: 2) as store:
        lease = store.acquire(TENANT, 1, "worker", 8)
        store.begin(lease, _RUN, "source", "digest", "approval")
        store.prepare(lease, Attempt(_KEY, _EXPECTED))
        store.sending(lease, _KEY)
        store.answer(lease, _KEY, Answer("confirmed", 1))
        independent = replace(ADDRESSES, path=(Field("name"),), facet=Facet.VALUE)
        other = replace(
            _RECORD,
            slot=independent,
            predicate=Equals("temporary"),
            verified=Known("temporary"),
        )
        effect = _RECORD if conflict == "effect" else other
        restore = (
            _RESTORE
            if conflict == "restoration"
            else BoundClaim(independent, claim_for(independent, other.predicate))
        )
        with pytest.raises(Busy):
            store.record(
                lease,
                _KEY,
                Verified(
                    "verified",
                    progress=(effect,),
                    obligations=(Obligation("restore", effect, 17, restore),),
                ),
            )
        assert not store.snapshot(TENANT).progress
        assert not store.snapshot(TENANT).obligations


def test_an_active_intermediate_fences_competing_ownership(tmp_path: Path) -> None:
    path = tmp_path / "db"
    with open_ledger(path, workspace="first", clock=lambda: 1) as store:
        lease = store.acquire(TENANT, 0, "worker", 8)
        store.begin(lease, _RUN, "source", "digest", "approval")
        store.prepare(lease, Attempt(_KEY, _EXPECTED))
        store.sending(lease, _KEY)
        store.answer(lease, _KEY, Answer("confirmed", 1))
        store.record(
            lease, _KEY, Verified("effect", bindings=(_PIN,), progress=(_RECORD,))
        )
        store.release(lease)
    with open_ledger(path, workspace="second", clock=lambda: 2) as other:
        assert ADDRESSES in other.snapshot(TENANT).owners
        current = other.acquire(TENANT, 1, "competing", 8)
        with pytest.raises(Busy):
            other.adopt(current, (), (_RECORD,))


def test_overdue_restoration_stops_new_writes_but_allows_the_repair(
    tmp_path: Path,
) -> None:
    now = 1
    with open_ledger(tmp_path / "ledger", clock=lambda: now) as store:
        lease = store.acquire(TENANT, 0, "a", 60)
        store.begin(lease, _RUN, "manifest", "digest", "scope")
        store.prepare(lease, Attempt(_KEY, _EXPECTED))
        store.sending(lease, _KEY)
        store.answer(lease, _KEY, Answer("confirmed", 1))
        effect = Obligation("restore", _RECORD, 17, _RESTORE)
        store.record(
            lease, _KEY, Verified("witness", progress=(_RECORD,), obligations=(effect,))
        )
        lease = replace(lease, revision=1)
        next_key = replace(_KEY, occurrence=2)
        store.prepare(lease, Attempt(next_key, _EXPECTED))
        assert not store.overdue(TENANT)
        now = 17
        assert store.overdue(TENANT) == (_RESTORE,)
        with pytest.raises(Busy):
            store.sending(lease, next_key)
        store.unsent(lease, next_key)
        retry = replace(next_key, number=2)
        with pytest.raises(Busy):
            store.prepare(lease, Attempt(retry, _EXPECTED))
        store.prepare(
            lease,
            Attempt(retry, replace(_EXPECTED, claims=(_RESTORE,), goals=(_RESTORE,))),
        )
        store.sending(lease, retry)
        store.answer(lease, retry, Answer("confirmed", 1))
        store.record(lease, retry, Verified("restored", restored=(_RECORD,)))
        assert not store.overdue(TENANT)
        assert not store.snapshot(TENANT).obligations
