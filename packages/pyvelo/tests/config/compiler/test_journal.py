import sqlite3
from contextlib import closing
from dataclasses import replace
from pathlib import Path
from uuid import UUID

import pytest
from compiler_examples import ADDRESSES, GROUP, PREFIX, claim_for
from compiler_readings import TENANT
from pyvelo.config.compiler.baseline import Binding, BoundClaim, Previous
from pyvelo.config.compiler.claims import Contains
from pyvelo.config.compiler.journal import (
    Attempt,
    AttemptKey,
    Expectation,
    Obligation,
    RunId,
    Verified,
)
from pyvelo.config.compiler.keys import External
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
