import sqlite3
from contextlib import closing
from dataclasses import replace
from pathlib import Path
from time import time
from uuid import UUID

import pytest
from compiler_examples import ADDRESSES, GROUP, NEW, PREFIX
from compiler_graphs import ORIGIN
from compiler_readings import TENANT
from pyvelo.config.compiler.baseline import Binding, Previous
from pyvelo.config.compiler.claims import Contains, Equals
from pyvelo.config.compiler.keys import Entity, External, Facet, Key
from pyvelo.config.compiler.ledger import Busy, open_ledger
from pyvelo.config.compiler.values import Known
from pyvelo.core.identity import AddressGroupIdentity, SegmentIdentity

_PIN = Binding(
    GROUP, External(TENANT, AddressGroupIdentity("g", 7, UUID(int=17))), custody=True
)
_PARENT = Previous(
    replace(ADDRESSES, path=(), facet=Facet.EXISTS),
    Equals(value=True),
    Known(value=True),
    origins=(ORIGIN,),
)
_CHILD = Previous(
    ADDRESSES, Contains(PREFIX), Known(frozenset({PREFIX})), origins=(ORIGIN,)
)


@pytest.mark.parametrize(("first", "second"), [(_PARENT, _CHILD), (_CHILD, _PARENT)])
def test_two_workspaces_cannot_acquire_overlapping_claims(
    tmp_path: Path, first: Previous, second: Previous
) -> None:
    path = tmp_path / "config.db"
    with (
        open_ledger(path, workspace="one") as store,
        open_ledger(path, workspace="two") as other,
    ):
        assert store.snapshot(TENANT).revision == other.snapshot(TENANT).revision == 0
        future = int(time()) + 30
        lease = store.acquire(TENANT, 0, "worker", future)
        with pytest.raises(Busy):
            other.acquire(TENANT, 0, "competing", future)
        pin = replace(_PIN, custody=False)
        assert store.adopt(lease, (pin,), (first,)) == 1
        assert not store.can_retire("one", GROUP)
        assert store.grant_custody(replace(lease, revision=1), pin, UUID(int=1)) == 2
        store.release(lease)
        with pytest.raises(Busy):
            other.acquire(TENANT, 0, "competing", future)
        assert other.snapshot(TENANT).owners == (first.slot,)
        next_lease = other.acquire(TENANT, 2, "competing", future)
        with pytest.raises(Busy):
            other.adopt(next_lease, (), (second,))
        assert other.snapshot(TENANT).revision == 2
        assert not other.can_retire("two", GROUP)
        assert not store.can_retire("one", replace(GROUP, generation=2))
    with open_ledger(path, workspace="one") as reopened:
        base = reopened.snapshot(TENANT)
        assert base.previous == (first,)
        assert base.bindings == (_PIN,)
        assert reopened.can_retire("one", GROUP)
        assert reopened.snapshot(replace(TENANT, enterprise_id=47)).revision == 0
    assert path.stat().st_mode & 0o077 == 0


def test_expiry_fences_the_same_holder_even_without_a_revision_change(
    tmp_path: Path,
) -> None:
    now = 1
    with open_ledger(tmp_path / "ledger", clock=lambda: now) as store:
        stale = store.acquire(TENANT, 0, "same", 5)
        now = 5
        with pytest.raises(Busy):
            store.adopt(stale, (replace(_PIN, custody=False),), ())
        current = store.acquire(TENANT, 0, "same", 10)
        assert current.token > stale.token
        with pytest.raises(Busy):
            store.release(stale)
        store.renew(current, 20)
        now = 11
        store.adopt(current, (replace(_PIN, custody=False),), ())
        assert not store.can_retire(current.workspace, GROUP)
        store.release(current)


def test_live_native_identity_cannot_be_bound_twice(tmp_path: Path) -> None:
    with open_ledger(tmp_path / "ledger") as store:
        lease = store.acquire(TENANT, 0, "runner", int(time()) + 60)
        pin = replace(_PIN, custody=False)
        with pytest.raises(Busy):
            store.adopt(lease, (pin, replace(pin, entity=NEW)), ())
        assert store.snapshot(TENANT).bindings == ()


def test_future_schema_is_refused(tmp_path: Path) -> None:
    path = tmp_path / "ledger"
    with open_ledger(path):
        pass
    db = sqlite3.connect(path)
    db.execute("PRAGMA user_version=88")
    db.close()
    with pytest.raises(ValueError, match="schema"):
        open_ledger(path)


def test_import_cannot_grant_itself_custody(tmp_path: Path) -> None:
    with open_ledger(tmp_path / "ledger", clock=lambda: 1) as store:
        lease = store.acquire(TENANT, 0, "writer", 5)
        with pytest.raises(Busy):
            store.adopt(lease, (_PIN,), ())


def test_conflicting_scalar_claims_cannot_share_a_slot(tmp_path: Path) -> None:
    with open_ledger(tmp_path / "ledger", clock=lambda: 1) as store:
        lease = store.acquire(TENANT, 0, "writer", 5)
        opposite = replace(
            _PARENT, predicate=Equals(value=False), verified=Known(value=False)
        )
        with pytest.raises(Busy):
            store.adopt(lease, (replace(_PIN, custody=False),), (_PARENT, opposite))


def test_sqlite_special_names_still_open_durable_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    with (
        open_ledger(Path(":memory:"), clock=lambda: 1) as first,
        open_ledger(Path(":memory:"), clock=lambda: 1) as second,
    ):
        first.acquire(TENANT, 0, "first", 4)
        with pytest.raises(Busy):
            second.acquire(TENANT, 0, "second", 4)


def test_segment_number_must_identify_a_single_live_binding(tmp_path: Path) -> None:
    with open_ledger(tmp_path / "ledger", clock=lambda: 1) as store:
        lease = store.acquire(TENANT, 0, "writer", 5)
        pins = tuple(
            Binding(
                Entity(TENANT, Key("Segment", str(n)), 1),
                External(TENANT, SegmentIdentity(str(n), 0, n, UUID(int=n))),
            )
            for n in (1, 2)
        )
        with pytest.raises(Busy):
            store.adopt(lease, pins, ())


def test_ownership_needs_a_live_pin_and_local_targets(tmp_path: Path) -> None:
    with open_ledger(tmp_path / "ledger", clock=lambda: 1) as store:
        lease = store.acquire(TENANT, 0, "writer", 5)
        with pytest.raises(Busy):
            store.adopt(lease, (), (_CHILD,))
        foreign = replace(NEW, tenant=replace(TENANT, enterprise_id=72))
        record = Previous(ADDRESSES, Equals(foreign), Known(foreign))
        with pytest.raises(Busy):
            store.adopt(lease, (replace(_PIN, custody=False),), (record,))


def test_retirement_requires_the_live_parent_and_grant(tmp_path: Path) -> None:
    path = tmp_path / "db"
    with open_ledger(path, clock=lambda: 1) as store:
        lease = store.acquire(TENANT, 0, "worker", 8)
        pin = replace(_PIN, custody=False)
        store.adopt(lease, (pin,), ())
        store.grant_custody(replace(lease, revision=1), pin, UUID(int=1))
        assert store.can_retire("default", GROUP)
        with closing(sqlite3.connect(path, isolation_level=None)) as db:
            assert db.execute("SELECT parent FROM bindings").fetchone() == (
                str(TENANT.logical_id),
            )
            db.execute("UPDATE bindings SET grant_id=NULL")
            assert not store.can_retire("default", GROUP)
            assert store.snapshot(TENANT).bindings == (pin,)
            db.execute(
                "UPDATE bindings SET parent=?,grant_id=?",
                (str(UUID(int=4096)), str(UUID(int=1))),
            )
            assert not store.can_retire("default", GROUP)
            with pytest.raises(Busy):
                store.snapshot(TENANT)
