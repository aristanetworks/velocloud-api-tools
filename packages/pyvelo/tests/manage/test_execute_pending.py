from pathlib import Path
from typing import Final

from execute_helpers import converged, run, store_text
from fake_vco import CLONE, FakeVco
from fake_vco_hubs import DELETE_PROFILE
from pyvelo.manage.load import Documents
from schedule_documents import DOCS, retiring
from schedule_edits import SPOKE_EDGE_FILES, SPOKE_FILE, without_files
from schedule_helpers import SPOKE, copy_hub_and_spokes

PENDING: Final = "Profile ut1-spoke: pending"


async def stopped_at_the_spoke_clone(
    fake: FakeVco, state: Path, *, pending: bool = True
) -> None:
    first = await run(fake, DOCS, state)
    assert first.executed is not None
    assert first.executed.stop is not None
    assert first.executed.stop.step == 10
    assert first.executed.stop.rendered == "create Profile ut1-spoke"
    assert (PENDING in store_text(state)["lab/ids.yaml"].splitlines()) is pending
    assert fake.count(CLONE) == 2


def without_spoke(tmp_path: Path) -> Documents:
    return without_files(copy_hub_and_spokes(tmp_path), SPOKE_FILE, *SPOKE_EDGE_FILES)


def spoke_lines(state: Path) -> list[str]:
    ids = store_text(state).get("lab/ids.yaml", "")
    return [line for line in ids.splitlines() if line.startswith("Profile ut1-spoke")]


async def test_a_lost_create_answer_is_claimed_on_resume(tmp_path: Path) -> None:
    fake = FakeVco()
    fake.lose_next(CLONE, nth=2)
    await stopped_at_the_spoke_clone(fake, tmp_path)
    resumed = await run(fake, DOCS, tmp_path)
    assert set(resumed.claims.claimed) == {SPOKE}
    assert resumed.claims.dropped == frozenset()
    assert resumed.ok
    assert fake.count(CLONE) == 2
    assert spoke_lines(tmp_path) == [
        f"Profile ut1-spoke: {resumed.claims.claimed[SPOKE]}"
    ]
    assert await converged(fake, DOCS, tmp_path)


async def test_a_create_that_sent_nothing_creates_again(tmp_path: Path) -> None:
    fake = FakeVco()
    fake.fail_next(CLONE, nth=2)
    await stopped_at_the_spoke_clone(fake, tmp_path, pending=False)
    resumed = await run(fake, DOCS, tmp_path)
    assert resumed.claims.claimed == {}
    assert resumed.claims.dropped == frozenset()
    assert resumed.ok
    assert fake.count(CLONE) == 3
    assert await converged(fake, DOCS, tmp_path)


async def test_a_pending_create_no_longer_in_the_files_is_deleted_when_retired(
    tmp_path: Path,
) -> None:
    fake, state = FakeVco(), tmp_path / "state"
    fake.lose_next(CLONE, nth=2)
    await stopped_at_the_spoke_clone(fake, state)
    after = retiring(without_spoke(tmp_path), SPOKE)
    resumed = await run(fake, after, state)
    assert set(resumed.claims.claimed) == {SPOKE}
    assert resumed.ok
    assert fake.count(DELETE_PROFILE) == 1
    assert fake.count(CLONE) == 2
    assert spoke_lines(state) == []
    assert SPOKE.name not in {c["name"] for c in fake.store.configurations.values()}
    assert await converged(fake, after, state)


async def test_a_lost_delete_of_a_create_no_longer_in_the_files_is_finished(
    tmp_path: Path,
) -> None:
    fake, state = FakeVco(), tmp_path / "state"
    fake.lose_next(CLONE, nth=2)
    await stopped_at_the_spoke_clone(fake, state)
    after = retiring(without_spoke(tmp_path), SPOKE)
    fake.lose_next(DELETE_PROFILE)
    lost = await run(fake, after, state)
    assert not lost.ok
    assert SPOKE.name not in {c["name"] for c in fake.store.configurations.values()}
    resumed = await run(fake, after, state)
    assert resumed.guarded == ()
    assert resumed.ok
    assert fake.count(DELETE_PROFILE) == 1
    assert spoke_lines(state) == []
    assert store_text(state)["lab/applied.yaml"] == 'commit: "test"\n'
    assert await converged(fake, after, state)


async def test_a_create_that_sent_nothing_no_longer_stated_leaves_nothing(
    tmp_path: Path,
) -> None:
    fake, state = FakeVco(), tmp_path / "state"
    fake.fail_next(CLONE, nth=2)
    await stopped_at_the_spoke_clone(fake, state, pending=False)
    after = without_spoke(tmp_path)
    resumed = await run(fake, after, state)
    assert resumed.claims.dropped == frozenset()
    assert resumed.ok
    assert fake.count(DELETE_PROFILE) == 0
    assert fake.count(CLONE) == 2
    assert spoke_lines(state) == []
    assert await converged(fake, after, state)
