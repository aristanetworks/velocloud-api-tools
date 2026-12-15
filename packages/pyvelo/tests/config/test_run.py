from dataclasses import replace
from pathlib import Path
from typing import Final

from execute_helpers import observed_documents, record_all, store_text
from fake_vco import FakeVco
from pyvelo.config.load import Documents
from pyvelo.config.model import ResourceKey
from pyvelo.config.pending import Claims
from pyvelo.config.plan import Plan
from pyvelo.config.run import RunReport, apply, render_report
from pyvelo.config.schedule_io import render_schedule
from pyvelo.config.state_folder import FolderStore
from pyvelo.config.steps import render_step
from schedule_documents import DOCS, GROUP, SPOKE_1, with_edge

STAGE: Final = "17-spoke-edges"
GROUP_ONLY: Final = replace(DOCS, profiles={}, edges={})


async def run(
    fake: FakeVco,
    docs: Documents,
    store: FolderStore,
    limit: int | None = None,
    commit: str = "c1",
) -> RunReport:
    return await apply(
        docs, fake.client(), store, commit=commit, limit=limit, version=lambda: "v"
    )


def writes(fake: FakeVco) -> list[str]:
    return [m for m, _ in fake.calls if not m.split("/")[1].startswith("get")]


async def test_an_address_group_applies_and_converges(tmp_path: Path) -> None:
    fake = FakeVco()
    first = await run(fake, GROUP_ONLY, FolderStore(tmp_path, "lab"))
    assert first.ok
    assert writes(fake) == ["enterprise/insertObjectGroup"]
    stored = store_text(tmp_path)
    assert set(stored) == {
        "lab/ids.yaml",
        "lab/resources/objects/address-groups/ut1-dc-servers.yaml",
        "lab/applied.yaml",
    }
    assert stored["lab/applied.yaml"] == 'commit: "c1"\n'
    second = await run(fake, GROUP_ONLY, FolderStore(tmp_path, "lab"), commit="c2")
    assert second.ok
    assert second.plan == Plan(())
    assert writes(fake) == ["enterprise/insertObjectGroup"]
    assert store_text(tmp_path) == stored


async def test_a_run_on_the_same_store_that_changes_nothing_keeps_the_commit(
    tmp_path: Path,
) -> None:
    fake = FakeVco()
    store = FolderStore(tmp_path, "lab")
    assert (await run(fake, GROUP_ONLY, store)).ok
    assert (await run(fake, GROUP_ONLY, store, commit="c2")).ok
    assert store_text(tmp_path)["lab/applied.yaml"] == 'commit: "c1"\n'


async def test_u1_applies_and_converges(tmp_path: Path) -> None:
    fake = FakeVco()
    first = await run(fake, DOCS, FolderStore(tmp_path, "lab"))
    assert first.ok
    assert first.executed is not None
    assert first.executed.done == 22
    stored = store_text(tmp_path)
    second = await run(fake, DOCS, FolderStore(tmp_path, "lab"))
    assert second.ok
    assert second.plan == Plan(())
    assert store_text(tmp_path) == stored


async def test_a_refused_schedule_sends_nothing(tmp_path: Path) -> None:
    fake = FakeVco(STAGE)
    u1 = observed_documents(STAGE)
    docs = with_edge(u1, u1.edges[SPOKE_1.name].model_copy(update={"licence": "pro"}))
    store = FolderStore(tmp_path, "lab")
    await record_all(fake, u1, store)
    stored = store_text(tmp_path)
    report = await run(fake, docs, store)
    assert not report.ok
    assert report.refused == (
        "refused: Edge ut1-spoke-1: changing an Edge's licence is not supported yet"
    )
    assert report.executed is None
    assert writes(fake) == []
    assert store_text(tmp_path) == stored


async def test_a_stopped_run_writes_no_applied_commit(tmp_path: Path) -> None:
    fake = FakeVco()
    report = await run(fake, DOCS, FolderStore(tmp_path, "lab"), limit=1)
    assert not report.ok
    stored = store_text(tmp_path)
    assert "lab/ids.yaml" in stored
    assert "lab/applied.yaml" not in stored


async def test_a_lost_create_is_claimed_by_name(tmp_path: Path) -> None:
    fake = FakeVco()
    store = FolderStore(tmp_path, "lab")
    _ = await run(fake, GROUP_ONLY, store, limit=1)
    made = store.load().ids[GROUP]
    store.drop_resource(GROUP)
    store.set_pending(GROUP)
    report = await run(fake, GROUP_ONLY, FolderStore(tmp_path, "lab"))
    assert report.ok
    assert dict(report.claims.claimed) == {GROUP: made}
    assert render_report(report).endswith(
        f"claimed AddressGroup ut1-dc-servers: the VCO holds it as {made}\n"
    )
    assert FolderStore(tmp_path, "lab").load().ids == {GROUP: made}
    assert writes(fake) == ["enterprise/insertObjectGroup"]


async def test_a_pending_create_named_like_a_recorded_object_is_not_claimed(
    tmp_path: Path,
) -> None:
    fake = FakeVco()
    _ = await run(fake, GROUP_ONLY, FolderStore(tmp_path / "first", "lab"))
    made = FolderStore(tmp_path / "first", "lab").load().ids[GROUP]
    store = FolderStore(tmp_path / "second", "lab")
    store.set_id(ResourceKey("AddressGroup", "ut1-dc-servers-old"), made)
    store.set_pending(GROUP)
    report = await run(fake, GROUP_ONLY, store)
    assert report.claims == Claims({}, frozenset({GROUP}))


async def test_a_pending_create_with_no_object_is_dropped_and_sent(
    tmp_path: Path,
) -> None:
    fake = FakeVco()
    store = FolderStore(tmp_path, "lab")
    store.set_pending(GROUP)
    report = await run(fake, GROUP_ONLY, store)
    assert report.claims.dropped == {GROUP}
    assert report.ok
    assert writes(fake) == ["enterprise/insertObjectGroup"]


async def test_render_report_names_the_stop(tmp_path: Path) -> None:
    fake = FakeVco()
    store = FolderStore(tmp_path, "lab")
    store.set_pending(SPOKE_1)
    report = await run(fake, DOCS, store, limit=1)
    assert report.schedule is not None
    second = render_step(report.schedule.steps[1])
    assert render_report(report) == (
        f"{render_schedule(report.schedule)}"
        f"stopped at step 2 ({second}): step limit\n"
        "dropped Edge ut1-spoke-1: pending, and no object has its name\n"
    )
