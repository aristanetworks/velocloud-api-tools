from dataclasses import replace
from pathlib import Path
from typing import Any, Final

from execute_helpers import configuration_named, context_for, converged, run, steps_of
from fake_vco import UPDATE, FakeVco, held
from lab_replay import is_write
from pyvelo.manage.execute import execute
from pyvelo.manage.flatten import FieldPath
from pyvelo.manage.guard import Guarded
from pyvelo.manage.load import Documents
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.plan import plan_offline
from pyvelo.manage.schedule import schedule
from pyvelo.manage.state_files import opened_store
from pyvelo.manage.steps import Step, Write, render_step
from schedule_documents import DOCS
from schedule_helpers import (
    HUB,
    HUB_1,
    SPOKE,
    SPOKE_1,
    SPOKE_2,
    copy_hub_and_spokes,
    load,
    write,
)

HUB_SETTINGS: Final = "write Profile ut1-hub device settings"
SPOKE_SETTINGS: Final = "write Profile ut1-spoke device settings"
LAB: Final = ResourceKey("Profile", "ut1-lab")
GE5: Final[FieldPath] = ("models", "edge6X0", "interfaces", "GE5")


def with_lab(tmp_path: Path) -> Documents:
    files = copy_hub_and_spokes(tmp_path)
    hub = (files / "profiles/ut1-hub.yaml").read_text()
    write(files, "profiles/ut1-lab.yaml", hub.replace("ut1-hub", "ut1-lab"))
    return load(files)


def plain(step: Step) -> str:
    return render_step(replace(step, completes=()) if isinstance(step, Write) else step)


def offline(docs: Documents) -> tuple[Step, ...]:
    return schedule(plan_offline(docs), docs, {}).steps


def hub_id(fake: FakeVco) -> int:
    return configuration_named(fake, HUB.name)


def disable_ge5(fake: FakeVco) -> None:
    def edit(row: dict[str, Any]) -> None:
        (model,) = row["data"]["models"].values()
        (port,) = (p for p in model["routedInterfaces"] if p["name"] == "GE5")
        assert not port["disabled"]
        port["disabled"] = True

    fake.store.other_writer(held(fake, hub_id(fake))["id"], edit)


def hub_writes(fake: FakeVco) -> list[str]:
    hub = hub_id(fake)
    modules = {n for n, r in fake.store.rows.items() if r["configurationId"] == hub}
    return [
        method
        for method, params in fake.calls
        if is_write(method)
        and (params.get("configurationId") == hub or params.get("id") in modules)
    ]


async def stopped_at_a_lost_hub_write(fake: FakeVco, state: Path) -> None:
    writes = [render_step(s) for s in offline(DOCS) if isinstance(s, Write)]
    n = writes.index(HUB_SETTINGS) + 1
    assert n == 2
    fake.lose_next(UPDATE, nth=n)
    first = await run(fake, DOCS, state)
    assert first.executed is not None
    assert first.executed.stop is not None
    assert first.executed.stop.rendered.startswith(f"{HUB_SETTINGS} (also adds ")
    assert first.executed.stop.reason.startswith(
        "the step was sent, but its answer was lost"
    )


async def test_a_new_profile_changed_outside_the_run_is_refused(
    tmp_path: Path,
) -> None:
    docs, fake, state = with_lab(tmp_path), FakeVco(), tmp_path / "state"
    rendered = [render_step(s) for s in offline(docs)]
    k = rendered.index(HUB_SETTINGS) + 1
    first = await run(fake, docs, state, limit=k)
    assert first.schedule is not None
    assert [plain(s) for s in first.schedule.steps] == rendered
    assert UPDATE in hub_writes(fake)
    disable_ge5(fake)
    fake.calls.clear()
    report = await run(fake, docs, state)
    assert report.refused is None
    assert not report.ok
    assert report.guarded == (
        Guarded(HUB, (GE5,)),
        Guarded(SPOKE, (), HUB),
        Guarded(HUB_1, (), HUB),
        Guarded(SPOKE_1, (), HUB),
        Guarded(SPOKE_2, (), HUB),
    )
    assert report.schedule is not None
    assert report.executed is not None
    assert report.executed.stop is None
    remaining = [plain(s) for s in report.schedule.steps]
    assert remaining == [s for s in rendered[k:] if LAB.name in s]
    assert remaining
    assert hub_writes(fake) == []


async def test_an_edge_deleted_while_being_built_does_not_move_to_a_waiting_profile(
    tmp_path: Path,
) -> None:
    docs, fake, state = with_lab(tmp_path), FakeVco(), tmp_path / "state"
    files = tmp_path / "hub_and_spokes"
    rendered = [render_step(s) for s in offline(docs)]
    _ = await run(fake, docs, state, limit=rendered.index(HUB_SETTINGS) + 1)
    disable_ge5(fake)
    _ = await run(fake, docs, state)
    hub_edge = (files / "edges/ut1-hub-1.yaml").read_text()
    lab_edge = hub_edge.replace("ut1-hub", "ut1-lab")
    write(files, "edges/ut1-lab-1.yaml", lab_edge)
    _ = await run(fake, load(files), state, limit=1)
    (edge_id,) = (i for i, e in fake.store.edges.items() if e["name"] == "ut1-lab-1")
    del fake.store.edges[edge_id]
    spoke_edge = (files / "edges/ut1-spoke-1.yaml").read_text()
    moved = spoke_edge.replace("name: ut1-spoke-1", "name: ut1-lab-1")
    write(files, "edges/ut1-lab-1.yaml", moved)
    fake.calls.clear()
    report = await run(fake, load(files), state)
    assert report.refused is not None
    assert "needs Profile ut1-spoke, which does not exist" in report.refused
    assert not [method for method, _ in fake.calls if is_write(method)]


async def test_a_lost_write_answer_does_not_trip_the_guard(tmp_path: Path) -> None:
    fake = FakeVco()
    await stopped_at_a_lost_hub_write(fake, tmp_path)
    report = await run(fake, DOCS, tmp_path)
    assert report.guarded == ()
    assert report.ok
    assert await converged(fake, DOCS, tmp_path)


async def test_an_outside_edit_under_a_lost_write_is_refused(tmp_path: Path) -> None:
    fake = FakeVco()
    await stopped_at_a_lost_hub_write(fake, tmp_path)
    disable_ge5(fake)
    report = await run(fake, DOCS, tmp_path)
    assert report.guarded[0] == Guarded(HUB, (GE5,))
    assert {g.key for g in report.guarded[1:]} == {SPOKE, HUB_1, SPOKE_1, SPOKE_2}
    assert not report.ok


async def test_a_lost_profile_write_resumes_when_the_edges_reading_is_unaffected(
    tmp_path: Path,
) -> None:
    fake = FakeVco()
    with opened_store(tmp_path, DOCS.target.name) as store:
        context = await context_for(fake, DOCS, store)
        steps = list(steps_of(context, DOCS))
        at = [render_step(s) for s in steps].index(SPOKE_SETTINGS)
        edge = [s for s in steps if s.resource == SPOKE_1][:2]
        steps = [*steps[:at], *edge, *(s for s in steps[at:] if s not in edge)]
        first = await execute(steps, context, store, limit=at + 2)
        assert first.stop is not None
        assert first.stop.rendered == SPOKE_SETTINGS
        fake.lose_next(UPDATE)
        lost = await execute(steps[at + 2 :], context, store)
    assert lost.stop is not None
    assert lost.stop.reason == (
        "the step was sent, but its answer was lost: the answer was lost;"
        " the VCO may have applied it"
    )
    report = await run(fake, DOCS, tmp_path)
    assert report.guarded == ()
    assert report.ok
    assert await converged(fake, DOCS, tmp_path)
