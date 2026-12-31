from pathlib import Path
from typing import Final

import pytest
from execute_helpers import (
    LEASE_8,
    READ,
    applied,
    converged,
    fail_read_after,
    group_applied,
    run,
    steps_of,
    u1_applied,
    writes,
)
from fake_vco import DELETE_EDGE, EDGE_LIST, SECRETS, UPDATE, FakeVco
from fake_vco_groups import DELETE_GROUP
from fake_vco_renames import RENAME_PROFILE
from hub_role_ways import HUB, OTHER, Wanted, documents, files_at
from pyvelo.core.json import Json
from pyvelo.manage.execute import Executed, Stop, execute
from pyvelo.manage.model.profile import Vpn
from pyvelo.manage.run_report import RunReport
from schedule_documents import DOCS, GROUP_ONLY, retiring
from schedule_helpers import (
    GROUP,
    SPOKE,
    SPOKE_2,
    copy_hub_and_spokes,
    spoke_renamed,
)
from state_helpers import stored

BUSY: Final[Json] = {"rows": 1, "error": "busy"}
NO_ROWS: Final[Json] = {"rows": 0}


def stopped(report: RunReport) -> tuple[Executed, Stop]:
    assert report.executed is not None
    assert report.executed.stop is not None
    return report.executed, report.executed.stop


async def test_a_run_goes_on_when_the_reread_shows_what_an_unconfirmed_call_did(
    tmp_path: Path,
) -> None:
    fake, _ = await group_applied(tmp_path)
    fake.answer_next(DELETE_GROUP, NO_ROWS)
    docs = retiring(GROUP_ONLY, GROUP)
    report = await run(fake, docs, tmp_path)
    assert report.ok
    assert report.executed is not None
    assert (report.executed.done, report.executed.sent) == (1, 1)
    assert GROUP not in stored(tmp_path).ids
    assert await converged(fake, docs, tmp_path)


@pytest.mark.parametrize(
    ("answer", "told"),
    [
        (BUSY, "busy"),
        ({"error": "busy\n\x1b[31mnow"}, r"busy\n\x1b[31mnow"),
        (NO_ROWS, "it changed nothing"),
        (None, "the VCO did not confirm it"),
    ],
    ids=["error", "error with control characters", "no rows", "null"],
)
async def test_a_run_stops_with_the_answer_of_a_call_that_had_no_effect(
    tmp_path: Path, answer: Json, told: str
) -> None:
    fake, state = await u1_applied(tmp_path)
    docs, before = spoke_renamed(copy_hub_and_spokes(tmp_path)), stored(state)
    fake.leave_unchanged(RENAME_PROFILE)
    fake.answer_next(RENAME_PROFILE, answer)
    executed, stop = stopped(await run(fake, docs, state))
    assert (executed.done, executed.sent) == (0, 1)
    assert stop.reason.startswith("no Profile named 'ut1-spoke-x' is read; ")
    assert stop.reason.endswith(f"; the VCO answered: {told}")
    assert "nothing sent" not in stop.reason
    assert stored(state) == before


async def test_an_unconfirmed_edge_delete_is_read_again(tmp_path: Path) -> None:
    fake, state = await u1_applied(tmp_path)
    fake.leave_unchanged(DELETE_EDGE)
    fake.answer_next(DELETE_EDGE, {"error": "busy"})
    executed, stop = stopped(await run(fake, retiring(DOCS, SPOKE_2), state))
    assert (executed.done, executed.sent) == (0, 1)
    assert stop.reason == "Edge ut1-spoke-2 is still read; the VCO answered: busy"
    methods = [method for method, _ in fake.calls]
    assert EDGE_LIST in methods[methods.index(DELETE_EDGE) :]
    assert SPOKE_2 in stored(state).ids


async def test_an_unconfirmed_change_that_no_read_shows_stops_the_run(
    tmp_path: Path,
) -> None:
    fake = FakeVco()
    fake.answer_next(SECRETS, NO_ROWS)
    executed, stop = stopped(await run(fake, DOCS, tmp_path))
    assert stop.rendered.startswith("turn device secrets off on Edge ")
    assert stop.reason == (
        "no reading shows whether the call took effect;"
        " the VCO answered: it changed nothing"
    )
    assert executed.sent == len(writes(fake))
    assert (await run(fake, DOCS, tmp_path)).ok
    assert fake.count(SECRETS) == len(DOCS.edges) + 1
    assert await converged(fake, DOCS, tmp_path)


async def test_a_module_write_answered_with_an_error_is_read_again() -> None:
    fake, store, context = await applied(LEASE_8)
    fake.answer_next(UPDATE, BUSY)
    steps = steps_of(context, LEASE_8)
    done = await execute(steps, context, store)
    assert (done.done, done.stop) == (len(steps), None)
    assert done.sent == fake.count(UPDATE)


async def test_a_module_write_that_had_no_effect_stops_with_the_answer() -> None:
    fake, store, context = await applied(LEASE_8)
    before = store.state
    fake.leave_unchanged(UPDATE)
    fake.answer_next(UPDATE, BUSY)
    done = await execute(steps_of(context, LEASE_8), context, store)
    assert done.stop is not None
    assert (done.done, done.sent) == (0, 1)
    assert "reads differently after the write" in done.stop.reason
    assert done.stop.reason.endswith("; the VCO answered: busy")
    assert store.state == before


async def test_an_unconfirmed_first_firewall_write_that_had_no_effect_stops(
    tmp_path: Path,
) -> None:
    fake = FakeVco()
    fake.leave_unchanged(UPDATE)
    fake.answer_next(UPDATE, BUSY)
    _, stop = stopped(await run(fake, DOCS, tmp_path))
    assert fake.count(UPDATE) == 1
    assert stop.rendered.startswith("write Profile ut1-hub firewall")
    assert stop.reason == (
        "the re-read does not show that firewall of Profile ut1-hub changed;"
        " the VCO answered: busy"
    )


async def test_an_unconfirmed_hub_swap_write_that_cannot_be_read_is_finished_later(
    tmp_path: Path,
) -> None:
    before = Wanted(Vpn(hubs=(HUB,), backhaul=(HUB,)), {"web": (HUB,)})
    after = Wanted(Vpn(hubs=(OTHER,), backhaul=(OTHER,)), {"web": (OTHER,)})
    fake, _ = await files_at(tmp_path, before)
    fake.answer_next(UPDATE, BUSY)
    fail_read_after(fake, UPDATE, 1)
    _, stop = stopped(await run(fake, documents(after), tmp_path))
    assert stop.reason.startswith(
        "the step was sent, but the re-read after it failed: "
    )
    assert READ in stop.reason
    assert stop.reason.endswith("; the VCO answered: busy")
    assert SPOKE in stored(tmp_path).building
    assert (await run(fake, documents(after), tmp_path)).ok
    assert await converged(fake, documents(after), tmp_path)
