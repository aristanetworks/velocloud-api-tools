from pathlib import Path
from typing import Final

import pytest
from execute_helpers import (
    LEASE_8,
    READ,
    U1,
    applied,
    configuration_named,
    converged,
    fail_read_after,
    group_applied,
    run,
    steps_of,
    u1_applied,
    writes,
)
from fake_vco import DELETE_EDGE, EDGE_LIST, SECRETS, UPDATE, FakeVco, held
from fake_vco_groups import DELETE_GROUP
from fake_vco_renames import RENAME_PROFILE
from hub_role_ways import HUB, OTHER, Wanted, documents, files_at
from pyvelo.core.json import Json
from pyvelo.manage import execute as execute_module
from pyvelo.manage.execute import Executed, Stop, execute
from pyvelo.manage.execute_write import ModuleWrite
from pyvelo.manage.model.profile import Vpn
from pyvelo.manage.run_report import RunReport
from pyvelo.manage.state import Sending
from pyvelo.manage.steps import Write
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
FIREWALL_REFS: Final[dict[str, Json]] = {
    "firewall:address:group": [
        {
            "configurationId": 1,
            "moduleId": 2,
            "enterpriseObjectId": 3,
            "ref": "firewall:address:group",
        }
    ]
}
UNCONFIRMED: Final = "the VCO did not confirm the step"


def add_firewall_ref(fake: FakeVco, profile: str) -> None:
    row = held(fake, configuration_named(fake, profile), "firewall")
    row["refs"] = FIREWALL_REFS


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
        (BUSY, "the VCO answered: busy"),
        (
            {"error": "busy\n\x1b[31mnow"},
            r"the VCO answered: busy\n\x1b[31mnow",
        ),
        (NO_ROWS, f"{UNCONFIRMED}: it changed nothing"),
        (None, UNCONFIRMED),
        (
            {"rows": "?"},
            f"{UNCONFIRMED}: the answer to {RENAME_PROFILE} cannot be read",
        ),
    ],
    ids=["error", "error with control characters", "no rows", "null", "unreadable"],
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
    assert stop.reason == (
        "no Profile named 'ut1-spoke-x' is read; Profile 'ut1-spoke' is still read;"
        f" {told}"
    )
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
        f" {UNCONFIRMED}: it changed nothing"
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


@pytest.mark.parametrize(
    ("answer", "told"),
    [
        (BUSY, "the VCO answered: busy"),
        (
            {},
            f"{UNCONFIRMED}: the result is neither a module row nor a row count",
        ),
    ],
    ids=["error", "no count"],
)
async def test_a_module_write_that_had_no_effect_stops_with_the_answer(
    answer: Json, told: str
) -> None:
    fake, store, context = await applied(LEASE_8)
    before = store.state
    fake.leave_unchanged(UPDATE)
    fake.answer_next(UPDATE, answer)
    done = await execute(steps_of(context, LEASE_8), context, store)
    assert done.stop is not None
    assert (done.done, done.sent) == (0, 1)
    assert "reads differently after the write" in done.stop.reason
    assert done.stop.reason.endswith(f"; {told}")
    assert store.state == before


@pytest.mark.parametrize("refs_change", [False, True])
async def test_an_unconfirmed_first_firewall_write_that_had_no_effect_stops(
    tmp_path: Path, *, refs_change: bool
) -> None:
    fake = FakeVco()
    if refs_change:
        fake.edit_before_next(UPDATE, lambda: add_firewall_ref(fake, "ut1-hub"))
    fake.leave_unchanged(UPDATE)
    fake.answer_next(UPDATE, BUSY)
    _, stop = stopped(await run(fake, DOCS, tmp_path))
    assert fake.count(UPDATE) == 1
    assert stop.rendered.startswith("write Profile ut1-hub firewall")
    assert stop.reason == (
        "the re-read does not show that firewall of Profile ut1-hub changed;"
        " the VCO answered: busy"
    )


@pytest.mark.parametrize("stored_refs", [True, False])
async def test_an_unconfirmed_write_of_refs_alone_is_judged_by_the_refs(
    monkeypatch: pytest.MonkeyPatch, *, stored_refs: bool
) -> None:
    fake, store, context = await applied(U1)
    row = held(fake, configuration_named(fake, SPOKE.name), "firewall")
    write = ModuleWrite(
        row["id"],
        row["version"],
        row["data"],
        FIREWALL_REFS,
        changes=True,
        changes_data=False,
        value=None,
        sending=Sending(frozenset(), {}),
        preserved=frozenset(),
    )
    monkeypatch.setattr(execute_module, "build_write", lambda *_: write)
    if not stored_refs:
        fake.leave_unchanged(UPDATE)
    fake.answer_next(UPDATE, BUSY)
    done = await execute([Write(SPOKE, "firewall", (), "build")], context, store)
    assert done.sent == 1
    assert (done.stop is None) is stored_refs


async def test_an_unconfirmed_creation_write_whose_data_is_not_stored_stops(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake, store, context = await applied(U1)
    row = held(fake, configuration_named(fake, SPOKE.name), "firewall")
    base = dict(row["data"])
    write = ModuleWrite(
        row["id"],
        row["version"],
        {**base, "sent": True},
        None,
        changes=True,
        changes_data=True,
        value=None,
        sending=Sending(frozenset(), {}),
        preserved=frozenset(),
    )
    monkeypatch.setattr(execute_module, "build_write", lambda *_: write)

    def store_other(_params: dict[str, Json], _result: Json) -> None:
        fake.store.rows[row["id"]]["data"] = {**base, "other": True}

    fake.after[UPDATE] = store_other
    fake.answer_next(UPDATE, BUSY)
    done = await execute([Write(SPOKE, "firewall", (), "build")], context, store)
    assert (done.sent, done.done) == (1, 0)
    assert done.stop is not None
    assert "reads differently after the write" in done.stop.reason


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
