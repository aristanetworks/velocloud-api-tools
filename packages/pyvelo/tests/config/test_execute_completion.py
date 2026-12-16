from collections.abc import Callable
from datetime import date
from pathlib import Path
from typing import Any, Final

import pytest
from execute_helpers import (
    LEASE_8,
    U1,
    context_for,
    converged,
    record_all,
    run,
    u1_applied,
    writes,
)
from fake_vco import UPDATE, FakeVco, held
from lab_stages import SPOKE_EDGES_STAGE
from lab_vco import RELEASE
from pyvelo.config import run as run_module
from pyvelo.config.completion import (
    CompletionError,
    Decision,
    Inputs,
    WriteKind,
    decide,
)
from pyvelo.config.execute import execute
from pyvelo.config.model import Profile
from pyvelo.config.model.common import GLOBAL_SEGMENT
from pyvelo.config.model.profile import Segment
from pyvelo.config.run_report import RunReport
from pyvelo.config.state import Completion, ModuleKey
from pyvelo.config.state_folder import FolderStore
from pyvelo.config.steps import Write, render_step
from pyvelo.wire.fills import FILLED_MODULES, Fill, FilledModule, fill_for, missing
from schedule_documents import DOCS, with_guest_lease, with_profile
from schedule_helpers import HUB, SPOKE

type Row = dict[str, Any]

SPOKE_SETTINGS: Final = ModuleKey(SPOKE, "deviceSettings")
FILLED: Final = {
    ModuleKey(profile, module) for profile in (HUB, SPOKE) for module in FILLED_MODULES
}
FILLS: Final = decide(
    Inputs(
        in_files=True,
        write=WriteKind.ORDINARY,
        recorded=False,
        complies=False,
        completing=False,
    )
)


def fill() -> Fill:
    found = fill_for(RELEASE)
    assert found is not None
    return found


def module_row(fake: FakeVco, profile: str, which: str = "deviceSettings") -> Row:
    (config_id,) = (
        c for c, row in fake.store.configurations.items() if row["name"] == profile
    )
    return held(fake, config_id, which)


def edit_module(fake: FakeVco, profile: str, edit: Callable[[Row], None]) -> None:
    fake.store.other_writer(module_row(fake, profile)["id"], edit)


def global_segment(row: Row) -> Row:
    return row["data"]["segments"][0]


def completes_lines(report: RunReport) -> list[str]:
    assert report.schedule is not None
    return [
        render_step(s)
        for s in report.schedule.steps
        if isinstance(s, Write) and s.completes
    ]


def completed_in(root: Path) -> set[ModuleKey]:
    return set(FolderStore(root, DOCS.target.name).load().completed)


def lacking(
    fake: FakeVco, profile: str, module: FilledModule
) -> tuple[tuple[str, ...], ...]:
    return missing(module, module_row(fake, profile, module)["data"], fill())


def with_global_segment(profile: Profile, segment: Segment) -> Profile:
    return profile.model_copy(update={"segments": {GLOBAL_SEGMENT: segment}})


async def test_u1_from_empty_completes_each_profile_module_and_then_converges(
    tmp_path: Path,
) -> None:
    fake = FakeVco()
    report = await run(fake, DOCS, tmp_path)
    assert report.ok
    assert [line.split(" (")[0] for line in completes_lines(report)] == [
        "write Profile ut1-hub deviceSettings",
        "write Profile ut1-hub QOS",
        "write Profile ut1-spoke deviceSettings",
        "write Profile ut1-spoke QOS",
    ]
    assert completes_lines(report)[1] == (
        "write Profile ut1-hub QOS (completes: adds the blocks a UI save adds)"
    )
    for profile in (HUB.name, SPOKE.name):
        for module in FILLED_MODULES:
            assert lacking(fake, profile, module) == ()
    assert completed_in(tmp_path) == FILLED
    assert await converged(fake, DOCS, tmp_path)


async def test_a_new_profiles_cloud_security_is_turned_on_over_the_filled_block(
    tmp_path: Path,
) -> None:
    fake, _ = await u1_applied(tmp_path)
    css = global_segment(module_row(fake, SPOKE.name))["css"]
    assert css["enabled"] is True
    assert css["sites"] == []
    assert css.keys() == {"config", "enabled", "provider", "sites"}


async def without_snmp(tmp_path: Path) -> tuple[FakeVco, FolderStore]:
    fake = FakeVco(SPOKE_EDGES_STAGE)
    edit_module(fake, SPOKE.name, lambda row: row["data"].pop("snmp"))
    edit_module(fake, SPOKE.name, lambda row: row["data"].pop("ha"))
    store = FolderStore(tmp_path, DOCS.target.name)
    await record_all(fake, U1, store)
    return fake, store


async def test_a_write_of_a_read_module_names_the_blocks_it_adds(
    tmp_path: Path,
) -> None:
    fake, _ = await without_snmp(tmp_path)
    report = await run(fake, LEASE_8, tmp_path)
    assert report.ok
    assert completes_lines(report) == [
        "write Profile ut1-spoke deviceSettings (completes: added ha, snmp)"
    ]
    assert lacking(fake, SPOKE.name, "deviceSettings") == ()
    assert completed_in(tmp_path) == {SPOKE_SETTINGS}


async def test_a_completion_the_table_cannot_decide_is_reported_unsent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def impossible(inputs: Inputs) -> Decision:
        raise CompletionError(f"{inputs}: cannot occur")

    fake, _ = await without_snmp(tmp_path)
    monkeypatch.setattr(run_module, "decide", impossible)
    report = await run(fake, LEASE_8, tmp_path)
    assert report.refused is not None
    assert report.refused.endswith("cannot occur")
    assert writes(fake) == []


async def test_a_module_recorded_complete_is_not_filled_again(tmp_path: Path) -> None:
    fake, store = await without_snmp(tmp_path)
    store.set_completed(SPOKE_SETTINGS, Completion(RELEASE, date(2026, 12, 1)))
    report = await run(fake, LEASE_8, tmp_path)
    assert report.ok
    assert UPDATE in writes(fake)
    assert completes_lines(report) == []
    assert lacking(fake, SPOKE.name, "deviceSettings") == (("ha",), ("snmp",))
    assert completed_in(tmp_path) == {SPOKE_SETTINGS}


async def test_a_complete_module_with_no_record_is_written_as_is_and_recorded(
    tmp_path: Path,
) -> None:
    fake, root = await u1_applied(tmp_path)
    (root / DOCS.target.name / "completed.yaml").unlink()
    before = module_row(fake, SPOKE.name)["data"].keys()
    spoke = with_guest_lease(DOCS.profiles[SPOKE.name], 8)
    report = await run(fake, with_profile(DOCS, spoke), root)
    assert report.ok
    assert UPDATE in writes(fake)
    assert completes_lines(report) == []
    assert module_row(fake, SPOKE.name)["data"].keys() == before
    assert completed_in(root) == {SPOKE_SETTINGS}


async def test_a_filled_write_sends_backhaul_edges_a_segment_lacks(
    tmp_path: Path,
) -> None:
    def drop_backhaul_edges(row: Row) -> None:
        del global_segment(row)["vpn"]["backHaulEdges"]

    hub_settings = ModuleKey(HUB, "deviceSettings")
    found: dict[bool, Row] = {}
    for filled in (True, False):
        fake = FakeVco(SPOKE_EDGES_STAGE)
        edit_module(fake, HUB.name, drop_backhaul_edges)
        store = FolderStore(tmp_path / str(filled), DOCS.target.name)
        await record_all(fake, U1, store)
        context = await context_for(fake, U1, store)
        context.decisions = {hub_settings: FILLS} if filled else {}
        done = await execute(
            [Write(HUB, "deviceSettings", (), "build")], context, store
        )
        assert done.stop is None
        found[filled] = global_segment(module_row(fake, HUB.name))["vpn"]
    assert found[True]["backHaulEdges"] == []
    assert "backHaulEdges" not in found[False]


async def test_a_completed_profile_that_stops_stating_cloud_security_reads_as_filled(
    tmp_path: Path,
) -> None:
    fake, root = await u1_applied(tmp_path)
    spoke = DOCS.profiles[SPOKE.name]
    segment = spoke.segments[GLOBAL_SEGMENT].model_copy(update={"cloud_security": None})
    docs = with_profile(DOCS, with_global_segment(spoke, segment))
    assert (await run(fake, docs, root)).ok
    css = global_segment(module_row(fake, SPOKE.name))["css"]
    assert {k: css[k] for k in ("enabled", "provider", "sites")} == fill().modules[
        "deviceSettings"
    ]["segment"]["css"]
    assert completed_in(root) == FILLED
    assert await converged(fake, docs, root)


async def test_a_completed_profile_that_stops_stating_backhaul_empties_it(
    tmp_path: Path,
) -> None:
    fake, root = await u1_applied(tmp_path)
    spoke = DOCS.profiles[SPOKE.name]
    stated = spoke.segments[GLOBAL_SEGMENT]
    assert stated.vpn is not None
    vpn = stated.vpn.model_copy(
        update={"hubs": (), "backhaul": (), "conditional_backhaul": False}
    )
    segment = stated.model_copy(update={"vpn": vpn})
    docs = with_profile(DOCS, with_global_segment(spoke, segment))
    assert (await run(fake, docs, root)).ok
    assert global_segment(module_row(fake, SPOKE.name))["vpn"]["backHaulEdges"] == []
    assert completed_in(root) == FILLED
    assert await converged(fake, docs, root)
