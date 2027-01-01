import shutil
from collections.abc import Callable, Mapping
from functools import partial
from pathlib import Path
from typing import Final, NamedTuple

import pytest
from execute_helpers import (
    configuration_named,
    converged,
    device_settings_row,
    edge_configuration_named,
    finished_after_each_stop,
    run,
    writes,
)
from fake_vco import FakeVco
from fill_helpers import row_named
from port_views import View, view, watched
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.run_report import render_report
from pyvelo.manage.steps import render_step
from schedule_edits import (
    SPOKE_EDGE_FILES,
    SPOKE_FILE,
    add_hub_2,
    renumber,
    swap_spoke_hub,
)
from schedule_helpers import SPOKE, SPOKE_1, SPOKE_2, edit, load, renamed
from vlan_override_helpers import (
    CORP,
    GUEST,
    ON_CORP,
    ON_VOICE,
    SPOKE_2_FILE,
    append,
    applied,
    take_over,
)

type Edit = Callable[[Path], None]
type Views = Mapping[tuple[ResourceKey, str], View]

ON_GUEST: Final = "GE1: {mode: access, vlan: 20}"
TRUNK: Final = "GE2: {mode: trunk, vlans: [10, 20, 30], untagged: drop}"
TAKEN: Final = (
    "overrides:\n  vlans:\n    20: {address: 10.2.20.1/25, advertise: true}\n"
)
BOTH: Final = (SPOKE_1, SPOKE_2)
BOTH_TWICE: Final = (*BOTH, SPOKE, *BOTH)
ONCE: Final = (SPOKE, *BOTH)


def profile(old: str, new: str) -> Edit:
    return lambda files: edit(files, SPOKE_FILE, old, new)


def spoke_2(old: str, new: str) -> Edit:
    return lambda files: edit(files, SPOKE_2_FILE, old, new)


def guest_to(vlan_id: int) -> Edit:
    return lambda files: renumber(files, corp=10, guest=vlan_id)


def take_guest_over(files: Path) -> None:
    edit(files, SPOKE_2_FILE, GUEST, "")
    append(files, TAKEN)


def readdress_guest(files: Path) -> None:
    for number, file in enumerate(SPOKE_EDGE_FILES, 1):
        edit(files, file, f"10.{number}.20.1", f"10.{number}.21.1")


def own(port: str) -> Edit:
    return lambda files: take_over(files, port)


def voice_to_31(files: Path) -> None:
    edit(files, SPOKE_FILE, "  30:\n", "  31:\n")
    edit(files, SPOKE_FILE, ", 30]", ", 31]")


class Case(NamedTuple):
    before: tuple[Edit, ...]
    changes: tuple[Edit, ...]
    kept: str
    """What the first write of the second spoke keeps."""
    order: tuple[ResourceKey, ...] = BOTH_TWICE


CASES: Final[Mapping[str, Case]] = {
    "access": Case(
        (profile(ON_CORP, ON_GUEST), profile(TRUNK, TRUNK.replace("20, ", ""))),
        (guest_to(21),),
        "GE1 and VLAN 20",
    ),
    "trunk": Case((), (guest_to(21),), "GE2 and VLAN 20"),
    "trunk with it untagged": Case(
        (profile(TRUNK, TRUNK.replace("drop", "20")),),
        (guest_to(21),),
        "GE2 and VLAN 20",
    ),
    "access and trunk": Case(
        (profile(ON_CORP, ON_GUEST),), (guest_to(21),), "GE1, GE2 and VLAN 20"
    ),
    "the VLAN taken over": Case((take_guest_over,), (guest_to(21),), "GE2"),
    "the VLAN taken over, then not": Case(
        (take_guest_over,),
        (
            guest_to(21),
            spoke_2(TAKEN.replace("20:", "21:"), ""),
            spoke_2("vlans:\n", "vlans:\n  21: {address: 10.2.20.1/24}\n"),
        ),
        "GE2",
    ),
    "another name": Case(
        (),
        (guest_to(21), profile("name: guest", "name: visitors")),
        "GE2 and VLAN 20",
    ),
    "another address": Case((), (guest_to(21), readdress_guest), "GE2 and VLAN 20"),
    "the edge takes the port over as well": Case(
        (profile(ON_CORP, ON_GUEST),),
        (guest_to(21), own("{mode: access, vlan: 21}")),
        "GE1, GE2 and VLAN 20",
    ),
    "a port of its own moves with it": Case(
        (own("{mode: access, vlan: 20}"),),
        (guest_to(21),),
        "GE1, GE2 and VLAN 20",
    ),
    "a port of its own stays where the profile's leaves": Case(
        (),
        (guest_to(21), profile(ON_CORP, ON_VOICE), own(CORP)),
        "GE1, GE2 and VLAN 20",
    ),
}
PORTS: Final = [(edge, port) for edge in BOTH for port in ("GE1", "GE2")]


def views(fake: FakeVco) -> Views:
    return {(edge, port): view(fake, edge, port) for edge, port in PORTS}


def without_a_gateway(seen: list[Views]) -> list[tuple[int, ResourceKey, str]]:
    return [
        (number, *port)
        for number, found in enumerate(seen)
        for port, now in found.items()
        if not now.has_gateways()
    ]


async def started(root: Path, case: Case) -> tuple[FakeVco, Path, Path]:
    fake, state, files = await applied(root, *case.before)
    for change in case.changes:
        change(files)
    return fake, state, files


@pytest.mark.parametrize("case", CASES.values(), ids=CASES.keys())
async def test_a_port_has_its_gateway_all_the_time_its_vlan_gets_another_id(
    tmp_path: Path, case: Case
) -> None:
    fake, state, files = await started(tmp_path, case)
    seen = watched(fake, views)
    report = await run(fake, load(files), state)
    assert report.ok, render_report(report)
    assert report.schedule is not None
    steps = report.schedule.steps
    assert tuple(step.resource for step in steps) == case.order
    first = next(step for step in steps if step.resource == SPOKE_2)
    assert f"(keeps {case.kept} until the profile is written)" in render_step(first)
    assert len(seen) == len(steps) + 1
    assert without_a_gateway(seen) == []
    for port, start in seen[0].items():
        carried = [now[port].carried for now in seen]
        assert set(carried) == {start.carried, seen[-1][port].carried}
    assert await converged(fake, load(files), state)


@pytest.mark.parametrize("case", CASES.values(), ids=CASES.keys())
async def test_a_run_that_keeps_a_gateway_is_finished_after_any_stop(
    tmp_path: Path, case: Case
) -> None:
    fake, state, files = await started(tmp_path, case)
    await finished_after_each_stop((fake, state), files)


@pytest.mark.parametrize("limit", range(1, len(BOTH_TWICE)))
@pytest.mark.parametrize("name", ["access and trunk", "the VLAN taken over"])
@pytest.mark.parametrize(
    "then", [None, guest_to(21), guest_to(22)], ids=["earlier", "same", "third"]
)
async def test_a_port_has_its_gateway_in_the_run_after_a_stop_too(
    tmp_path: Path, name: str, then: Edit | None, limit: int
) -> None:
    fake, state, files = await applied(tmp_path, *CASES[name].before)
    other = shutil.copytree(files, tmp_path / "other")
    guest_to(21)(files)
    if then is not None:
        then(other)
    seen = watched(fake, views)
    report = await run(fake, load(files), state, limit=limit)
    assert report.executed is not None
    assert report.executed.done == limit
    report = await run(fake, load(other), state)
    assert report.ok, render_report(report)
    assert without_a_gateway(seen) == []
    assert await converged(fake, load(other), state)


def rename_spoke_2(files: Path) -> None:
    renamed(files, SPOKE_2, ResourceKey("Edge", "ut1-spoke-9"))


def no_port_on_guest(files: Path) -> None:
    edit(files, SPOKE_FILE, TRUNK, TRUNK.replace("20, ", ""))


def replace_guest(files: Path) -> None:
    guest_to(21)(files)
    edit(files, SPOKE_FILE, "name: guest", "name: visitors")
    readdress_guest(files)


@pytest.mark.parametrize(
    ("before", "change"),
    [
        pytest.param((), (guest_to(21), voice_to_31), id="a shared VLAN beside it"),
        pytest.param((), (voice_to_31,), id="only a shared VLAN"),
        pytest.param((no_port_on_guest,), (guest_to(21),), id="no port on it"),
        pytest.param((), (replace_guest,), id="another VLAN in its place"),
    ],
)
async def test_an_edge_that_cannot_or_need_not_keep_a_gateway_is_written_once(
    tmp_path: Path, before: tuple[Edit, ...], change: tuple[Edit, ...]
) -> None:
    fake, state, files = await applied(tmp_path, *before)
    for edit_files in change:
        edit_files(files)
    await finished_after_each_stop((fake, state), files)
    report = await run(fake, load(files), state)
    assert report.ok, render_report(report)
    assert report.schedule is not None
    steps = [render_step(step) for step in report.schedule.steps]
    assert not [step for step in steps if "keeps" in step]
    assert steps[0] == "write Profile ut1-spoke device settings"


async def test_an_edge_renamed_as_the_vlan_gets_another_id_is_written_once(
    tmp_path: Path,
) -> None:
    fake, state, files = await applied(tmp_path)
    guest_to(21)(files)
    rename_spoke_2(files)
    report = await run(fake, load(files), state)
    assert report.ok, render_report(report)
    assert report.schedule is not None
    kept = [s.resource for s in report.schedule.steps if "keeps" in render_step(s)]
    assert kept == [SPOKE_1]


async def test_a_gateway_that_cannot_be_kept_does_not_cost_a_port_its_vlan(
    tmp_path: Path,
) -> None:
    fake, state, files = await applied(tmp_path, own("{mode: access, vlan: 20}"))
    guest_to(21)(files)
    voice_to_31(files)
    seen = watched(fake, partial(view, edge=SPOKE_2, port="GE1"))
    report = await run(fake, load(files), state)
    assert report.ok, render_report(report)
    assert report.schedule is not None
    first = report.schedule.steps[0]
    assert first.resource == SPOKE_2
    assert "(keeps GE1 and VLAN 20 until" in render_step(first)
    assert all(now.has_gateways() for now in seen)


async def test_a_gateway_is_kept_in_a_run_that_swaps_a_hub_too(tmp_path: Path) -> None:
    fake, state, files = await applied(tmp_path, add_hub_2)
    swap_spoke_hub(files)
    guest_to(21)(files)
    await finished_after_each_stop((fake, state), files)
    seen = watched(fake, views)
    report = await run(fake, load(files), state)
    assert report.ok, render_report(report)
    assert without_a_gateway(seen) == []


def store_on_guest(fake: FakeVco, key: str, value: str) -> None:
    edges = [edge_configuration_named(fake, edge.name) for edge in BOTH]
    for configuration in [configuration_named(fake, SPOKE.name), *edges]:
        lan = device_settings_row(fake, configuration)["data"]["lan"]
        row_named(lan["networks"], "guest")[key] = value


UNKNOWN_TO_A_LOCAL_VLAN: Final = [("description", "Guest"), ("newerKey", "x")]


@pytest.mark.parametrize(("key", "value"), UNKNOWN_TO_A_LOCAL_VLAN)
async def test_a_vlan_that_an_edge_could_not_keep_by_itself_is_not_taken_over(
    tmp_path: Path, key: str, value: str
) -> None:
    fake, state, files = await applied(tmp_path)
    store_on_guest(fake, key, value)
    guest_to(21)(files)
    await finished_after_each_stop((fake, state), files)
    report = await run(fake, load(files), state)
    assert report.ok, render_report(report)
    assert report.schedule is not None
    assert tuple(step.resource for step in report.schedule.steps) == ONCE


@pytest.mark.parametrize(("key", "value"), UNKNOWN_TO_A_LOCAL_VLAN)
async def test_a_port_on_a_vlan_that_the_edge_could_not_keep_refuses_the_run(
    tmp_path: Path, key: str, value: str
) -> None:
    fake, state, files = await applied(tmp_path, own("{mode: access, vlan: 20}"))
    store_on_guest(fake, key, value)
    guest_to(21)(files)
    since = len(fake.calls)
    report = await run(fake, load(files), state)
    assert report.refused is not None
    assert "port GE1 of edge ut1-spoke-2 carries it in the VCO" in report.refused
    assert writes(fake, since) == []
