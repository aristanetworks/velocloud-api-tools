import shutil
from collections.abc import Callable, Mapping
from copy import deepcopy
from pathlib import Path
from typing import Any, Final, NamedTuple

import pytest
from execute_helpers import (
    configuration_named,
    converged,
    device_settings_row,
    finished_after_each_stop,
    run,
    updates,
    writes,
)
from fake_vco import UPDATE, FakeVco
from fake_vco_seed import Row
from fill_helpers import row_named
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.run_report import render_report
from pyvelo.manage.state import Building, Sending
from pyvelo.manage.state_files import opened_store
from pyvelo.manage.steps import render_step
from schedule_edits import (
    SPOKE_EDGE_FILES,
    SPOKE_FILE,
    remove_guest_addresses,
    remove_guest_vlan,
    renumber,
)
from schedule_helpers import SPOKE, SPOKE_1, SPOKE_2, edit, load, write
from state_helpers import stored
from vlan_override_helpers import (
    CORP,
    GUEST,
    ON_CORP,
    ON_VOICE,
    SPOKE_2_FILE,
    append,
    applied,
    edge_device_settings,
    spoke_2_vlan,
    take_over,
)

type Edit = Callable[[Path], None]
type Start = tuple[FakeVco, Path, Path]


class Carried(NamedTuple):
    vlans: tuple[int, ...]
    untagged: int | str | None = None


SPOKE_3: Final = ResourceKey("Edge", "ut1-spoke-3")
ACCESS: Final = "{mode: access, vlan: 20}"
ON_GUEST: Final = f"GE1: {ACCESS}"
POOLED: Final = (
    "  20: {address: 10.2.20.1/24, pool: {start: 20, size: 30},"
    " fixed: [{mac: '00:00:5e:00:53:01', address: 10.2.20.9}]}\n"
)
LOCAL_GUEST: Final = "local_vlans:\n  20: {name: guest, address: 10.2.20.1/24, advertise: true, dhcp: {mode: server, lease: 4h}}\n"  # noqa: E501 (one-line file)


def own(port: str) -> Edit:
    return lambda files: take_over(files, port)


def profile_port(old: str, new: str) -> Edit:
    return lambda files: edit(files, SPOKE_FILE, old, new)


def rewrite_edge(old: str, new: str) -> Edit:
    return lambda files: edit(files, SPOKE_2_FILE, old, new)


def guest_to_21(files: Path) -> None:
    renumber(files, corp=10, guest=21)


def drop_guest(files: Path) -> None:
    remove_guest_vlan(files)
    remove_guest_addresses(files, SPOKE_EDGE_FILES[0])


def keep_guest(files: Path) -> None:
    edit(files, SPOKE_2_FILE, GUEST, "")
    append(files, LOCAL_GUEST)


def quiet_guest(files: Path) -> None:
    text = (files / SPOKE_FILE).read_text()
    start = text.index("    name: guest")
    after = text[start:].replace("advertise: true", "advertise: false", 1)
    _ = (files / SPOKE_FILE).write_text(text[:start] + after)


class Case(NamedTuple):
    before: tuple[Edit, ...]
    changes: tuple[Edit, ...]
    carried: tuple[Carried | None, Carried | None]
    """What GE1 carries before and after; None when it is disabled."""
    order: tuple[ResourceKey, ...]
    told: str = "GE1 and VLAN 20"


TWICE: Final = (SPOKE_2, SPOKE, SPOKE_2)
TWICE_AND_ANOTHER: Final = (SPOKE_2, SPOKE, SPOKE_1, SPOKE_2)
ON_10: Final = Carried((10,))
ON_20: Final = Carried((20,))
ON_21: Final = Carried((21,))


def with_id_changed(port: str, old: Carried, new: Carried, *more: Edit) -> Case:
    return Case((*more, own(port)), (guest_to_21,), (old, new), TWICE_AND_ANOTHER)


CASES: Final[Mapping[str, Case]] = {
    "another ID, access": with_id_changed(ACCESS, ON_20, ON_21),
    "another ID, trunk with it untagged": with_id_changed(
        "{mode: trunk, vlans: [10, 20], untagged: 20}",
        Carried((10, 20), 20),
        Carried((10, 21), 21),
    ),
    "another ID, trunk with only it": with_id_changed(
        "{mode: trunk, vlans: [20], untagged: drop}",
        Carried((20,), "drop"),
        Carried((21,), "drop"),
    ),
    "another ID, disabled": Case(
        (profile_port(ON_CORP, ON_GUEST), own("{mode: disabled}")),
        (guest_to_21,),
        (None, None),
        TWICE_AND_ANOTHER,
    ),
    "another ID, with a pool, a fixed IP and no advertising": with_id_changed(
        ACCESS, ON_20, ON_21, rewrite_edge(GUEST, POOLED), quiet_guest
    ),
    "removed, disabled": Case(
        (profile_port(ON_CORP, ON_GUEST), own("{mode: disabled}")),
        (profile_port(ON_GUEST, ON_CORP), drop_guest, rewrite_edge(GUEST, "")),
        (None, None),
        TWICE,
    ),
    "removed, the edge keeps it and its port": Case(
        (profile_port(ON_CORP, ON_GUEST),),
        (profile_port(ON_GUEST, ON_CORP), drop_guest, keep_guest, own(ACCESS)),
        (ON_20, ON_20),
        TWICE,
    ),
    "removed, the edge disables its port": Case(
        (profile_port(ON_CORP, ON_GUEST),),
        (
            profile_port(ON_GUEST, ON_CORP),
            drop_guest,
            rewrite_edge(GUEST, ""),
            own("{mode: disabled}"),
        ),
        (ON_20, None),
        TWICE,
    ),
    "removed, the edge moves its port elsewhere": Case(
        (profile_port(ON_CORP, ON_GUEST),),
        (
            profile_port(ON_GUEST, ON_VOICE),
            drop_guest,
            keep_guest,
            own(CORP),
        ),
        (ON_20, ON_10),
        TWICE,
    ),
    "removed, both disable the port, the profile first": Case(
        (
            profile_port(ON_CORP, ON_GUEST),
            own(ACCESS),
            profile_port(ON_GUEST, "GE1: {mode: disabled}"),
        ),
        (drop_guest, rewrite_edge(GUEST, ""), rewrite_edge(ACCESS, "{mode: disabled}")),
        (ON_20, None),
        TWICE,
        "GE1 and VLAN 20",
    ),
    "removed, the edge's own port leaves it": Case(
        (own(ACCESS),),
        (drop_guest, rewrite_edge(GUEST, ""), rewrite_edge(ACCESS, CORP)),
        (ON_20, ON_10),
        (SPOKE_2, SPOKE),
        "",
    ),
}


CASES_WITH_REWRITE: Final = ("another ID, access", "removed, disabled")


@pytest.mark.parametrize("name", CASES_WITH_REWRITE)
async def test_an_edge_is_written_at_most_twice_as_another_vlan_changes(
    tmp_path: Path, name: str
) -> None:
    fake, state, files = await started(tmp_path, CASES[name])
    corp = "advertise: true\n    dhcp: {mode: server, lease: 24h}"
    edit(files, SPOKE_FILE, corp, corp.replace("24h", "12h"))
    await finished_after_each_stop((fake, state), files)
    report = await run(fake, load(files), state)
    assert report.ok
    assert report.schedule is not None
    steps = [s for s in report.schedule.steps if s.resource != SPOKE_1]
    assert [step.resource for step in steps] == list(TWICE)


class View(NamedTuple):
    carried: Carried | None
    vlans: Mapping[int, Row]


def _settings(row: Row) -> Row:
    shown = ("cidrIp", "cidrPrefix", "netmask", "advertise", "dhcp", "fixedIp")
    dhcp = {key: value for key, value in row["dhcp"].items() if key != "override"}
    return deepcopy({key: row.get(key) for key in shown} | {"dhcp": dhcp})


def view(fake: FakeVco, state: Path, edge: ResourceKey = SPOKE_2) -> View:
    lan = edge_device_settings(fake, state, edge)["lan"]
    spoke = device_settings_row(fake, configuration_named(fake, SPOKE.name))["data"]
    inherited = spoke["models"]["edge6X0"]["lan"]["interfaces"]
    rows = [*(lan.get("interfaces") or []), *inherited]
    port = next(row for row in rows if row["name"] == "GE1")
    carried = Carried(tuple(port["vlanIds"]), port.get("untaggedVlan"))
    return View(
        None if port.get("disabled") else carried,
        {row["vlanId"]: _settings(row) for row in lan["networks"]},
    )


def watched(fake: FakeVco, state: Path) -> list[View]:
    views = [view(fake, state)]
    before = fake.after.get(UPDATE)

    def look(params: dict[str, Any], result: Any) -> None:
        if before is not None:
            before(params, result)
        views.append(view(fake, state))

    fake.after[UPDATE] = look
    return views


async def ready(root: Path, case: Case) -> Start:
    fake, state, files = await applied(root)
    for change in case.before:
        change(files)
        assert (await run(fake, load(files), state)).ok
    return fake, state, files


async def started(root: Path, case: Case) -> Start:
    fake, state, files = await ready(root, case)
    for change in case.changes:
        change(files)
    return fake, state, files


@pytest.mark.parametrize("case", CASES.values(), ids=CASES.keys())
async def test_a_port_keeps_its_vlan_until_the_edge_moves_both(
    tmp_path: Path, case: Case
) -> None:
    fake, state, files = await started(tmp_path, case)
    views = watched(fake, state)
    report = await run(fake, load(files), state)
    assert report.ok, render_report(report)
    assert report.schedule is not None
    steps = report.schedule.steps
    assert tuple(step.resource for step in steps) == case.order
    first = "write Edge ut1-spoke-2 device settings"
    told = f" (keeps {case.told} until the profile is written)" if case.told else ""
    assert render_step(steps[0]).startswith(first + told)
    old, new = case.carried
    assert (views[0].carried, views[-1].carried) == case.carried
    for now in views:
        assert now.carried in case.carried
        if old is not None and now.carried == old:
            for vlan in old.vlans:
                assert now.vlans[vlan] == views[0].vlans[vlan]
        elif new is not None and now.carried == new:
            assert all(now.vlans[vlan]["cidrIp"] for vlan in new.vlans)
    assert stored(state).building == {}
    assert await converged(fake, load(files), state)


@pytest.mark.parametrize("case", CASES.values(), ids=CASES.keys())
async def test_a_run_that_keeps_a_port_is_finished_after_any_stop(
    tmp_path: Path, case: Case
) -> None:
    fake, state, files = await started(tmp_path, case)
    await finished_after_each_stop((fake, state), files)


TWO_WRITES: Final = {name: case for name, case in CASES.items() if case.told}


@pytest.mark.parametrize("limit", [1, 2])
@pytest.mark.parametrize("case", TWO_WRITES.values(), ids=TWO_WRITES.keys())
async def test_a_stopped_run_is_undone_by_the_earlier_files(
    tmp_path: Path, case: Case, limit: int
) -> None:
    fake, state, files = await ready(tmp_path, case)
    start = view(fake, state)
    earlier = shutil.copytree(files, tmp_path / "earlier")
    for change in case.changes:
        change(files)
    report = await run(fake, load(files), state, limit=limit)
    assert report.executed is not None
    assert report.executed.done == limit
    report = await run(fake, load(earlier), state)
    assert report.ok, render_report(report)
    assert view(fake, state) == start
    assert await converged(fake, load(earlier), state)


def guest_to_22(files: Path) -> None:
    renumber(files, corp=10, guest=22)


def leave_guest(files: Path) -> None:
    drop_guest(files)
    edit(files, SPOKE_2_FILE, GUEST, "")
    edit(files, SPOKE_2_FILE, ACCESS, CORP)


@pytest.mark.parametrize("limit", [1, 2])
@pytest.mark.parametrize(
    ("other", "carried"),
    [(guest_to_22, Carried((22,))), (leave_guest, ON_10)],
)
async def test_a_stopped_run_is_followed_by_files_with_another_end(
    tmp_path: Path, other: Edit, carried: Carried, limit: int
) -> None:
    fake, state, files = await applied(tmp_path, own(ACCESS))
    third = shutil.copytree(files, tmp_path / "third")
    guest_to_21(files)
    other(third)
    assert (await run(fake, load(files), state, limit=limit)).executed is not None
    views = watched(fake, state)
    report = await run(fake, load(third), state)
    assert report.ok, render_report(report)
    assert {now.carried for now in views} == {ON_20, carried}
    assert await converged(fake, load(third), state)


def move_by_hand(fake: FakeVco, state: Path) -> None:
    row = row_named(edge_device_settings(fake, state)["lan"]["interfaces"], "GE1")
    row["vlanIds"] = [30]


def readdress_by_hand(fake: FakeVco, state: Path) -> None:
    spoke_2_vlan(fake, state, 20)["cidrIp"] = "10.2.20.2"


def break_lease(fake: FakeVco, state: Path) -> None:
    spoke_2_vlan(fake, state, 20)["dhcp"]["leaseTimeSeconds"] = "soon"


type Hand = Callable[[FakeVco, Path], None]


async def refused(fake: FakeVco, files: Path, state: Path) -> str:
    since = len(fake.calls)
    report = await run(fake, load(files), state)
    assert writes(fake, since) == []
    assert report.refused is not None
    return report.refused


@pytest.mark.parametrize("limit", [1, 2])
@pytest.mark.parametrize("hand", [move_by_hand, readdress_by_hand])
async def test_a_change_made_in_the_vco_after_a_stop_is_not_overwritten(
    tmp_path: Path, hand: Hand, limit: int
) -> None:
    fake, state, files = await applied(tmp_path, own(ACCESS))
    guest_to_21(files)
    assert (await run(fake, load(files), state, limit=limit)).executed is not None
    hand(fake, state)
    changed = view(fake, state)
    _ = await refused(fake, files, state)
    assert view(fake, state) == changed


@pytest.mark.parametrize("hand", [readdress_by_hand, break_lease])
async def test_a_vlan_that_is_not_as_last_applied_is_not_taken_over(
    tmp_path: Path, hand: Hand
) -> None:
    fake, state, files = await applied(tmp_path, own(ACCESS))
    guest_to_21(files)
    hand(fake, state)
    _ = await refused(fake, files, state)


async def test_a_port_moved_in_the_vco_onto_a_removed_vlan_refuses_the_run(
    tmp_path: Path,
) -> None:
    fake, state, files = await applied(tmp_path, own(CORP))
    row = row_named(edge_device_settings(fake, state)["lan"]["interfaces"], "GE1")
    row["vlanIds"] = [20]
    drop_guest(files)
    edit(files, SPOKE_2_FILE, GUEST, "")
    assert "port GE1 of edge ut1-spoke-2 carries it" in (
        await refused(fake, files, state)
    )


def add_spoke_3(files: Path) -> None:
    text = (files / SPOKE_2_FILE).read_text()
    text = text.replace("ut1-spoke-2", SPOKE_3.name).replace("10.2.", "10.3.")
    write(files, "edges/ut1-spoke-3.yaml", text)


async def test_each_edge_of_a_profile_gets_the_writes_it_needs(tmp_path: Path) -> None:
    fake, state, files = await applied(tmp_path, add_spoke_3, own(ACCESS))
    guest_to_21(files)
    third = files / "edges/ut1-spoke-3.yaml"
    _ = third.write_text(third.read_text().replace("  20: {", "  21: {"))
    edit(files, SPOKE_FILE, ON_CORP, ON_VOICE)
    first = files / SPOKE_EDGE_FILES[0]
    _ = first.write_text(
        first.read_text().replace("  GE1: {}\n", "")
        + f"overrides:\n  interfaces:\n    GE1: {CORP}\n"
    )
    views = watched(fake, state)
    report = await run(fake, load(files), state)
    assert report.ok, render_report(report)
    assert report.schedule is not None
    until = "until the profile is written"
    assert [render_step(step) for step in report.schedule.steps] == [
        f"write Edge ut1-spoke-1 device settings (keeps GE1 {until})",
        f"write Edge ut1-spoke-2 device settings (keeps GE1 and VLAN 20 {until})",
        "write Profile ut1-spoke device settings",
        "write Edge ut1-spoke-1 device settings",
        "write Edge ut1-spoke-2 device settings",
        "write Edge ut1-spoke-3 device settings",
    ]
    assert {now.carried for now in views} == {ON_20, ON_21}
    assert view(fake, state, SPOKE_1).carried == ON_10
    assert await converged(fake, load(files), state)


async def test_the_second_write_of_an_edge_adds_no_default(tmp_path: Path) -> None:
    fake, state, files = await applied(tmp_path, own(ACCESS))
    del spoke_2_vlan(fake, state, 30)["ospf"]
    guest_to_21(files)
    since = len(fake.calls)
    report = await run(fake, load(files), state)
    assert report.ok, render_report(report)
    assert report.schedule is not None
    told = [render_step(step, show_defaults=True) for step in report.schedule.steps]
    assert ["also adds" in step for step in told] == [True, False, False, False]
    sent = [p["_update"]["data"]["lan"] for p in updates(fake, since)]
    first, last = (row_named(sent[n]["networks"], "voice") for n in (0, -1))
    assert "ospf" in first
    assert first.keys() == last.keys()


def in_part(fake: FakeVco, state: Path) -> None:
    row = spoke_2_vlan(fake, state, 20)
    row["advertise"] = not row["advertise"]


@pytest.mark.parametrize("hand", [in_part, readdress_by_hand, move_by_hand])
async def test_a_first_write_that_the_vco_shows_in_part_did_not_land(
    tmp_path: Path, hand: Hand
) -> None:
    fake, state, files = await applied(tmp_path, own(ACCESS))
    before = stored(state).previous[SPOKE_2]
    guest_to_21(files)
    fake.lose_next(UPDATE)
    assert not (await run(fake, load(files), state)).ok
    assert stored(state).building[SPOKE_2].sending is not None
    hand(fake, state)
    changed = view(fake, state)
    _ = await refused(fake, files, state)
    assert view(fake, state) == changed
    if hand is not move_by_hand:
        assert stored(state).building == {}
        assert stored(state).previous[SPOKE_2] == before


FIXED_ON_10: Final = ("overrides", "vlans", "10", "fixed")
UNSETTLED: Final = Building(
    {("profile",): SPOKE.name}, Sending(frozenset({FIXED_ON_10}), {FIXED_ON_10: []})
)


def take_corp_over(files: Path) -> None:
    edit(files, SPOKE_2_FILE, "  10: {address: 10.2.10.1/24}\n", "")
    append(files, "  vlans:\n    10: {address: 10.2.10.1/24, advertise: true}\n")


async def with_an_unsettled_effect(root: Path) -> Start:
    fake, state, files = await applied(root, own(ACCESS), take_corp_over)
    with opened_store(state, load(files).target.name) as store:
        store.write_building(SPOKE_2, UNSETTLED)
    spoke_2_vlan(fake, state, 10)["dhcp"]["leaseTimeSeconds"] = "soon"
    guest_to_21(files)
    return fake, state, files


@pytest.mark.parametrize("stop", ["after", "unsent", "lost"])
async def test_the_first_write_keeps_what_an_earlier_write_left_unsettled(
    tmp_path: Path, stop: str
) -> None:
    fake, state, files = await with_an_unsettled_effect(tmp_path)
    if stop == "unsent":
        fake.fail_next(UPDATE)
    elif stop == "lost":
        fake.lose_next(UPDATE)
    limit = 1 if stop == "after" else None
    report = await run(fake, load(files), state, limit=limit)
    assert report.executed is not None, report.refused
    assert report.executed.done == (1 if stop == "after" else 0)
    found = stored(state).building[SPOKE_2]
    if stop == "lost":
        assert found.sending is not None
        assert UNSETTLED.sending is not None
        assert found.sending.fields > UNSETTLED.sending.fields
        report = await run(fake, load(files), state, limit=1)
        found = stored(state).building[SPOKE_2]
    assert found.sending == UNSETTLED.sending
    assert found.reading[("profile",)] == SPOKE.name
