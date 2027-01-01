import asyncio
import shutil
from collections.abc import Callable, Mapping
from copy import deepcopy
from pathlib import Path
from typing import Final, NamedTuple

import pytest
from execute_helpers import (
    converged,
    device_settings_row,
    edge_configuration,
    finished_after_each_stop,
    ids_of,
    make_cloud_security_unreadable,
    make_segments_unreadable,
    run,
    updates,
    writes,
)
from fake_vco import UPDATE, FakeVco, rpc
from pyvelo.manage.__main__ import main
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.run_report import render_report
from pyvelo.manage.steps import render_step
from schedule_edits import (
    FIXED_ROW,
    LAB_VLAN,
    PER_EDGE,
    SHARED,
    SPOKE_EDGE_FILES,
    SPOKE_FILE,
    remove_guest_addresses,
    remove_guest_vlan,
    renumber,
    trade_guest_and_voice,
)
from schedule_helpers import (
    SPOKE,
    SPOKE_1,
    SPOKE_2,
    edit,
    load,
    renamed,
    spoke_renamed,
)
from state_helpers import stored
from vlan_override_helpers import (
    CAMS,
    CORP,
    GUEST,
    ON_CORP,
    ON_VOICE,
    SPOKE_2_FILE,
    append,
    applied,
    edge_device_settings,
    own_port,
    spoke_2_vlan,
    ui_add_edge_only,
)

RENAMED: Final = ResourceKey("Edge", "ut1-spoke-9")

type Edit = Callable[[Path], None]
type Start = tuple[FakeVco, Path, Path]

FIXED: Final = "fixed: [{mac: '00:00:5e:00:53:01', address: 10.2.20.9}]"
POOL: Final = "pool: {start: 20, size: 30}"
TAKEN: Final = (
    "overrides:\n  vlans:\n"
    f"    20: {{address: 10.2.20.1/25, advertise: true, dhcp: {{mode: server}},"
    f" {POOL}, {FIXED}}}\n"
)
LAB_ADDRESS: Final = "  40: {address: 10.2.41.1/24}\n"
OWN_LAB: Final = (
    "overrides:\n  vlans:\n    40: {address: 10.2.41.1/26, advertise: false}\n"
)
OWN_GUEST: Final = (
    "local_vlans:\n  20: {name: guest, address: 10.2.20.1/26, advertise: false}\n"
)


def take_guest_over(files: Path) -> None:
    edit(files, SPOKE_2_FILE, GUEST, "")
    append(files, TAKEN)


def drop_take_over(files: Path) -> None:
    edit(files, SPOKE_2_FILE, TAKEN, "")


def give_back_as(vlan_id: int) -> Edit:
    address = f"  {vlan_id}: {{address: 10.2.20.1/24}}\n"
    return lambda files: edit(files, SPOKE_2_FILE, "vlans:\n", f"vlans:\n{address}")


def remove_guest(files: Path) -> None:
    remove_guest_vlan(files)
    remove_guest_addresses(files, SPOKE_EDGE_FILES[0])


def move_guest(files: Path) -> None:
    renumber(files, corp=10, guest=21)


def share_guest_at(address: str) -> Edit:
    def change(files: Path) -> None:
        remove_guest_addresses(files, SPOKE_EDGE_FILES[0])
        edit(files, SPOKE_FILE, PER_EDGE, SHARED.replace("172.16.20.1/24", address))

    return change


def add_lab(addressing: str = "per_edge") -> Edit:
    lab = LAB_VLAN.replace("per_edge", addressing)

    def change(files: Path) -> None:
        edit(files, SPOKE_FILE, "models:\n", f"{lab}models:\n")
        if addressing == "per_edge":
            own = "vlans:\n  40: {address: 10.1.41.1/24}\n"
            edit(files, SPOKE_EDGE_FILES[0], "vlans:\n", own)

    return change


def add_cams(files: Path) -> None:
    append(files, CAMS)


def drop_cams(files: Path) -> None:
    edit(files, SPOKE_2_FILE, CAMS, "")


def state_lab(files: Path) -> None:
    edit(files, SPOKE_2_FILE, "vlans:\n", f"vlans:\n{LAB_ADDRESS}")


def and_append(text: str) -> Edit:
    return lambda files: append(files, text)


def take_guest_over_with_a_port(files: Path) -> None:
    edit(files, SPOKE_2_FILE, GUEST, "")
    edit(files, SPOKE_2_FILE, "  GE1: {}\n", "")
    append(files, TAKEN + "  interfaces:\n    GE1: {mode: access, vlan: 20}\n")


def move_port_and_drop(files: Path) -> None:
    edit(files, SPOKE_2_FILE, TAKEN, "overrides:\n")
    edit(files, SPOKE_2_FILE, "vlan: 20}", "vlan: 10}")


def rename_profile(files: Path) -> None:
    _ = spoke_renamed(files)


def rename_edge(files: Path) -> None:
    renamed(files, SPOKE_2, RENAMED)


def spoke_1_too(files: Path) -> None:
    edit(files, SPOKE_EDGE_FILES[0], "  20: {address: 10.1.20.1/24}\n", "")
    own = "overrides:\n  vlans:\n    20: {address: 10.1.20.1/25, advertise: true}\n"
    with (files / SPOKE_EDGE_FILES[0]).open("a") as file:
        _ = file.write(own)


def drop_both(files: Path) -> None:
    drop_take_over(files)
    text = (files / SPOKE_EDGE_FILES[0]).read_text()
    _ = (files / SPOKE_EDGE_FILES[0]).write_text(text[: text.index("overrides:")])


class Case(NamedTuple):
    before: tuple[Edit, ...]
    changes: tuple[Edit, ...]
    rows: Mapping[int, tuple[str, str | None, bool]]
    """Name, address and whether taken over or local, by VLAN ID."""
    edges: tuple[ResourceKey, ...] = (SPOKE_2,)
    """The edges written after the profile."""
    kept: tuple[ResourceKey, ...] = ()
    """The edges written before it too, to keep a port and its gateway."""


CORP_ROW: Final = ("corp", "10.2.10.1", False)
VOICE_ROW: Final = ("voice", "172.16.30.1", False)
KEPT: Final = {10: CORP_ROW, 30: VOICE_ROW}
GUEST_BACK: Final = ("guest", "10.2.20.1", False)
GUEST_TAKEN: Final = ("guest", "10.2.20.1", True)
BOTH: Final = (SPOKE_1, SPOKE_2)

CASES: Final[Mapping[str, Case]] = {
    "another ID, taken over again": Case(
        (take_guest_over,), (move_guest,), {**KEPT, 21: GUEST_TAKEN}, BOTH, BOTH
    ),
    "another ID, inherited": Case(
        (take_guest_over,),
        (drop_take_over, move_guest, give_back_as(21)),
        {**KEPT, 21: GUEST_BACK},
        BOTH,
        BOTH,
    ),
    "removed": Case((take_guest_over,), (drop_take_over, remove_guest), KEPT),
    "removed under two edges": Case(
        (take_guest_over, spoke_1_too),
        (drop_both, remove_guest_vlan),
        KEPT,
        BOTH,
    ),
    "removed, now a local VLAN": Case(
        (take_guest_over,),
        (drop_take_over, remove_guest, and_append(OWN_GUEST)),
        {**KEPT, 20: ("guest", "10.2.20.1", True)},
    ),
    "removed, profile renamed": Case(
        (take_guest_over,), (drop_take_over, remove_guest, rename_profile), KEPT
    ),
    "removed, edge renamed": Case(
        (take_guest_over,), (drop_take_over, remove_guest, rename_edge), KEPT
    ),
    "another ID, with a port of the edge on it": Case(
        (take_guest_over_with_a_port,),
        (move_guest,),
        {**KEPT, 21: GUEST_TAKEN},
        BOTH,
        BOTH,
    ),
    "removed, a port of the edge on it moves": Case(
        (take_guest_over_with_a_port,), (move_port_and_drop, remove_guest), KEPT
    ),
    "shared": Case(
        (take_guest_over,),
        (drop_take_over, share_guest_at("172.16.20.1/24")),
        {**KEPT, 20: ("guest", "172.16.20.1", False)},
    ),
    "shared in the network of its fixed IP": Case(
        (take_guest_over,),
        (drop_take_over, share_guest_at("10.2.20.1/24")),
        {**KEPT, 20: GUEST_BACK},
    ),
    "trades with a shared one": Case(
        (take_guest_over,),
        (drop_take_over, give_back_as(20), trade_guest_and_voice),
        {10: CORP_ROW, 20: ("voice", "172.16.30.1", False), 30: GUEST_BACK},
        BOTH,
    ),
    "local VLAN's ID, per edge": Case(
        (add_cams,),
        (drop_cams, state_lab, add_lab()),
        {**KEPT, 20: GUEST_BACK, 40: ("lab", "10.2.41.1", False)},
        BOTH,
    ),
    "local VLAN's ID, shared": Case(
        (add_cams,),
        (drop_cams, add_lab("shared, address: 172.16.40.1/24")),
        {**KEPT, 20: GUEST_BACK, 40: ("lab", "172.16.40.1", False)},
    ),
    "local VLAN's ID, taken over": Case(
        (add_cams,),
        (drop_cams, and_append(OWN_LAB), add_lab()),
        {**KEPT, 20: GUEST_BACK, 40: ("lab", "10.2.41.1", True)},
        BOTH,
    ),
}


async def started(root: Path, case: Case) -> Start:
    fake, state, files = await applied(root, *case.before)
    for change in case.changes:
        change(files)
    return fake, state, files


def edge_rows(fake: FakeVco, state: Path) -> dict[int, tuple[str, str | None, bool]]:
    edge = RENAMED if RENAMED in ids_of(state) else SPOKE_2
    rows = edge_device_settings(fake, state, edge)["lan"]["networks"]
    return {r["vlanId"]: (r["name"], r["cidrIp"], r["override"] is True) for r in rows}


@pytest.mark.parametrize("case", CASES.values(), ids=CASES.keys())
async def test_the_profile_is_written_before_an_edge_that_gives_a_vlan_up(
    tmp_path: Path, case: Case
) -> None:
    fake, state, files = await started(tmp_path, case)

    def rows(edges: tuple[ResourceKey, ...]) -> list[int]:
        found = (edge_configuration(fake, state, edge) for edge in edges)
        return [device_settings_row(fake, number)["id"] for number in found]

    profile = device_settings_row(fake, ids_of(state)[SPOKE])["id"]
    ids = [*rows(case.kept), profile, *rows(case.edges)]
    since = len(fake.calls)
    report = await run(fake, load(files), state)
    assert report.ok, render_report(report)
    assert [p["id"] for p in updates(fake, since) if "_update" in p] == ids
    assert edge_rows(fake, state) == case.rows
    assert stored(state).building == {}
    assert await converged(fake, load(files), state)
    since = len(fake.calls)
    assert (await run(fake, load(files), state)).ok
    assert writes(fake, since) == []


@pytest.mark.parametrize("case", CASES.values(), ids=CASES.keys())
async def test_a_run_that_gives_a_vlan_up_is_finished_after_any_stop(
    tmp_path: Path, case: Case
) -> None:
    fake, state, files = await started(tmp_path, case)
    await finished_after_each_stop((fake, state), files)


async def refused(fake: FakeVco, files: Path, state: Path) -> str:
    since = len(fake.calls)
    report = await run(fake, load(files), state)
    assert writes(fake, since) == []
    assert report.refused is not None
    return report.refused


def takes_over(edge: ResourceKey) -> str:
    return (
        "refused: profiles/ut1-spoke.yaml:vlans.20: removing VLAN 20 (guest) is refused"
        f" while edge {edge.name} takes it over in the VCO, which would keep it as a"
        " local VLAN of the edge; give it back on the edge first"
    )


async def test_an_edge_that_does_not_give_the_vlan_up_is_the_only_one_named(
    tmp_path: Path,
) -> None:
    fake, state, files = await applied(tmp_path, take_guest_over, spoke_1_too)
    drop_both(files)
    remove_guest_vlan(files)
    make_segments_unreadable(fake, SPOKE_1.name)
    assert await refused(fake, files, state) == takes_over(SPOKE_1)


async def test_a_local_vlan_made_in_the_vco_refuses_its_id_beside_one_given_up(
    tmp_path: Path,
) -> None:
    fake, state, files = await applied(tmp_path, take_guest_over)
    ui_add_edge_only(fake, state, vlan_id=40)
    drop_take_over(files)
    remove_guest(files)
    add_lab("shared, address: 172.16.40.1/24")(files)
    found = await refused(fake, files, state)
    assert "adding VLAN 40 (lab) is refused while edge ut1-spoke-2 has local" in found
    assert "removing VLAN 20" not in found


type Hold = Callable[[FakeVco, Path], None]


def hold_edge(fake: FakeVco, state: Path) -> None:
    del state
    make_segments_unreadable(fake, SPOKE_2.name)


def hold_take_over(fake: FakeVco, state: Path) -> None:
    spoke_2_vlan(fake, state, 20)["dhcp"]["leaseTimeSeconds"] = "soon"


@pytest.mark.parametrize("hold", [hold_edge, hold_take_over])
@pytest.mark.parametrize("change", ["removed", "shared"])
async def test_a_take_over_that_the_run_cannot_write_refuses_the_change(
    tmp_path: Path, hold: Hold, change: str
) -> None:
    fake, state, files = await applied(tmp_path, take_guest_over)
    drop_take_over(files)
    (remove_guest if change == "removed" else share_guest_at("172.16.20.1/24"))(files)
    hold(fake, state)
    found = await refused(fake, files, state)
    if change == "removed":
        assert found == takes_over(SPOKE_2)
    else:
        assert "while edge ut1-spoke-2 takes it over; give it back" in found


@pytest.mark.parametrize("hold", ["edge", "local VLAN"])
async def test_a_local_vlan_that_the_run_cannot_write_refuses_its_id(
    tmp_path: Path, hold: str
) -> None:
    fake, state, files = await applied(tmp_path, add_cams)
    drop_cams(files)
    add_lab("shared, address: 172.16.40.1/24")(files)
    if hold == "edge":
        hold_edge(fake, state)
    else:
        spoke_2_vlan(fake, state, 40)["dhcp"]["leaseTimeSeconds"] = "soon"
    assert "adding VLAN 40 (lab) is refused while edge ut1-spoke-2 has local" in (
        await refused(fake, files, state)
    )


def keep_port(files: Path) -> None:
    edit(files, SPOKE_FILE, ON_CORP, ON_VOICE)
    edit(files, SPOKE_2_FILE, "  GE1: {}\n", "")


HIDDEN_TAKEN: Final = TAKEN.replace("{mode: server}", "{mode: 'off'}").replace(
    f", {FIXED}", ""
)
LOSES_FIXED: Final = (
    "refused: edges/ut1-spoke-2.yaml:vlans.20.fixed: the VCO stores fixed IPs of VLAN"
    " 20 (guest) on this edge that no file shows, and the run would remove them as it"
    " gives the VLAN back to the profile, which shares it: 10.2.20.9"
    " (00:00:5e:00:53:01); remove them in the VCO first"
)


async def turned_off(root: Path) -> Start:
    fake, state, files = await applied(root, take_guest_over)
    edit(files, SPOKE_2_FILE, TAKEN, HIDDEN_TAKEN)
    assert (await run(fake, load(files), state)).ok
    assert spoke_2_vlan(fake, state, 20)["fixedIp"]
    return fake, state, files


@pytest.mark.parametrize("address", ["172.16.20.1/24", "10.2.20.1/24"])
async def test_a_take_over_with_fixed_ips_no_file_shows_is_not_given_back_as_shared(
    tmp_path: Path, address: str
) -> None:
    fake, state, files = await turned_off(tmp_path)
    edit(files, SPOKE_2_FILE, HIDDEN_TAKEN, "")
    share_guest_at(address)(files)
    assert await refused(fake, files, state) == LOSES_FIXED


@pytest.mark.parametrize("served", [False, True])
async def test_fixed_ips_added_after_a_stop_are_not_lost_as_a_vlan_is_given_back(
    tmp_path: Path, *, served: bool
) -> None:
    taken = HIDDEN_TAKEN.replace("'off'", "server") if served else HIDDEN_TAKEN
    fake, state, files = await applied(
        tmp_path,
        lambda files: edit(files, SPOKE_2_FILE, GUEST, ""),
        and_append(taken),
    )
    edit(files, SPOKE_2_FILE, taken, "")
    share_guest_at("10.2.20.1/24")(files)
    assert (await run(fake, load(files), state, limit=1)).executed is not None
    spoke_2_vlan(fake, state, 20)["fixedIp"] = [dict(FIXED_ROW)]
    found = await refused(fake, files, state)
    if served:
        assert (
            "overrides.vlans.20.fixed: last applied, files and VCO all differ" in found
        )
    else:
        assert found == LOSES_FIXED


SHARING: Final = [
    "shared",
    "shared in the network of its fixed IP",
    "trades with a shared one",
    "local VLAN's ID, shared",
]
OTHER_ENDS: Final = [
    (first, second)
    for first in SHARING
    for second, case in CASES.items()
    if second != first
    and case.before == CASES[first].before
    and "renamed" not in second
]


async def stopped_then(
    root: Path, first: str, second: tuple[Edit, ...], limit: int
) -> Start:
    fake, state, files = await applied(root, *CASES[first].before)
    other = shutil.copytree(files, root / "other")
    for change in CASES[first].changes:
        change(files)
    for change in second:
        change(other)
    report = await run(fake, load(files), state, limit=limit)
    assert report.executed is not None
    assert report.executed.done == limit
    return fake, state, other


@pytest.mark.parametrize("limit", [1, 2])
@pytest.mark.parametrize(("first", "second"), OTHER_ENDS)
async def test_a_stopped_run_that_shares_a_vlan_is_followed_by_files_with_another_end(
    tmp_path: Path, first: str, second: str, limit: int
) -> None:
    case = CASES[second]
    fake, state, files = await stopped_then(tmp_path, first, case.changes, limit)
    report = await run(fake, load(files), state)
    assert report.ok, render_report(report)
    assert edge_rows(fake, state) == case.rows
    assert await converged(fake, load(files), state)


@pytest.mark.parametrize("limit", [1, 2])
@pytest.mark.parametrize("first", SHARING)
async def test_a_stopped_run_that_shares_a_vlan_is_undone_by_the_earlier_files(
    tmp_path: Path, first: str, limit: int
) -> None:
    fake, state, files = await stopped_then(tmp_path, first, (), limit)
    report = await run(fake, load(files), state)
    assert report.ok, render_report(report)
    own = ("cams", "10.2.40.1", True)
    rows = (
        {**KEPT, 20: GUEST_BACK, 40: own}
        if "local" in first
        else {**KEPT, 20: GUEST_TAKEN}
    )
    assert edge_rows(fake, state) == rows
    assert await converged(fake, load(files), state)


@pytest.mark.parametrize("end", ["removed", "shared in the network of its fixed IP"])
async def test_a_take_over_changed_in_the_vco_after_a_stop_refuses_another_end(
    tmp_path: Path, end: str
) -> None:
    fake, state, files = await stopped_then(tmp_path, "shared", CASES[end].changes, 1)
    spoke_2_vlan(fake, state, 20)["cidrIp"] = "10.2.20.2"
    assert "while edge ut1-spoke-2 takes it over" in await refused(fake, files, state)


LOCAL_SHARED: Final = "local VLAN's ID, shared"
LOCAL_TAKEN: Final = CASES["local VLAN's ID, taken over"].changes


async def test_a_take_over_of_a_vlan_that_the_run_cannot_unshare_is_held(
    tmp_path: Path,
) -> None:
    fake, state, files = await stopped_then(tmp_path, LOCAL_SHARED, LOCAL_TAKEN, 1)
    _ = make_cloud_security_unreadable(fake, SPOKE.name)
    report = await run(fake, load(files), state)
    assert not report.ok
    assert edge_rows(fake, state)[40] == ("lab", "10.2.40.1", True)
    assert "write Edge ut1-spoke-2 device settings" not in render_report(report)


async def written_twice(
    fake: FakeVco, files: Path, state: Path, *, kept: str = "GE1"
) -> None:
    report = await run(fake, load(files), state)
    assert report.ok, render_report(report)
    assert report.schedule is not None
    first, *_, last = (s for s in report.schedule.steps if s.resource != SPOKE_1)
    assert f"(keeps {kept} until the profile is written)" in render_step(first)
    assert (first.resource, last.resource) == (SPOKE_2, SPOKE_2)
    assert await converged(fake, load(files), state)


async def test_an_edge_changes_a_take_over_once_its_vlan_is_unshared(
    tmp_path: Path,
) -> None:
    fake, state, files = await stopped_then(tmp_path, LOCAL_SHARED, LOCAL_TAKEN, 1)
    keep_port(files)
    append(files, f"  interfaces:\n    GE1: {CORP}\n")
    await written_twice(fake, files, state)
    assert edge_rows(fake, state) == CASES["local VLAN's ID, taken over"].rows


async def test_an_edge_that_keeps_its_port_gives_a_vlan_up_after_the_profile(
    tmp_path: Path,
) -> None:
    fake, state, files = await applied(tmp_path, take_guest_over)
    drop_take_over(files)
    remove_guest(files)
    keep_port(files)
    append(files, own_port(CORP))
    await written_twice(fake, files, state)
    assert edge_rows(fake, state) == KEPT


async def test_an_edge_keeps_its_port_while_its_own_vlan_gets_another_id(
    tmp_path: Path,
) -> None:
    fake, state, files = await applied(tmp_path, take_guest_over)
    move_guest(files)
    keep_port(files)
    append(files, f"  interfaces:\n    GE1: {CORP}\n")
    await written_twice(fake, files, state, kept="GE1 and GE2")
    assert edge_rows(fake, state) == {**KEPT, 21: GUEST_TAKEN}


async def test_a_plan_names_no_local_vlan_that_the_profiles_write_leaves(
    tmp_path: Path,
) -> None:
    fake, state, files = await started(tmp_path, CASES["removed"])
    text = render_report(await run(fake, load(files), state))
    assert "overrides.vlans.20" in text
    assert "local_vlans" not in text


def taken(dhcp: str) -> str:
    return TAKEN.replace("{mode: server}", dhcp).replace(f", {FIXED}", "")


OFF: Final = "{mode: 'off'}"
RELAY: Final = "{mode: relay, servers: [10.9.9.9]}"


@pytest.mark.parametrize("dhcp", [OFF, RELAY])
@pytest.mark.parametrize("end", ["shared", "trades with a shared one", "removed"])
async def test_a_take_over_without_a_dhcp_server_is_given_back_as_the_lease_changes(
    tmp_path: Path, end: str, dhcp: str
) -> None:
    fake, state, files = await applied(
        tmp_path,
        lambda files: edit(files, SPOKE_2_FILE, GUEST, ""),
        and_append(taken(dhcp)),
    )
    edit(files, SPOKE_2_FILE, taken(dhcp), "")
    for change in CASES[end].changes[1:]:
        change(files)
    if end == "shared":
        edit(files, SPOKE_FILE, "lease: 4h", "lease: 12h")
    await finished_after_each_stop((fake, state), files)
    assert (await run(fake, load(files), state)).ok
    assert edge_rows(fake, state) == CASES[end].rows


async def test_a_take_over_without_a_dhcp_server_is_read_under_another_lease(
    tmp_path: Path,
) -> None:
    fake, state, files = await turned_off(tmp_path)
    edit(files, SPOKE_FILE, "lease: 4h", "lease: 12h")
    assert (await run(fake, load(files), state)).ok
    edit(files, SPOKE_2_FILE, "10.2.20.1/25", "10.2.20.2/25")
    assert (await run(fake, load(files), state)).ok
    assert edge_rows(fake, state)[20] == ("guest", "10.2.20.2", True)


async def shared_in_the_vco(root: Path) -> Start:
    fake, state, files = await applied(root, take_guest_over)
    settings = device_settings_row(fake, ids_of(state)[SPOKE])
    data = deepcopy(settings["data"])
    guest, voice = (
        next(row for row in data["lan"]["networks"] if row["vlanId"] == n)
        for n in (20, 30)
    )
    guest |= {k: voice[k] for k in ("bindEdgeAddress", "cidrPrefix", "netmask")}
    guest["cidrIp"] = "172.16.20.1"
    _ = rpc(fake, UPDATE, {"id": settings["id"], "_update": {"data": data}})
    return fake, state, files


async def test_a_vlan_shared_in_the_vco_does_not_stop_the_other_changes_of_an_edge(
    tmp_path: Path,
) -> None:
    fake, state, files = await shared_in_the_vco(tmp_path)
    edit(files, SPOKE_2_FILE, "10.2.20.1/25", "10.2.20.2/25")
    add_cams(files)
    report = await run(fake, load(files), state)
    assert not report.ok
    assert report.executed is not None
    assert report.executed.stop is None
    assert edge_rows(fake, state) == {
        **KEPT,
        20: GUEST_TAKEN,
        40: ("cams", "10.2.40.1", True),
    }


async def test_an_edge_gives_a_shared_vlan_back_as_it_is_written_first_for_a_port(
    tmp_path: Path,
) -> None:
    fake, state, files = await shared_in_the_vco(tmp_path)
    drop_take_over(files)
    share_guest_at("172.16.20.1/24")(files)
    keep_port(files)
    append(files, own_port(CORP))
    report = await run(fake, load(files), state)
    assert report.ok, render_report(report)
    assert edge_rows(fake, state) == CASES["shared"].rows


async def test_a_fixed_ip_added_after_a_stop_refuses_another_network(
    tmp_path: Path,
) -> None:
    fake, state, files = await stopped_then(tmp_path, LOCAL_SHARED, LOCAL_TAKEN, 1)
    fixed = dict(FIXED_ROW) | {"lanIp": "10.2.40.10"}
    spoke_2_vlan(fake, state, 40)["fixedIp"] = [fixed]
    found = await refused(fake, files, state)
    assert "10.2.40.10 is outside 10.2.41.0/26" in found


async def test_a_take_over_is_not_given_back_per_edge_while_the_vco_shares_its_vlan(
    tmp_path: Path,
) -> None:
    fake, state, files = await shared_in_the_vco(tmp_path)
    drop_take_over(files)
    give_back_as(20)(files)
    assert "10.2.20.9" in await refused(fake, files, state)


def test_a_plan_does_not_list_a_take_over_that_the_run_settles_as_unread(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    fake, state, files = asyncio.run(stopped_then(tmp_path, "shared", (), 1))
    command = ["plan", str(files), "--state", str(state)]
    assert main(command, client=fake.client(read_only=True)) == 0
    assert "cannot be read" not in capsys.readouterr().out


LAB_OFF: Final = (
    "local_vlans:\n"
    f"  40: {{name: lab, address: 10.2.40.1/26, advertise: true, dhcp: {OFF}}}\n"
)


@pytest.mark.parametrize(
    ("vlan_id", "text"),
    [(20, taken(OFF)), (20, taken(RELAY)), (40, LAB_OFF)],
)
async def test_an_edges_vlan_keeps_the_lease_and_options_of_its_idle_dhcp_server(
    tmp_path: Path, vlan_id: int, text: str
) -> None:
    def own(files: Path) -> None:
        if vlan_id == 20:
            edit(files, SPOKE_2_FILE, GUEST, "")
        append(files, text)

    fake, state, files = await applied(tmp_path, own)
    option = {"option": 66, "type": "text", "value": "tftp.example"}
    dhcp = spoke_2_vlan(fake, state, vlan_id)["dhcp"]
    dhcp |= {"leaseTimeSeconds": 43200, "options": [option]}
    before = deepcopy(dhcp)
    edit(files, SPOKE_2_FILE, f"10.2.{vlan_id}.1/", f"10.2.{vlan_id}.2/")
    assert (await run(fake, load(files), state)).ok
    row = spoke_2_vlan(fake, state, vlan_id)
    assert (row["cidrIp"], row["dhcp"]) == (f"10.2.{vlan_id}.2", before)


def test_a_rollback_does_not_list_a_take_over_that_it_settles_as_unread(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    fake, state, files = asyncio.run(shared_in_the_vco(tmp_path))
    command = ["rollback", str(files), "--state", str(state), "--all", "--commit", "c2"]
    assert main(command, client=fake.client()) == 0
    assert "overrides.vlans.20" not in capsys.readouterr().out
