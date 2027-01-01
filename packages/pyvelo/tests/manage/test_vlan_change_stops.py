from collections.abc import Awaitable, Callable
from pathlib import Path, PurePosixPath
from typing import Final

import pytest
from execute_helpers import finished_after_each_stop, run
from fake_vco import FakeVco
from held_vlan_helpers import SPOKE_3_FILE, add_spoke_3
from schedule_edits import (
    PER_EDGE,
    SHARED,
    SPOKE_EDGE_FILES,
    SPOKE_FILE,
    fixed,
    give_fixed_ip,
    remove_guest_addresses,
    renumber,
    share_guest,
    take_over_guest,
    trade_guest_and_voice,
)
from schedule_helpers import drop, edit, load, spoke_renamed
from vlan_override_helpers import (
    CAMS,
    CORP,
    GUEST,
    NEW_VLAN,
    ON_CORP,
    ON_VOICE,
    SPOKE_2_FILE,
    append,
    applied,
    own_port,
    stated,
    take_over,
    with_lab_on_no_port,
)

type Start = tuple[FakeVco, Path, Path]
type Change = Callable[[Path], Awaitable[Start]]

CORP_ROW: Final = "  10: {address: 10.1.10.1/24}\n"
CORP_OVER: Final = (
    "overrides:\n  vlans:\n    10: {address: 10.1.10.1/25, advertise: true}\n"
)


def fixed_on_guest(files: Path) -> None:
    give_fixed_ip(files, 20)


def drop_fixed_on_guest(files: Path) -> None:
    edit(files, SPOKE_EDGE_FILES[1], f", {fixed('10.2.20.9')}", "")


def share(files: Path) -> None:
    remove_guest_addresses(files, *SPOKE_EDGE_FILES)
    share_guest(files)


async def shared(root: Path) -> Start:
    fake, state, files = await applied(root)
    share(files)
    return fake, state, files


async def shared_with_fixed_ip_removed(root: Path) -> Start:
    fake, state, files = await applied(root, fixed_on_guest)
    drop_fixed_on_guest(files)
    share(files)
    return fake, state, files


async def made_per_edge(root: Path) -> Start:
    fake, state, files = await applied(root, share)
    edit(files, SPOKE_FILE, SHARED, PER_EDGE)
    for number, file in enumerate(SPOKE_EDGE_FILES, 1):
        row = f"  20: {{address: 10.{number}.20.1/24}}\n"
        edit(files, file, "vlans:\n", f"vlans:\n{row}")
    return fake, state, files


async def taken_over_as_made_per_edge(root: Path) -> Start:
    fake, state, files = await applied(root, share)
    edit(files, SPOKE_FILE, SHARED, PER_EDGE)
    edit(
        files,
        SPOKE_EDGE_FILES[0],
        "vlans:\n",
        "vlans:\n  20: {address: 10.1.20.1/24}\n",
    )
    take_over_guest(files)
    return fake, state, files


async def traded(root: Path) -> Start:
    fake, state, files = await applied(root, fixed_on_guest)
    trade_guest_and_voice(files)
    return fake, state, files


async def replaced_by_a_shared_one(root: Path) -> Start:
    fake, state, files = await shared_with_fixed_ip_removed(root)
    edit(files, SPOKE_FILE, "  20:\n", "  21:\n")
    edit(files, SPOKE_FILE, "[10, 20, 30]", "[10, 21, 30]")
    return fake, state, files


async def renamed_under_a_take_over(root: Path) -> Start:
    fake, state, files = await applied(root)
    edit(files, SPOKE_2_FILE, GUEST, "")
    take_over_guest(files)
    assert (await run(fake, load(files), state)).ok
    edit(files, SPOKE_FILE, "name: guest", "name: visitors")
    edit(files, SPOKE_FILE, "name: voice", "name: phones")
    return fake, state, files


async def renumbered(root: Path) -> Start:
    fake, state, files = await applied(root)
    renumber(files, corp=10, guest=21)
    return fake, state, files


def three_edges(files: Path) -> None:
    add_spoke_3(files)
    edit(files, SPOKE_3_FILE, "10.2.10.1", "10.3.10.1")
    edit(files, SPOKE_3_FILE, "10.2.20.1", "10.3.20.1")


def one_takes_corp_over(files: Path) -> None:
    edit(files, SPOKE_EDGE_FILES[0], CORP_ROW, "")
    append(files, CORP_OVER, to=PurePosixPath(SPOKE_EDGE_FILES[0]))


async def three_edges_trade(root: Path) -> Start:
    fake, state, files = await applied(
        root, three_edges, one_takes_corp_over, fixed_on_guest
    )
    trade_guest_and_voice(files)
    edit(files, SPOKE_3_FILE, "  20: {", "  30: {")
    edit(files, SPOKE_FILE, "name: corp", "name: office")
    return fake, state, files


async def three_edges_renumber(root: Path) -> Start:
    fake, state, files = await applied(
        root, three_edges, one_takes_corp_over, fixed_on_guest
    )
    renumber(files, corp=10, guest=21)
    edit(files, SPOKE_3_FILE, "  20: {", "  21: {")
    return fake, state, files


def freed(local: str, *, had_one: bool) -> Change:
    async def change(root: Path) -> Start:
        fake, state, files = await with_lab_on_no_port(root)
        if had_one:
            assert (await run(fake, stated(files, add=CAMS), state)).ok
        edit(files, SPOKE_FILE, NEW_VLAN.format("lab"), "")
        if had_one:
            edit(files, SPOKE_2_FILE, "40: {name: cams", local)
        else:
            append(files, CAMS.replace("40: {name: cams", local))
        return fake, state, files

    return change


async def removed_as_the_edge_with_a_port_on_it_is_deleted(root: Path) -> Start:
    fake, state, files = await with_lab_on_no_port(root)
    add_spoke_3(files)
    edit(files, SPOKE_3_FILE, "  GE1: {}\n", "")
    port = own_port("{mode: access, vlan: 50}")
    append(files, port, to=PurePosixPath(SPOKE_3_FILE))
    assert (await run(fake, load(files), state)).ok
    drop(files, SPOKE_3_FILE)
    edit(files, SPOKE_FILE, NEW_VLAN.format("lab"), "")
    retired = "retire:\n  edges: [ut1-spoke-3]\n"
    append(files, retired, to=PurePosixPath("target.yaml"))
    return fake, state, files


async def changed_as_the_edge_with_a_port_on_it_is_deleted(root: Path) -> Start:
    fake, state, files = await removed_as_the_edge_with_a_port_on_it_is_deleted(root)
    edit(files, SPOKE_FILE, "lease: 4h", "lease: 12h")
    return fake, state, files


async def renamed_as_the_edge_with_a_port_on_it_is_deleted(root: Path) -> Start:
    fake, state, files = await changed_as_the_edge_with_a_port_on_it_is_deleted(root)
    _ = spoke_renamed(files)
    return fake, state, files


def port_moved(port: str) -> Change:
    async def change(root: Path) -> Start:
        fake, state, files = await applied(root)
        edit(files, SPOKE_FILE, ON_CORP, ON_VOICE)
        take_over(files, port)
        return fake, state, files

    return change


async def port_joined_to_a_lag(root: Path) -> Start:
    fake, state, files = await applied(root)
    edit(files, SPOKE_FILE, ON_CORP, ON_VOICE)
    edit(files, SPOKE_2_FILE, "  GE1: {}\n  GE2: {}\n  GE3: {}\n", "  GE2: {}\n")
    lag = "{mode: wan, addressing: dhcp, advertise: false, members: [GE1, GE3]}"
    append(files, f"lags:\n  LAG1: {lag}\n")
    return fake, state, files


CHANGES: Final[dict[str, Change]] = {
    "made shared": shared,
    "made per edge": made_per_edge,
    "made per edge and taken over": taken_over_as_made_per_edge,
    "shared and per edge trade": traded,
    "replaced by a shared one with another ID": replaced_by_a_shared_one,
    "renamed under a take-over": renamed_under_a_take_over,
    "another ID": renumbered,
    "trade on three edges": three_edges_trade,
    "another ID on three edges": three_edges_renumber,
    "new local VLAN, freed name": freed("40: {name: lab", had_one=False),
    "new local VLAN, freed ID": freed("50: {name: other", had_one=False),
    "new local VLAN, freed name and ID": freed("50: {name: lab", had_one=False),
    "local VLAN gets the freed name": freed("40: {name: lab", had_one=True),
    "local VLAN gets the freed ID": freed("50: {name: cams", had_one=True),
    "local VLAN gets the freed name and ID": freed("50: {name: lab", had_one=True),
    "removed, edge with a port on it deleted": (
        removed_as_the_edge_with_a_port_on_it_is_deleted
    ),
    "removed beside another change, edge with a port on it deleted": (
        changed_as_the_edge_with_a_port_on_it_is_deleted
    ),
    "removed from a renamed profile, edge with a port on it deleted": (
        renamed_as_the_edge_with_a_port_on_it_is_deleted
    ),
    "port moved, edge keeps it": port_moved(CORP),
    "port moved, edge disables it": port_moved("{mode: disabled}"),
    "port moved, edge joins it to a LAG": port_joined_to_a_lag,
}


@pytest.mark.parametrize("change", CHANGES.values(), ids=CHANGES.keys())
async def test_a_vlan_change_stopped_after_any_write_is_finished_by_the_next_run(
    tmp_path: Path, change: Change
) -> None:
    fake, state, files = await change(tmp_path)
    await finished_after_each_stop((fake, state), files)


FIXED_IP_NOT_READ: Final = pytest.mark.xfail(
    reason=(
        "a fixed IP on a VLAN that became shared is not read, so the next run does not"
        " remove it"
    ),
    raises=AssertionError,
    strict=True,
)


@pytest.mark.parametrize(
    "stop",
    [
        pytest.param("stopped after step 1", marks=FIXED_IP_NOT_READ),
        pytest.param("stopped after step 2", marks=FIXED_IP_NOT_READ),
        pytest.param("answer lost to write 1", marks=FIXED_IP_NOT_READ),
        "answer lost to write 2",
    ],
)
async def test_a_vlan_made_shared_as_its_fixed_ip_is_removed_is_finished(
    tmp_path: Path, stop: str
) -> None:
    fake, state, files = await shared_with_fixed_ip_removed(tmp_path)
    await finished_after_each_stop((fake, state), files, only=stop)
