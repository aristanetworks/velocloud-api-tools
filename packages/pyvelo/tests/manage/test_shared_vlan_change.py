from collections.abc import Callable
from pathlib import Path
from typing import Final

import pytest
from execute_helpers import (
    configuration_named,
    converged,
    edge_configuration,
    run,
    u1_applied,
    writes,
)
from fake_vco import UPDATE, FakeVco, held
from fake_vco_behaviours import Row
from pyvelo.manage.run_report import render_report
from schedule_edits import (
    SPOKE_EDGE_FILES,
    SPOKE_FILE,
    add_spoke_b,
    move_spoke_1,
    remove_guest_addresses,
)
from schedule_helpers import SPOKE, SPOKE_1, SPOKE_2, copy_hub_and_spokes, edit, load
from vlan_override_helpers import spoke_2_networks, spoke_2_vlan

PER_EDGE: Final = (
    "{mode: per_edge}\n    advertise: true\n    dhcp: {mode: server, lease: 4h}"
)
SHARED: Final = PER_EDGE.replace("per_edge", "shared, address: 172.16.20.1/24")
SPOKE_B_FILE: Final = "profiles/ut1-spoke-b.yaml"
SPOKE_2_FILE: Final = SPOKE_EDGE_FILES[1]
FIXED_ROW: Final = {
    "macAddress": "00:00:5e:00:53:01",
    "lanIp": "10.2.20.9",
    "description": "",
}
KEYS: Final = ("cidrIp", "bindEdgeAddress", "fixedIp")


def fixed(address: str) -> str:
    return f"fixed: [{{mac: '00:00:5e:00:53:01', address: {address}}}]"


def give_fixed_ip(files: Path, vlan: str, octet: int) -> None:
    old = f"  {vlan}: {{address: 10.2.{octet}.1/24"
    edit(files, SPOKE_2_FILE, old, f"{old}, {fixed(f'10.2.{octet}.9')}")


def share_guest(files: Path) -> None:
    edit(files, SPOKE_FILE, PER_EDGE, SHARED)


def take_over_guest(files: Path) -> None:
    with (files / SPOKE_2_FILE).open("a") as file:
        _ = file.write(
            "overrides:\n  vlans:\n"
            "    guest: {address: 10.2.20.1/24, advertise: true}\n"
        )


def swap_guest_and_voice(files: Path) -> None:
    edit(files, SPOKE_FILE, "vlan_id: 20\n", "vlan_id: 31\n")
    edit(files, SPOKE_FILE, "vlan_id: 30\n", "vlan_id: 20\n")
    edit(files, SPOKE_FILE, "vlan_id: 31\n", "vlan_id: 30\n")


def share_guest_in_the_ui(fake: FakeVco, state: Path) -> None:
    profile = held(fake, configuration_named(fake, SPOKE.name))["data"]
    shared = {"cidrIp": "172.16.20.1", "cidrPrefix": 24, "netmask": "255.255.255.0"}
    (row,) = (r for r in profile["lan"]["networks"] if r["vlanId"] == 20)
    row.update(shared, bindEdgeAddress=True)
    for edge in (SPOKE_1, SPOKE_2):
        lan = held(fake, edge_configuration(fake, state, edge))["data"]["lan"]
        (row,) = (r for r in lan["networks"] if r["vlanId"] == 20)
        row.update(shared)


def shown(row: Row) -> list[object]:
    return [row.get(key) for key in KEYS]


async def applied(root: Path, *fixed_on: tuple[str, int]) -> tuple[FakeVco, Path, Path]:
    fake, state = await u1_applied(root)
    files = copy_hub_and_spokes(root)
    for vlan, octet in fixed_on:
        give_fixed_ip(files, vlan, octet)
    assert (await run(fake, load(files), state)).ok
    return fake, state, files


@pytest.mark.parametrize("with_fixed", [False, True])
async def test_a_per_edge_vlan_is_made_shared_in_one_run(
    tmp_path: Path, *, with_fixed: bool
) -> None:
    fake, state, files = await applied(
        tmp_path, *([("guest", 20)] if with_fixed else [])
    )
    if with_fixed:
        edit(files, SPOKE_2_FILE, f", {fixed('10.2.20.9')}", "")
    remove_guest_addresses(files, *SPOKE_EDGE_FILES)
    share_guest(files)
    since = len(fake.calls)
    report = await run(fake, load(files), state)
    assert report.ok, render_report(report)
    assert writes(fake, since) == [UPDATE] * (2 if with_fixed else 1)
    assert shown(spoke_2_vlan(fake, state, 20)) == ["172.16.20.1", with_fixed, []]
    assert await converged(fake, load(files), state)


async def test_a_per_edge_and_a_shared_vlan_swap_ids_in_one_run(tmp_path: Path) -> None:
    fake, state, files = await applied(tmp_path, ("guest", 20))
    swap_guest_and_voice(files)
    report = await run(fake, load(files), state)
    assert report.ok, render_report(report)
    assert {r["name"]: shown(r) for r in spoke_2_networks(fake, state)} == {
        "corp": ["10.2.10.1", False, []],
        "voice": ["172.16.30.1", True, []],
        "guest": ["10.2.20.1", False, [FIXED_ROW]],
    }
    assert await converged(fake, load(files), state)


@pytest.mark.parametrize("change", ["share", "swap"])
@pytest.mark.parametrize("limit", [1, 2])
async def test_a_run_that_stopped_during_the_change_is_finished_by_the_next(
    tmp_path: Path, change: str, limit: int
) -> None:
    fake, state, files = await applied(tmp_path, ("guest", 20))
    if change == "share":
        edit(files, SPOKE_2_FILE, f", {fixed('10.2.20.9')}", "")
        remove_guest_addresses(files, *SPOKE_EDGE_FILES)
        share_guest(files)
    else:
        swap_guest_and_voice(files)
    assert not (await run(fake, load(files), state, limit=limit)).ok
    report = await run(fake, load(files), state)
    assert report.ok, render_report(report)
    assert await converged(fake, load(files), state)
    edit(files, SPOKE_2_FILE, "10.2.10.1/24", "10.2.11.1/24")
    assert (await run(fake, load(files), state)).ok
    row = spoke_2_vlan(fake, state, 20)
    assert shown(row) == [f"172.16.{20 if change == 'share' else 30}.1", True, []]


async def test_a_shared_vlan_is_made_per_edge_in_one_run(tmp_path: Path) -> None:
    fake, state, files = await applied(tmp_path)
    before = {
        name: (files / name).read_text() for name in (SPOKE_FILE, *SPOKE_EDGE_FILES)
    }
    remove_guest_addresses(files, *SPOKE_EDGE_FILES)
    share_guest(files)
    assert (await run(fake, load(files), state)).ok
    for name, text in before.items():
        _ = (files / name).write_text(text)
    report = await run(fake, load(files), state)
    assert report.ok, render_report(report)
    assert shown(spoke_2_vlan(fake, state, 20)) == ["10.2.20.1", False, []]
    assert await converged(fake, load(files), state)


async def test_a_shared_vlan_is_taken_over_in_the_run_that_makes_it_per_edge(
    tmp_path: Path,
) -> None:
    fake, state, files = await applied(tmp_path)
    remove_guest_addresses(files, *SPOKE_EDGE_FILES)
    share_guest(files)
    assert (await run(fake, load(files), state)).ok
    edit(files, SPOKE_FILE, SHARED, PER_EDGE)
    row = "  guest: {address: 10.1.20.1/24}\n"
    edit(files, SPOKE_EDGE_FILES[0], "vlans:\n", f"vlans:\n{row}")
    take_over_guest(files)
    report = await run(fake, load(files), state)
    assert report.ok, render_report(report)
    row_after = spoke_2_vlan(fake, state, 20)
    assert (row_after["cidrIp"], row_after["override"]) == ("10.2.20.1", True)
    assert await converged(fake, load(files), state)


async def test_an_edge_of_a_vlan_made_shared_elsewhere_is_read_and_written(
    tmp_path: Path,
) -> None:
    fake, state, files = await applied(tmp_path, ("guest", 20))
    share_guest_in_the_ui(fake, state)
    edit(files, SPOKE_2_FILE, f", {fixed('10.2.20.9')}", "")
    remove_guest_addresses(files, *SPOKE_EDGE_FILES)
    share_guest(files)
    since = len(fake.calls)
    report = await run(fake, load(files), state)
    assert report.ok, render_report(report)
    assert shown(spoke_2_vlan(fake, state, 20))[0] == "172.16.20.1"
    edit(files, SPOKE_2_FILE, "10.2.10.1/24", "10.2.11.1/24")
    assert (await run(fake, load(files), state)).ok
    assert shown(spoke_2_vlan(fake, state, 20)) == ["172.16.20.1", True, []]
    assert writes(fake, since) == [UPDATE]


CANNOT: Final = (
    "refused: profiles/ut1-spoke.yaml:vlans.guest.addressing: VLAN guest cannot be"
)


async def refused(fake: FakeVco, files: Path, state: Path) -> str | None:
    since = len(fake.calls)
    report = await run(fake, load(files), state)
    assert writes(fake, since) == []
    return report.refused


def share_as(files: Path, address: str) -> None:
    remove_guest_addresses(files, *SPOKE_EDGE_FILES)
    edit(files, SPOKE_FILE, PER_EDGE, SHARED.replace("172.16.20.1/24", address))


def store_fixed_ip(fake: FakeVco, state: Path) -> None:
    spoke_2_vlan(fake, state, 20)["fixedIp"] = [dict(FIXED_ROW)]


async def test_fixed_ips_that_would_stay_in_a_shared_network_refuse_the_run(
    tmp_path: Path,
) -> None:
    fake, state, files = await applied(tmp_path, ("guest", 20))
    edit(files, SPOKE_2_FILE, f", {fixed('10.2.20.9')}", "")
    share_as(files, "10.2.20.1/24")
    assert await refused(fake, files, state) == (
        f"{CANNOT} shared in 10.2.20.0/24 while edge ut1-spoke-2 has fixed IPs there:"
        " 10.2.20.9; remove them in a run before"
    )


async def test_a_shared_vlan_does_not_move_onto_an_edges_old_fixed_ips(
    tmp_path: Path,
) -> None:
    fake, state, files = await applied(tmp_path)
    share_as(files, "172.16.20.1/24")
    assert (await run(fake, load(files), state)).ok
    store_fixed_ip(fake, state)
    edit(files, SPOKE_FILE, "172.16.20.1/24", "10.2.20.1/24")
    assert (await refused(fake, files, state) or "").startswith(
        f"{CANNOT} shared in 10.2.20.0/24 while edge ut1-spoke-2 has fixed IPs there"
    )


@pytest.mark.parametrize("change", [share_guest, swap_guest_and_voice])
async def test_fixed_ips_that_the_files_cannot_show_are_not_removed_unseen(
    tmp_path: Path, change: Callable[[Path], None]
) -> None:
    fake, state, files = await applied(tmp_path)
    edit(files, SPOKE_FILE, "{mode: server, lease: 4h}", "{mode: off}")
    assert (await run(fake, load(files), state)).ok
    store_fixed_ip(fake, state)
    text = (files / SPOKE_FILE).read_text()
    if change is share_guest:
        remove_guest_addresses(files, *SPOKE_EDGE_FILES)
        old = PER_EDGE.replace("{mode: server, lease: 4h}", "{mode: off}")
        new = SHARED.replace("{mode: server, lease: 4h}", "{mode: off}")
        assert old in text
        _ = (files / SPOKE_FILE).write_text(text.replace(old, new))
    else:
        change(files)
    assert (
        "while edge ut1-spoke-2 stores fixed IPs that no file shows, as the VLAN's"
        " DHCP server is off: 10.2.20.9; remove them in the VCO first"
    ) in (await refused(fake, files, state) or "")


async def test_a_shared_network_that_overlaps_an_edges_vlan_refuses_the_run(
    tmp_path: Path,
) -> None:
    fake, state, files = await applied(tmp_path)
    share_as(files, "10.2.10.129/25")
    assert await refused(fake, files, state) == (
        f"{CANNOT} shared in 10.2.10.128/25 while edge ut1-spoke-2 has VLAN corp in"
        " 10.2.10.0/24; use networks that do not overlap"
    )


async def test_an_edge_moved_to_a_shared_vlan_does_not_keep_fixed_ips_in_it(
    tmp_path: Path,
) -> None:
    fake, state, files = await applied(tmp_path)
    old = "  guest: {address: 10.1.20.1/24"
    edit(files, SPOKE_EDGE_FILES[0], old, f"{old}, {fixed('10.1.20.9')}")
    add_spoke_b(files)
    edit(files, SPOKE_B_FILE, PER_EDGE, SHARED.replace("172.16.20", "10.1.20"))
    assert (await run(fake, load(files), state)).ok
    move_spoke_1(files)
    edit(files, SPOKE_EDGE_FILES[0], f"{old}, {fixed('10.1.20.9')}}}\n", "")
    assert (
        "VLAN guest cannot be shared in 10.1.20.0/24 while edge ut1-spoke-1 has fixed"
        " IPs there: 10.1.20.9; remove them in a run before"
    ) in (await refused(fake, files, state) or "")


async def test_an_edge_whose_vlan_was_shared_for_a_while_is_read_and_written(
    tmp_path: Path,
) -> None:
    fake, state, files = await applied(tmp_path)
    store_fixed_ip(fake, state)
    row = spoke_2_vlan(fake, state, 20)
    row.update({"cidrIp": "172.16.20.1", "cidrPrefix": 24})
    edit(files, SPOKE_2_FILE, "10.2.20.1/24", "172.16.20.1/24")
    assert (await run(fake, load(files), state)).ok
    edit(files, SPOKE_2_FILE, "172.16.20.1/24", "10.2.21.1/24")
    report = await run(fake, load(files), state)
    assert report.ok, render_report(report)
    assert shown(spoke_2_vlan(fake, state, 20)) == ["10.2.21.1", False, []]


async def test_a_take_over_of_a_vlan_made_shared_refuses_the_run(
    tmp_path: Path,
) -> None:
    fake, state, files = await applied(tmp_path)
    edit(files, SPOKE_2_FILE, "  guest: {address: 10.2.20.1/24}\n", "")
    take_over_guest(files)
    assert (await run(fake, load(files), state)).ok
    text = (files / SPOKE_2_FILE).read_text()
    _ = (files / SPOKE_2_FILE).write_text(text[: text.index("overrides:")])
    remove_guest_addresses(files, SPOKE_EDGE_FILES[0])
    share_guest(files)
    assert await refused(fake, files, state) == (
        f"{CANNOT} shared in 172.16.20.0/24 while edge ut1-spoke-2 takes it over; give"
        " it back on the edge in a run before"
    )
