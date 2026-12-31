from collections.abc import Callable
from pathlib import Path
from typing import Final

import pytest
from execute_helpers import converged, run, u1_applied, writes
from fake_vco import FakeVco
from pyvelo.manage.run_report import render_report
from schedule_edits import (
    SPOKE_EDGE_FILES,
    SPOKE_FILE,
    add_spoke_b,
    remove_guest_addresses,
    trade_vlans,
)
from schedule_helpers import copy_hub_and_spokes, edit, load
from vlan_override_helpers import append, edge_device_settings, spoke_2_vlan

SPOKE_2_FILE: Final = SPOKE_EDGE_FILES[1]
SERVES: Final = "dhcp: {mode: server, lease: 4h}"
OFF: Final = "dhcp: {mode: off}"
RELAYS: Final = "dhcp: {mode: relay, servers: [10.9.9.9]}"
ADDRESS: Final = "  20: {address: 10.2.20.1/24"
OWN: Final = "address: 10.2.20.1/24, advertise: true"
FIXED: Final = ", fixed: [{mac: '00:00:5e:00:53:01', address: 10.2.20.9}]"
ROWS: Final = [
    {"macAddress": "00:00:5e:00:53:01", "lanIp": "10.2.20.9", "description": "x"}
]


def profile(old: str, new: str) -> Callable[[Path], None]:
    return lambda files: edit(files, SPOKE_FILE, old, new)


def edge(old: str, new: str) -> Callable[[Path], None]:
    return lambda files: edit(files, SPOKE_2_FILE, old, new)


def take_over(dhcp: str) -> Callable[[Path], None]:
    text = f"overrides:\n  vlans:\n    20: {{{OWN}, {dhcp}}}\n"

    def change(files: Path) -> None:
        edit(files, SPOKE_2_FILE, f"{ADDRESS}}}\n", "")
        append(files, text)

    return change


def local(dhcp: str) -> Callable[[Path], None]:
    row = f"{{name: cams, {OWN.replace('.20.', '.60.')}, {dhcp}}}"
    return lambda files: append(files, f"local_vlans:\n  60: {row}\n")


def give_back(files: Path) -> None:
    text = (files / SPOKE_2_FILE).read_text()
    text = text[: text.index("overrides:")]
    _ = (files / SPOKE_2_FILE).write_text(
        text.replace("vlans:\n", f"vlans:\n{ADDRESS}}}\n")
    )


async def stored_while_off(
    root: Path, setup: Callable[[Path], None], vlan: int = 20
) -> tuple[FakeVco, Path, Path]:
    fake, state = await u1_applied(root)
    files = copy_hub_and_spokes(root)
    setup(files)
    report = await run(fake, load(files), state)
    assert report.ok, render_report(report)
    spoke_2_vlan(fake, state, vlan)["fixedIp"] = [dict(ROWS[0])]
    return fake, state, files


async def outcome(fake: FakeVco, files: Path, state: Path) -> tuple[str | None, int]:
    since = len(fake.calls)
    report = await run(fake, load(files), state)
    assert report.ok or report.refused, render_report(report)
    return report.refused, len(writes(fake, since))


MAC: Final = "00:00:5e:00:53:01"
LABELS: Final = {"20": "VLAN 20 (guest)", "60": "VLAN 60 (cams)"}
LINE: Final = f"fixed: [{{mac: '{MAC}', address: 10.2.20.9, description: x}}]"
STATE: Final = (
    "remove them in the VCO first, or keep them with this line in the VLAN's entry"
    f" here: {LINE}"
)
REMOVE: Final = "remove them in the VCO first"


def lost(at: str, what: str = f"10.2.20.9 ({MAC})", advice: str = STATE) -> str:
    vlan = LABELS[at.rpartition(".")[2]]
    return (
        f"refused: edges/ut1-spoke-2.yaml:{at}.fixed: the VCO stores fixed IPs of"
        f" {vlan} on this edge that no file shows, and with its DHCP server on the run"
        f" would remove them: {what}; {advice}"
    )


@pytest.mark.parametrize(
    ("setup", "change", "at", "advice"),
    [
        (
            profile(SERVES, OFF),
            profile(OFF, SERVES),
            "vlans.20",
            STATE,
        ),
        (
            profile(SERVES, RELAYS),
            profile(RELAYS, SERVES),
            "vlans.20",
            STATE,
        ),
        (
            profile(SERVES, OFF),
            lambda files: trade_vlans(files, 10, 20, SPOKE_FILE, *SPOKE_EDGE_FILES),
            "vlans.20",
            REMOVE,
        ),
        (
            take_over(OFF),
            edge(OFF, SERVES),
            "overrides.vlans.20",
            STATE,
        ),
        (take_over(OFF), give_back, "vlans.20", STATE),
        (
            profile(SERVES, OFF),
            take_over(SERVES),
            "overrides.vlans.20",
            STATE,
        ),
        (local(OFF), edge(OFF, SERVES), "local_vlans.60", REMOVE),
    ],
    ids=[
        "profile",
        "profile relay",
        "traded settings",
        "take-over",
        "given back",
        "taken over",
        "local",
    ],
)
async def test_turning_dhcp_on_does_not_remove_fixed_ips_that_no_file_shows(
    tmp_path: Path,
    setup: Callable[[Path], None],
    change: Callable[[Path], None],
    at: str,
    advice: str,
) -> None:
    fake, state, files = await stored_while_off(
        tmp_path, setup, int(at.rpartition(".")[2])
    )
    change(files)
    assert await outcome(fake, files, state) == (lost(at, advice=advice), 0)


async def test_an_edge_moved_to_a_profile_with_dhcp_on_does_not_lose_fixed_ips(
    tmp_path: Path,
) -> None:
    fake, state, files = await stored_while_off(tmp_path, profile(SERVES, OFF))
    add_spoke_b(files)
    edit(files, "profiles/ut1-spoke-b.yaml", OFF, SERVES)
    edit(files, SPOKE_2_FILE, "profile: ut1-spoke\n", "profile: ut1-spoke-b\n")
    assert await outcome(fake, files, state) == (
        lost("vlans.20"),
        0,
    )


async def test_a_fixed_ip_that_cannot_be_read_is_not_removed_either(
    tmp_path: Path,
) -> None:
    fake, state, files = await stored_while_off(tmp_path, profile(SERVES, OFF))
    spoke_2_vlan(fake, state, 20)["fixedIp"][0]["hostname"] = "printer"
    edit(files, SPOKE_FILE, OFF, SERVES)
    unread = "edge row fixedIp[0]: has key hostname"
    assert (await outcome(fake, files, state))[0] == lost("vlans.20", unread, REMOVE)


async def test_fixed_ips_stated_in_the_run_that_turns_dhcp_on_are_kept(
    tmp_path: Path,
) -> None:
    fake, state, files = await stored_while_off(tmp_path, profile(SERVES, OFF))
    edit(files, SPOKE_FILE, OFF, SERVES)
    edit(files, SPOKE_2_FILE, ADDRESS, f"{ADDRESS}{FIXED}")
    assert (await outcome(fake, files, state))[0] is None
    (row,) = spoke_2_vlan(fake, state, 20)["fixedIp"]
    assert row["lanIp"] == "10.2.20.9"
    assert await converged(fake, load(files), state)


@pytest.mark.parametrize(
    "change",
    [profile(OFF, RELAYS), profile("name: guest", "name: visitors")],
    ids=["relay", "name"],
)
async def test_fixed_ips_stay_stored_while_the_dhcp_server_stays_off(
    tmp_path: Path, change: Callable[[Path], None]
) -> None:
    fake, state, files = await stored_while_off(tmp_path, profile(SERVES, OFF))
    change(files)
    edit(files, SPOKE_2_FILE, "10.2.10.1/24", "10.2.11.1/24")
    assert (await outcome(fake, files, state))[0] is None
    assert spoke_2_vlan(fake, state, 20)["fixedIp"] == ROWS


async def test_removing_a_local_vlan_removes_its_fixed_ips(tmp_path: Path) -> None:
    fake, state, files = await stored_while_off(tmp_path, local(OFF), 60)
    text = (files / SPOKE_2_FILE).read_text()
    _ = (files / SPOKE_2_FILE).write_text(text[: text.index("local_vlans:")])
    assert (await outcome(fake, files, state))[0] is None


async def test_an_edge_that_the_run_does_not_write_does_not_refuse_it(
    tmp_path: Path,
) -> None:
    fake, state, files = await stored_while_off(tmp_path, profile(SERVES, OFF))
    settings = edge_device_settings(fake, state)
    settings["lan"]["networks"].append({"vlanId": 77})
    edit(files, SPOKE_FILE, OFF, SERVES)
    assert (await outcome(fake, files, state))[0] is None
    assert spoke_2_vlan(fake, state, 20)["fixedIp"] == ROWS


async def test_a_take_over_that_the_run_leaves_as_stored_does_not_refuse_it(
    tmp_path: Path,
) -> None:
    def off_everywhere(files: Path) -> None:
        profile(SERVES, OFF)(files)
        take_over(OFF)(files)

    fake, state, files = await stored_while_off(tmp_path, off_everywhere)
    spoke_2_vlan(fake, state, 20)["unknown"] = True
    edit(files, SPOKE_FILE, OFF, SERVES)
    assert (await outcome(fake, files, state))[0] is None
    assert spoke_2_vlan(fake, state, 20)["fixedIp"] == ROWS


@pytest.mark.parametrize("dhcp", [OFF, RELAYS], ids=["off", "relay"])
async def test_a_take_over_with_dhcp_off_keeps_fixed_ips_as_the_profile_turns_it_on(
    tmp_path: Path, dhcp: str
) -> None:
    fake, state, files = await stored_while_off(tmp_path, profile(SERVES, OFF))
    edit(files, SPOKE_FILE, OFF, SERVES)
    take_over(dhcp)(files)
    assert (await outcome(fake, files, state))[0] is None
    assert spoke_2_vlan(fake, state, 20)["fixedIp"] == ROWS
    assert await converged(fake, load(files), state)


async def test_giving_back_an_unreadable_take_over_does_not_remove_fixed_ips(
    tmp_path: Path,
) -> None:
    fake, state, files = await stored_while_off(tmp_path, take_over(OFF))
    spoke_2_vlan(fake, state, 20)["unknown"] = True
    give_back(files)
    assert await outcome(fake, files, state) == (
        lost("vlans.20"),
        0,
    )


async def test_a_fixed_ip_stated_for_another_device_does_not_hide_the_stored_one(
    tmp_path: Path,
) -> None:
    fake, state, files = await stored_while_off(tmp_path, profile(SERVES, OFF))
    edit(files, SPOKE_FILE, OFF, SERVES)
    other = FIXED.replace("53:01", "53:02")
    edit(files, SPOKE_2_FILE, ADDRESS, f"{ADDRESS}{other}")
    assert (await outcome(fake, files, state))[0] == lost("vlans.20", advice=REMOVE)


@pytest.mark.parametrize("dhcp", [OFF, SERVES], ids=["off", "server"])
async def test_a_shared_vlan_given_another_network_does_not_lose_fixed_ips(
    tmp_path: Path, dhcp: str
) -> None:
    def shared_and_off(files: Path) -> None:
        edit(files, SPOKE_FILE, SERVES, OFF)
        edit(
            files,
            SPOKE_FILE,
            f"{{mode: per_edge}}\n    advertise: true\n    {OFF}",
            f"{{mode: shared, address: 10.2.20.1/24}}\n    advertise: true\n    {OFF}",
        )
        remove_guest_addresses(files, *SPOKE_EDGE_FILES)

    fake, state, files = await stored_while_off(tmp_path, shared_and_off)
    edit(files, SPOKE_FILE, "address: 10.2.20.1/24", "address: 172.16.20.1/24")
    edit(files, SPOKE_FILE, OFF, dhcp)
    refused, sent = await outcome(fake, files, state)
    assert "while edge ut1-spoke-2 stores fixed IPs that no file shows" in (
        refused or ""
    )
    assert sent == 0


@pytest.mark.parametrize("description", ["x", "", "it's: #1, [new]\tdesk\n2"])
@pytest.mark.parametrize(
    "beside", ["", "{mac: '00:00:5e:00:53:07', address: 10.2.20.7}"]
)
async def test_the_line_in_the_message_keeps_every_fixed_ip(
    tmp_path: Path, description: str, beside: str
) -> None:
    fake, state, files = await stored_while_off(tmp_path, profile(SERVES, OFF))
    spoke_2_vlan(fake, state, 20)["fixedIp"][0]["description"] = description
    edit(files, SPOKE_FILE, OFF, SERVES)
    mine = f", fixed: [{beside}]" if beside else ""
    edit(files, SPOKE_2_FILE, ADDRESS, f"{ADDRESS}{mine}")
    refused, _ = await outcome(fake, files, state)
    line = (refused or "").partition(" here: ")[2]
    edit(files, SPOKE_2_FILE, f"{ADDRESS}{mine}", f"{ADDRESS}, {line}")
    assert (await outcome(fake, files, state))[0] is None
    rows = spoke_2_vlan(fake, state, 20)["fixedIp"]
    assert rows[-1] == ROWS[0] | {"description": description}
    assert len(rows) == (2 if beside else 1)
    assert await converged(fake, load(files), state)
