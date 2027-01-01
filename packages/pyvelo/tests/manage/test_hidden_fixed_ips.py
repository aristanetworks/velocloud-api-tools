from collections.abc import Callable
from pathlib import Path, PurePosixPath
from typing import Final

import pytest
from execute_helpers import (
    converged,
    device_settings_row,
    edge_configuration,
    edge_configuration_named,
    provision_spoke,
    run,
    u1_applied,
    writes,
)
from fake_vco import FakeVco
from pyvelo.core.json import Json
from pyvelo.manage.plan_run import Planned, plan_unwritten
from pyvelo.manage.run_plan import Shown, show_run_plan
from pyvelo.manage.run_report import render_report
from pyvelo.manage.state_files import opened_store
from schedule_edits import (
    GUEST_VLAN,
    SPOKE_EDGE_FILES,
    SPOKE_FILE,
    add_spoke_b,
    remove_guest_addresses,
    renumber,
    trade_vlans,
)
from schedule_helpers import SPOKE_2, copy_hub_and_spokes, edit, load
from vlan_override_helpers import (
    append,
    edge_device_settings,
    spoke_2_vlan,
)
from vlan_override_helpers import take_over as take_port_over

SPOKE_2_FILE: Final = SPOKE_EDGE_FILES[1]
SERVES: Final = "dhcp: {mode: server, lease: 4h}"
OFF: Final = "dhcp: {mode: off}"
CORP_SERVES: Final = "dhcp: {mode: server, lease: 24h}"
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
LABELS: Final = {
    "20": "VLAN 20 (guest)",
    "30": "VLAN 30 (voice)",
    "60": "VLAN 60 (cams)",
}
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


async def test_a_stranded_fixed_ip_refuses_a_run_that_drops_those_of_a_shared_vlan(
    tmp_path: Path,
) -> None:
    fake, state, files = await stranded(tmp_path)
    spoke_2_vlan(fake, state, 30)["fixedIp"] = [
        {"macAddress": "00:00:5e:00:53:02", "lanIp": "10.9.9.9", "description": ""}
    ]
    move_voice(files)
    refused, sent = await outcome(fake, files, state)
    assert refused is not None
    assert "outside 10.2.20.0/24: 10.8.8.8" in refused
    assert sent == 0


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


def moved_to(
    network: str, *also: Callable[[Path], None], vlan: int = 20
) -> Callable[[Path], None]:
    def change(files: Path) -> None:
        for one in also:
            one(files)
        text = (files / SPOKE_2_FILE).read_text()
        found = text.replace(f"10.2.{vlan}.1/24", network)
        assert found != text
        _ = (files / SPOKE_2_FILE).write_text(found)

    return change


@pytest.mark.parametrize(
    ("setup", "change", "at", "network"),
    [
        (profile(SERVES, OFF), moved_to("10.2.99.1/24"), "vlans.20", "10.2.99.0/24"),
        (
            profile(SERVES, RELAYS),
            moved_to("10.2.20.129/25"),
            "vlans.20",
            "10.2.20.128/25",
        ),
        (
            take_over(OFF),
            moved_to("10.2.99.1/24"),
            "overrides.vlans.20",
            "10.2.99.0/24",
        ),
        (
            local(OFF),
            moved_to("10.2.99.1/24", vlan=60),
            "local_vlans.60",
            "10.2.99.0/24",
        ),
        (
            profile(SERVES, OFF),
            moved_to("10.2.99.1/24", take_over(OFF), profile(OFF, SERVES)),
            "overrides.vlans.20",
            "10.2.99.0/24",
        ),
        (
            take_over(OFF),
            moved_to("10.2.99.1/24", give_back, profile(SERVES, OFF)),
            "vlans.20",
            "10.2.99.0/24",
        ),
    ],
    ids=["inherited", "smaller", "take-over", "local", "taken over", "given back"],
)
async def test_a_network_without_the_hidden_fixed_ips_refuses_the_run(
    tmp_path: Path,
    setup: Callable[[Path], None],
    change: Callable[[Path], None],
    at: str,
    network: str,
) -> None:
    fake, state, files = await stored_while_off(
        tmp_path, setup, int(at.rpartition(".")[2])
    )
    if at.startswith("local"):
        spoke_2_vlan(fake, state, 60)["fixedIp"][0]["lanIp"] = "10.2.60.9"
    ip = "10.2.60.9" if at.startswith("local") else "10.2.20.9"
    change(files)
    assert await outcome(fake, files, state) == (
        outside(at, network, f"{ip} ({MAC})"),
        0,
    )


def outside(at: str, network: str, what: str = f"10.2.20.9 ({MAC})") -> str:
    vlan = LABELS[at.rpartition(".")[2]]
    return (
        f"refused: edges/ut1-spoke-2.yaml:{at}.address: the VCO stores fixed IPs of"
        f" {vlan} on this edge that no file shows, and refuses the edge's settings"
        f" while they are outside {network}: {what}; remove them in the VCO first"
    )


async def test_vlans_that_trade_ids_with_dhcp_off_do_not_strand_fixed_ips(
    tmp_path: Path,
) -> None:
    def all_off(files: Path) -> None:
        profile(SERVES, OFF)(files)
        edit(files, SPOKE_FILE, f"{CORP_SERVES}\n  20:", f"{OFF}\n  20:")

    fake, state, files = await stored_while_off(tmp_path, all_off)
    trade_vlans(files, 10, 20, SPOKE_FILE, *SPOKE_EDGE_FILES)
    assert await outcome(fake, files, state) == (outside("vlans.20", "10.2.10.0/24"), 0)


async def test_a_fixed_ip_that_cannot_be_read_is_outside_a_network_too(
    tmp_path: Path,
) -> None:
    fake, state, files = await stored_while_off(tmp_path, profile(SERVES, OFF))
    spoke_2_vlan(fake, state, 20)["fixedIp"][0]["hostname"] = "printer"
    moved_to("10.2.99.1/24")(files)
    assert await outcome(fake, files, state) == (outside("vlans.20", "10.2.99.0/24"), 0)


async def test_turning_dhcp_off_and_moving_the_network_names_the_fixed_ips(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    files = copy_hub_and_spokes(tmp_path)
    edit(files, SPOKE_2_FILE, ADDRESS, f"{ADDRESS}{FIXED}")
    assert (await run(fake, load(files), state)).ok
    edit(files, SPOKE_2_FILE, FIXED, "")
    moved_to("10.2.99.1/24", profile(SERVES, OFF))(files)
    refused, sent = await outcome(fake, files, state)
    assert "outside 10.2.99.0/24: 10.2.20.9" in (refused or "")
    assert sent == 0


@pytest.mark.parametrize("address", ["10.2.20.2/24", "10.2.20.1/25", "10.2.0.1/16"])
async def test_a_network_that_keeps_the_hidden_fixed_ips_is_written(
    tmp_path: Path, address: str
) -> None:
    def alone(files: Path) -> None:
        edit(files, SPOKE_2_FILE, "10.2.10.1/24", "10.9.10.1/24")

    fake, state, files = await stored_while_off(tmp_path, profile(SERVES, OFF))
    moved_to(address, alone)(files)
    assert (await outcome(fake, files, state))[0] is None
    assert spoke_2_vlan(fake, state, 20)["fixedIp"] == ROWS


async def test_a_profile_vlan_made_the_edges_own_does_not_lose_fixed_ips(
    tmp_path: Path,
) -> None:
    fake, state, files = await stored_while_off(tmp_path, profile(SERVES, OFF))
    remove_guest_from_the_profile(files)
    append(files, f"local_vlans:\n  20: {{name: guest, {OWN}, {OFF}}}\n")
    refused, sent = await outcome(fake, files, state)
    assert refused == (
        "refused: edges/ut1-spoke-2.yaml:local_vlans.20.fixed: the VCO stores fixed IPs"
        " of VLAN 20 (guest) on this edge that no file shows, and making it the edge's"
        f" own would remove them: 10.2.20.9 ({MAC}); remove them in the VCO first"
    )
    assert sent == 0


def to_spoke_b(files: Path) -> None:
    edit(files, SPOKE_2_FILE, "profile: ut1-spoke\n", "profile: ut1-spoke-b\n")


def guest_off_no_port(files: Path) -> None:
    profile(SERVES, OFF)(files)
    add_spoke_b(files)
    edit(files, SPOKE_FILE, "[10, 20, ", "[10, ")


def guest_off_beside_spoke_b(files: Path) -> None:
    profile(SERVES, OFF)(files)
    add_spoke_b(files)


async def test_a_vlan_taken_off_the_profile_an_edge_leaves_does_not_lose_fixed_ips(
    tmp_path: Path,
) -> None:
    fake, state, files = await stored_while_off(tmp_path, guest_off_beside_spoke_b)
    to_spoke_b(files)
    edit(files, SPOKE_FILE, GUEST_VLAN.replace(SERVES, OFF), "")
    edit(files, SPOKE_FILE, "[10, 20, ", "[10, ")
    remove_guest_addresses(files, SPOKE_EDGE_FILES[0])
    refused, sent = await outcome(fake, files, state)
    assert refused == (
        "refused: edges/ut1-spoke-2.yaml:vlans.20.fixed: the VCO stores fixed IPs of"
        " VLAN 20 (guest) on this edge that no file shows, and taking the VLAN off"
        " profile ut1-spoke before the edge leaves it would remove them:"
        f" 10.2.20.9 ({MAC}); remove them in the VCO first, or move the edge in a run"
        " before"
    )
    assert sent == 0


@pytest.mark.parametrize("is_removed", [False, True], ids=["moves", "removed after"])
async def test_an_edge_that_leaves_its_profile_first_keeps_its_hidden_fixed_ips(
    tmp_path: Path, *, is_removed: bool
) -> None:
    fake, state, files = await stored_while_off(tmp_path, guest_off_no_port)
    to_spoke_b(files)
    if is_removed:
        edit(files, SPOKE_FILE, GUEST_VLAN.replace(SERVES, OFF), "")
        remove_guest_addresses(files, SPOKE_EDGE_FILES[0])
    assert (await outcome(fake, files, state))[0] is None
    assert spoke_2_vlan(fake, state, 20)["fixedIp"] == ROWS


def remove_guest_from_the_profile(files: Path) -> None:
    edit(files, SPOKE_FILE, GUEST_VLAN.replace(SERVES, OFF), "")
    edit(files, SPOKE_FILE, "[10, 20, ", "[10, ")
    remove_guest_addresses(files, *SPOKE_EDGE_FILES)


def renumber_guest(files: Path) -> None:
    renumber(files, corp=10, guest=21)


def guest_off_on_an_own_port(files: Path) -> None:
    edit(files, SPOKE_FILE, SERVES, OFF)
    take_port_over(files, "{mode: access, vlan: 20}")


def renumber_voice(files: Path) -> None:
    edit(files, SPOKE_FILE, "  30:\n", "  31:\n")
    edit(files, SPOKE_FILE, "20, 30]", "20, 31]")


def renumber_cams(files: Path) -> None:
    edit(files, SPOKE_2_FILE, "  60:", "  61:")


def remove_cams(files: Path) -> None:
    text = (files / SPOKE_2_FILE).read_text()
    _ = (files / SPOKE_2_FILE).write_text(text[: text.index("local_vlans:")])


def going(
    vlan: str, what: str = f"10.2.20.9 ({MAC})", which: str = "no file shows"
) -> str:
    return (
        f"Edge ut1-spoke-2: an apply removes {vlan} from the edge, and with it fixed"
        f" IPs that {which}: {what}\n"
    )


@pytest.mark.parametrize(
    ("setup", "change", "vlan"),
    [
        (profile(SERVES, OFF), renumber_guest, 20),
        (profile(SERVES, RELAYS), renumber_guest, 20),
        (profile(SERVES, OFF), remove_guest_from_the_profile, 20),
        (local(OFF), renumber_cams, 60),
        (local(OFF), remove_cams, 60),
        (guest_off_on_an_own_port, renumber_guest, 20),
        (lambda _files: None, renumber_voice, 30),
    ],
    ids=[
        "renumbered",
        "relay",
        "removed",
        "local renumbered",
        "local removed",
        "on an own port",
        "shared renumbered",
    ],
)
async def test_a_plan_names_the_hidden_fixed_ips_that_go_with_their_vlan(
    tmp_path: Path,
    setup: Callable[[Path], None],
    change: Callable[[Path], None],
    vlan: int,
) -> None:
    fake, state, files = await stored_while_off(tmp_path, setup, vlan)
    before = await shown_plan(fake, files, state)
    change(files)
    shown = await shown_plan(fake, files, state)
    assert "no file shows" not in before.text
    assert shown.text.count("no file shows") == 1
    assert going(LABELS[str(vlan)]) in shown.text
    assert shown.status == before.status == 0
    assert (await outcome(fake, files, state))[0] is None
    assert "no file shows" not in (await shown_plan(fake, files, state)).text


UNREAD: Final = "the files may not show"


@pytest.mark.parametrize(
    ("stored", "what"),
    [
        ([{**ROWS[0], "hostname": "printer"}], f"10.2.20.9 ({MAC})"),
        ("none", 'edge row: fixedIp is "none", not a list'),
        ([{"macAddress": MAC}], "edge row fixedIp[0]: lanIp: Field required"),
    ],
    ids=["unknown key", "no list", "no address"],
)
async def test_a_plan_names_going_fixed_ips_that_cannot_be_read(
    tmp_path: Path, stored: Json, what: str
) -> None:
    fake, state, files = await stored_while_off(tmp_path, profile(SERVES, OFF))
    spoke_2_vlan(fake, state, 20)["fixedIp"] = stored
    renumber_guest(files)
    assert going(LABELS["20"], what) in (await shown_plan(fake, files, state)).text


async def test_a_plan_does_not_say_that_no_file_shows_fixed_ips_of_an_unread_edge(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    files = copy_hub_and_spokes(tmp_path)
    edit(files, SPOKE_2_FILE, ADDRESS, f"{ADDRESS}{FIXED}")
    assert (await run(fake, load(files), state)).ok
    settings = edge_device_settings(fake, state)
    settings["lan"]["networks"].append({"vlanId": 77})
    renumber_guest(files)
    text = (await shown_plan(fake, files, state)).text
    assert "no file shows" not in text
    assert going(LABELS["20"], which=UNREAD) in text


def move_corp(files: Path) -> None:
    edit(files, SPOKE_2_FILE, "10.2.10.1/24", "10.2.11.1/24")


def corp_renumbered(files: Path) -> None:
    renumber(files, corp=11, guest=20)


def rename_voice(files: Path) -> None:
    edit(files, SPOKE_FILE, "name: voice", "name: phones")


def turn_corp_off(files: Path) -> None:
    edit(files, SPOKE_FILE, f"{CORP_SERVES}\n  20:", f"{OFF}\n  20:")


def move_voice(files: Path) -> None:
    edit(files, SPOKE_FILE, "172.16.30.1/24", "172.16.31.1/24")


async def stranded(tmp_path: Path) -> tuple[FakeVco, Path, Path]:
    fake, state, files = await stored_while_off(tmp_path, profile(SERVES, OFF))
    spoke_2_vlan(fake, state, 20)["fixedIp"][0]["lanIp"] = "10.8.8.8"
    return fake, state, files


@pytest.mark.parametrize("change", [rename_voice, turn_corp_off, move_voice])
async def test_a_stranded_fixed_ip_does_not_refuse_a_run_that_leaves_the_edge(
    tmp_path: Path, change: Callable[[Path], None]
) -> None:
    fake, state, files = await stranded(tmp_path)
    change(files)
    assert (await outcome(fake, files, state))[0] is None
    assert spoke_2_vlan(fake, state, 20)["fixedIp"][0]["lanIp"] == "10.8.8.8"


@pytest.mark.parametrize("change", [move_corp, corp_renumbered])
async def test_a_stranded_fixed_ip_refuses_a_run_that_writes_the_edge(
    tmp_path: Path, change: Callable[[Path], None]
) -> None:
    fake, state, files = await stranded(tmp_path)
    change(files)
    assert await outcome(fake, files, state) == (
        outside("vlans.20", "10.2.20.0/24", f"10.8.8.8 ({MAC})"),
        0,
    )


@pytest.mark.parametrize("dhcp", [OFF, SERVES], ids=["off", "server"])
async def test_a_plan_names_fixed_ips_outside_a_shared_network_that_a_write_drops(
    tmp_path: Path, dhcp: str
) -> None:
    def shared(files: Path) -> None:
        old = f"{{mode: per_edge}}\n    advertise: true\n    {SERVES}"
        new = "{mode: shared, address: 172.16.20.1/24}\n    advertise: true\n"
        edit(files, SPOKE_FILE, old, f"{new}    {dhcp}")
        remove_guest_addresses(files, *SPOKE_EDGE_FILES)

    fake, state, files = await stored_while_off(tmp_path, shared)
    assert "no file shows" not in (await shown_plan(fake, files, state)).text
    move_corp(files)
    shown = await shown_plan(fake, files, state)
    assert (
        "Edge ut1-spoke-2: an apply writes the edge without fixed IPs of VLAN 20"
        " (guest) that no file shows, as the VCO takes none outside the VLAN's shared"
        f" network: 10.2.20.9 ({MAC})\n"
    ) in shown.text
    assert shown.status == 0
    assert (await outcome(fake, files, state))[0] is None
    assert spoke_2_vlan(fake, state, 20)["fixedIp"] == []


async def test_a_plan_does_not_name_fixed_ips_that_the_files_remove(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    files = copy_hub_and_spokes(tmp_path)
    edit(files, SPOKE_2_FILE, ADDRESS, f"{ADDRESS}{FIXED}")
    assert (await run(fake, load(files), state)).ok
    edit(files, SPOKE_2_FILE, FIXED, "")
    renumber_guest(files)
    assert "no file shows" not in (await shown_plan(fake, files, state)).text


TARGET: Final = PurePosixPath("target.yaml")


def not_in_the_files(under: str) -> Callable[[Path], None]:
    def change(files: Path) -> None:
        (files / SPOKE_2_FILE).unlink()
        append(files, f"{under}:\n  edges: [ut1-spoke-2]\n", to=TARGET)

    return change


def remove_guest_but_for_spoke_2(dhcp: str) -> Callable[[Path], None]:
    def change(files: Path) -> None:
        edit(files, SPOKE_FILE, GUEST_VLAN.replace(SERVES, dhcp), "")
        edit(files, SPOKE_FILE, "[10, 20, ", "[10, ")
        remove_guest_addresses(files, SPOKE_EDGE_FILES[0])

    return change


@pytest.mark.parametrize("dhcp", [OFF, SERVES], ids=["off", "server"])
@pytest.mark.parametrize("is_forgotten", [False, True], ids=["stopping", "stopped"])
async def test_a_plan_names_fixed_ips_that_go_from_an_edge_that_is_not_in_the_files(
    tmp_path: Path, dhcp: str, *, is_forgotten: bool
) -> None:
    fake, state, files = await stored_while_off(tmp_path, profile(SERVES, dhcp))
    number = edge_configuration(fake, state, SPOKE_2)
    not_in_the_files("stop_managing")(files)
    if is_forgotten:
        assert (await outcome(fake, files, state))[0] is None
    remove_guest_but_for_spoke_2(dhcp)(files)
    shown = await shown_plan(fake, files, state)
    assert shown.text.count("no file shows") == 1
    assert going(LABELS["20"]) in shown.text
    assert shown.status == 0
    assert (await outcome(fake, files, state))[0] is None
    settings = device_settings_row(fake, number)["data"]
    assert 20 not in {row["vlanId"] for row in settings["lan"]["networks"]}


async def with_two_other_edges(tmp_path: Path) -> tuple[FakeVco, Path, Path]:
    fake, state, files = await stored_while_off(tmp_path, profile(SERVES, OFF))
    for name in ("other-2", "other-1"):
        _ = provision_spoke(fake, name)
        settings = device_settings_row(fake, edge_configuration_named(fake, name))
        guest = next(
            row for row in settings["data"]["lan"]["networks"] if row["vlanId"] == 20
        )
        guest["fixedIp"] = [dict(ROWS[0])]
    remove_guest_from_the_profile(files)
    return fake, state, files


async def test_a_plan_names_the_fixed_ips_of_each_edge_that_is_not_in_the_files(
    tmp_path: Path,
) -> None:
    fake, state, files = await with_two_other_edges(tmp_path)
    text = (await shown_plan(fake, files, state)).text
    named = [line.split(":")[0] for line in text.splitlines() if "no file" in line]
    assert named == ["Edge ut1-spoke-2", "Edge other-1", "Edge other-2"]
    assert (await outcome(fake, files, state))[0] is None


async def test_an_edge_not_in_the_files_that_cannot_be_read_does_not_refuse_the_run(
    tmp_path: Path,
) -> None:
    fake, state, files = await with_two_other_edges(tmp_path)
    configuration = edge_configuration_named(fake, "other-1")
    row_id = next(
        number
        for number, row in fake.store.rows.items()
        if row["configurationId"] == configuration and row["name"] == "firewall"
    )
    del fake.store.rows[row_id]
    shown = await shown_plan(fake, files, state)
    assert (
        "Edge other-1: an apply removes VLAN 20 (guest) from the edge, and any fixed"
        " IPs with it, which cannot be shown: cannot read edge 'other-1': its"
        " configuration lacks module firewall\n"
    ) in shown.text
    assert "Edge other-2: an apply removes VLAN 20 (guest)" in shown.text
    assert shown.status == 0
    assert (await outcome(fake, files, state))[0] is None


async def test_a_plan_names_no_fixed_ips_of_an_edge_that_it_deletes(
    tmp_path: Path,
) -> None:
    fake, state, files = await stored_while_off(tmp_path, profile(SERVES, OFF))
    not_in_the_files("retire")(files)
    remove_guest_but_for_spoke_2(OFF)(files)
    assert "no file shows" not in (await shown_plan(fake, files, state)).text


async def test_a_plan_names_no_fixed_ips_that_an_edge_not_in_the_files_keeps(
    tmp_path: Path,
) -> None:
    fake, state, files = await stored_while_off(tmp_path, profile(SERVES, OFF))
    spoke_2_vlan(fake, state, 20)["override"] = True
    not_in_the_files("stop_managing")(files)
    remove_guest_but_for_spoke_2(OFF)(files)
    assert "no file shows" not in (await shown_plan(fake, files, state)).text


async def test_edges_not_in_the_files_are_not_read_while_no_vlan_leaves_a_profile(
    tmp_path: Path,
) -> None:
    fake, state, files = await stored_while_off(tmp_path, profile(SERVES, OFF))
    not_in_the_files("stop_managing")(files)
    assert (await outcome(fake, files, state))[0] is None
    since = len(fake.calls)
    _ = await shown_plan(fake, files, state)
    unchanged = len(fake.calls) - since
    turn_corp_off(files)
    since = len(fake.calls)
    _ = await shown_plan(fake, files, state)
    assert len(fake.calls) - since == unchanged


async def shown_plan(fake: FakeVco, files: Path, state: Path) -> Shown:
    documents = load(files)
    with opened_store(state, documents.target.name) as store:
        planned = await plan_unwritten(documents, fake.client(), store.state)
    assert isinstance(planned, Planned), planned.refused
    return show_run_plan(planned, documents)
