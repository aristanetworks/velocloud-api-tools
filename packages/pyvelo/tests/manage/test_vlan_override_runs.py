from copy import deepcopy
from pathlib import Path
from typing import Final

import pytest
from drift_helpers import rolled
from execute_helpers import (
    configuration_named,
    converged,
    device_settings_row,
    make_vlan_unreadable,
    run,
    u1_applied,
    writes,
)
from fake_vco import FakeVco, held
from fake_vco_seed import Row
from fill_helpers import row_named
from pyvelo.manage.selection import Named
from schedule_edits import (
    SPOKE_EDGE_FILES,
    SPOKE_FILE,
    add_lab_vlan,
    remove_guest_addresses,
    remove_guest_vlan,
)
from schedule_helpers import (
    SPOKE,
    SPOKE_1,
    SPOKE_2,
    copy_hub_and_spokes,
    edit,
    load,
    spoke_renamed,
)
from vlan_override_helpers import (
    SPOKE_2_FILE,
    edge_device_settings,
    spoke_2_networks,
    spoke_2_vlan,
    spoke_profile_family,
    stated,
    ui_add_edge_only,
)

GUEST: Final = "  guest: {address: 10.2.20.1/24}\n"
GUEST_OVERRIDE: Final = (
    "overrides:\n  vlans:\n    guest:\n      address: 10.2.20.1/25\n"
    "      dhcp: {mode: server, lease: 4h}\n"
)
CAMS: Final = (
    "local_vlans:\n  cams: {vlan_id: 40, address: 10.2.40.1/26,"
    " pool: {start: 10, size: 20}}\n"
)


def spoke_settings(fake: FakeVco) -> Row:
    return device_settings_row(fake, configuration_named(fake, SPOKE.name))


def spoke_networks(fake: FakeVco) -> list[Row]:
    return spoke_settings(fake)["data"]["lan"]["networks"]


async def guest_taken_over(tmp_path: Path) -> tuple[FakeVco, Path, Path]:
    fake, state = await u1_applied(tmp_path)
    folder = copy_hub_and_spokes(tmp_path)
    assert (await run(fake, stated(folder, remove=GUEST, add=GUEST_OVERRIDE), state)).ok
    return fake, state, folder


async def test_a_run_that_takes_a_vlan_over_writes_it_whole_and_converges(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    docs = stated(copy_hub_and_spokes(tmp_path), remove=GUEST, add=GUEST_OVERRIDE)
    assert (await run(fake, docs, state)).ok
    guest = spoke_2_vlan(fake, state, 20)
    flags = (guest["override"], guest["dhcp"]["override"], guest["ospf"]["override"])
    assert flags == (True, True, True)
    assert (guest["cidrPrefix"], guest["dhcp"]["leaseTimeSeconds"]) == (25, 14400)
    assert await converged(fake, docs, state)


async def test_a_run_that_gives_a_vlan_back_writes_it_inherited_and_converges(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    folder = copy_hub_and_spokes(tmp_path)
    assert (await run(fake, stated(folder, remove=GUEST, add=GUEST_OVERRIDE), state)).ok
    edit(folder, SPOKE_2_FILE, GUEST_OVERRIDE, "")
    edit(folder, SPOKE_2_FILE, "vlans:\n", f"vlans:\n{GUEST}")
    docs = load(folder)
    assert (await run(fake, docs, state)).ok
    guest = spoke_2_vlan(fake, state, 20)
    assert (guest["override"], guest["cidrPrefix"]) == (False, 24)
    assert await converged(fake, docs, state)


async def test_a_run_that_adds_and_removes_a_local_vlan_converges(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    folder = copy_hub_and_spokes(tmp_path)
    docs = stated(folder, add=CAMS)
    assert (await run(fake, docs, state)).ok
    cams = spoke_2_vlan(fake, state, 40)
    assert (cams["override"], cams["numDhcpAddr"], cams["interfaces"]) == (True, 20, [])
    assert await converged(fake, docs, state)
    edit(folder, SPOKE_2_FILE, CAMS, "")
    assert (await run(fake, load(folder), state)).ok
    assert 40 not in [row["vlanId"] for row in spoke_2_networks(fake, state)]


@pytest.mark.parametrize("profile", ["ut1-spoke", "ut1-spoke-x"])
async def test_removing_a_profile_vlan_an_edge_takes_over_is_refused_before_any_call(
    tmp_path: Path, profile: str
) -> None:
    fake, state = await u1_applied(tmp_path)
    folder = copy_hub_and_spokes(tmp_path)
    assert (await run(fake, stated(folder, remove=GUEST, add=GUEST_OVERRIDE), state)).ok
    edit(folder, SPOKE_2_FILE, GUEST_OVERRIDE, "")
    remove_guest_vlan(folder)
    remove_guest_addresses(folder, SPOKE_EDGE_FILES[0])
    docs = load(folder) if profile == "ut1-spoke" else spoke_renamed(folder)
    sent = len(writes(fake))
    report = await run(fake, docs, state)
    assert report.refused == (
        f"refused: profiles/{profile}.yaml:vlans.guest: removing VLAN guest (VLAN ID"
        " 20) is refused while edge ut1-spoke-2 takes it over in the VCO, which would"
        " keep it as a local VLAN of the edge; give it back on the edge first"
    )
    assert len(writes(fake)) == sent


async def test_changing_a_vlan_id_an_edge_takes_over_is_refused_before_any_call(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    folder = copy_hub_and_spokes(tmp_path)
    assert (await run(fake, stated(folder, remove=GUEST, add=GUEST_OVERRIDE), state)).ok
    edit(folder, SPOKE_FILE, "vlan_id: 20\n", "vlan_id: 21\n")
    sent = len(writes(fake))
    report = await run(fake, load(folder), state)
    assert report.refused == (
        "refused: profiles/ut1-spoke.yaml:vlans.guest.vlan_id: changing the VLAN ID"
        " of VLAN guest from 20 to 21 is refused while edge ut1-spoke-2 takes it over"
        " in the VCO, which would keep VLAN ID 20 as a local VLAN of the edge; give it"
        " back on the edge first"
    )
    assert len(writes(fake)) == sent


@pytest.mark.parametrize(
    ("name", "vlan_id", "same", "outcome"),
    [
        (
            "edgeonly",
            40,
            "VLAN ID",
            "which would turn the local VLAN into a take-over of the profile's",
        ),
        (
            "lab",
            50,
            "name",
            (
                "which would leave the edge two VLANs named lab, which its file"
                " cannot state"
            ),
        ),
    ],
)
async def test_adding_a_profile_vlan_an_edge_has_locally_is_refused_before_any_call(
    tmp_path: Path, name: str, vlan_id: int, same: str, outcome: str
) -> None:
    fake, state = await u1_applied(tmp_path)
    ui_add_edge_only(fake, state)
    spoke_2_vlan(fake, state, 50).update(name=name, vlanId=vlan_id)
    folder = copy_hub_and_spokes(tmp_path)
    add_lab_vlan(folder)
    sent = len(writes(fake))
    report = await run(fake, load(folder), state)
    assert report.refused == (
        f"refused: profiles/ut1-spoke.yaml:vlans.lab: adding VLAN lab (VLAN ID 40) is"
        f" refused while edge ut1-spoke-2 has local VLAN {name} (VLAN ID {vlan_id})"
        f" with the same {same} in the VCO, {outcome}; remove it from the edge first"
    )
    assert len(writes(fake)) == sent


async def test_a_held_vlan_id_change_does_not_refuse_the_run(tmp_path: Path) -> None:
    fake, state, folder = await guest_taken_over(tmp_path)
    make_vlan_unreadable(spoke_settings(fake))
    edit(folder, SPOKE_FILE, "vlan_id: 20\n", "vlan_id: 21\n")
    edit(folder, SPOKE_FILE, "priority: high", "priority: low")
    since = len(fake.calls)
    report = await run(fake, load(folder), state)
    assert report.refused is None
    assert report.schedule is not None
    assert (SPOKE, ("vlans", "guest", "vlan_id")) in {
        (hold.resource, hold.change.path) for hold in report.schedule.held
    }
    assert writes(fake, since) == ["configuration/updateConfigurationModule"]
    policy = held(fake, configuration_named(fake, SPOKE.name), "QOS")
    rule = row_named(policy["data"]["segments"][0]["rules"], "critical-app")
    assert rule["action"]["QoS"]["txScheduler"]["priority"] == "low"
    assert row_named(spoke_networks(fake), "guest")["vlanId"] == 20


def add_outside_vlan(fake: FakeVco, state: Path) -> None:
    for networks, override in (
        (spoke_networks(fake), False),
        (spoke_2_networks(fake, state), True),
    ):
        extra = deepcopy(row_named(networks, "guest"))
        networks.append(extra | {"name": "extra", "vlanId": 77, "override": override})


async def test_a_vlan_added_in_the_vco_that_an_edge_takes_over_does_not_refuse_the_run(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    add_outside_vlan(fake, state)
    since = len(fake.calls)
    report = await run(fake, load(copy_hub_and_spokes(tmp_path)), state)
    assert report.refused is None
    assert not report.ok
    assert writes(fake, since) == []
    assert row_named(spoke_networks(fake), "extra")["vlanId"] == 77
    assert spoke_2_vlan(fake, state, 77)["override"] is True


async def test_a_vlan_setting_is_written_beside_a_taken_over_vlan_added_in_the_vco(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    add_outside_vlan(fake, state)
    folder = copy_hub_and_spokes(tmp_path)
    edit(folder, SPOKE_FILE, "lease: 4h", "lease: 12h")
    report = await run(fake, load(folder), state)
    assert report.refused is None
    networks = spoke_networks(fake)
    assert row_named(networks, "guest")["dhcp"]["leaseTimeSeconds"] == 43200
    assert row_named(networks, "extra")["vlanId"] == 77
    assert spoke_2_vlan(fake, state, 77)["override"] is True


async def test_a_vlan_is_added_beside_one_changed_in_the_vco(tmp_path: Path) -> None:
    fake, state = await u1_applied(tmp_path)
    for edge in (SPOKE_1, SPOKE_2):
        lan = edge_device_settings(fake, state, edge)["lan"]
        row_named(lan["networks"], "guest")["dhcp"]["leaseTimeSeconds"] = 3600
    row_named(spoke_networks(fake), "guest")["dhcp"]["leaseTimeSeconds"] = 3600
    folder = copy_hub_and_spokes(tmp_path)
    add_lab_vlan(folder)
    report = await run(fake, load(folder), state)
    assert report.refused is None
    networks = spoke_networks(fake)
    assert row_named(networks, "lab")["vlanId"] == 40
    assert row_named(networks, "guest")["dhcp"]["leaseTimeSeconds"] == 3600
    assert spoke_2_vlan(fake, state, 40)["cidrIp"] == "10.2.40.1"


async def test_rolling_back_one_field_of_a_vlan_deleted_in_the_vco_is_refused(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    edges = (edge_device_settings(fake, state, e) for e in (SPOKE_1, SPOKE_2))
    lans = [edge["lan"]["networks"] for edge in edges]
    for networks in (spoke_networks(fake), *lans):
        networks.remove(row_named(networks, "guest"))
    for port in spoke_profile_family(fake, state)["lan"]["interfaces"]:
        port["vlanIds"] = [n for n in port.get("vlanIds") or [] if n != 20]
    named = (
        Named(SPOKE, ("vlans", "guest", "dhcp")),
        Named(SPOKE_2, ("vlans", "guest")),
    )
    since = len(fake.calls)
    docs = load(copy_hub_and_spokes(tmp_path))
    report = await rolled(fake, docs, state, *named)
    assert "names guest, which Profile ut1-spoke vlans lacks" in (report.refused or "")
    assert writes(fake, since) == []


async def test_a_removed_vlan_is_refused_beside_one_added_in_the_vco(
    tmp_path: Path,
) -> None:
    fake, state, folder = await guest_taken_over(tmp_path)
    add_outside_vlan(fake, state)
    edit(folder, SPOKE_2_FILE, GUEST_OVERRIDE, "")
    remove_guest_vlan(folder)
    remove_guest_addresses(folder, SPOKE_EDGE_FILES[0])
    since = len(fake.calls)
    refused = (await run(fake, load(folder), state)).refused or ""
    assert "removing VLAN guest (VLAN ID 20) is refused" in refused
    assert "extra" not in refused
    assert writes(fake, since) == []


async def test_removing_an_unreadable_vlan_does_not_refuse_the_run(
    tmp_path: Path,
) -> None:
    fake, state, folder = await guest_taken_over(tmp_path)
    make_vlan_unreadable(spoke_settings(fake))
    edit(folder, SPOKE_2_FILE, GUEST_OVERRIDE, "")
    remove_guest_vlan(folder)
    remove_guest_addresses(folder, SPOKE_EDGE_FILES[0])
    since = len(fake.calls)
    report = await run(fake, load(folder), state)
    assert report.refused is None
    assert report.schedule is not None
    assert (SPOKE, ("vlans", "guest", "vlan_id")) in {
        (hold.resource, hold.change.path) for hold in report.schedule.held
    }
    assert writes(fake, since) == []


async def test_a_vlan_deleted_in_the_vco_does_not_refuse_the_run_over_a_local_vlan(
    tmp_path: Path,
) -> None:
    fake, state, folder = await guest_taken_over(tmp_path)
    networks = spoke_networks(fake)
    networks.remove(row_named(networks, "guest"))
    for port in spoke_profile_family(fake, state)["lan"]["interfaces"]:
        port["vlanIds"] = [n for n in port.get("vlanIds") or [] if n != 20]
    since = len(fake.calls)
    report = await run(fake, load(folder), state)
    assert report.refused is None
    assert not report.ok
    assert writes(fake, since) == []
    assert spoke_2_vlan(fake, state, 20)["override"] is True
