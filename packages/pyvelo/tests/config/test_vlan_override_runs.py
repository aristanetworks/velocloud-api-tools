from pathlib import Path
from typing import Final

import pytest
from execute_helpers import converged, run, u1_applied, writes
from schedule_edits import (
    SPOKE_EDGE_FILES,
    SPOKE_FILE,
    add_lab_vlan,
    remove_guest_addresses,
    remove_guest_vlan,
)
from schedule_helpers import copy_hub_and_spokes, edit, load, spoke_renamed
from vlan_override_helpers import (
    SPOKE_2_FILE,
    spoke_2_networks,
    spoke_2_vlan,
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
