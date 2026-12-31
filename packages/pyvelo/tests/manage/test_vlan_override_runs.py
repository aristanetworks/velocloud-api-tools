from collections.abc import Mapping
from copy import deepcopy
from pathlib import Path
from typing import Final

import pytest
from drift_helpers import rolled
from execute_helpers import (
    configuration_named,
    converged,
    device_settings_row,
    edge_configuration,
    make_vlan_unreadable,
    run,
    u1_applied,
    writes,
)
from fake_vco import FakeVco, held
from fake_vco_seed import Row
from fill_helpers import row_named
from hub_role_ways import own_rule
from pyvelo.core.json import Json
from pyvelo.manage.flatten import parse_path, render_path
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.selection import Named, SelectionRefused
from pyvelo.manage.state import StateError
from schedule_edits import (
    SPOKE_EDGE_FILES,
    SPOKE_FILE,
    add_lab_vlan,
    add_spoke_b,
    remove_guest_addresses,
    remove_guest_vlan,
    renumber,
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
    AWAITS_NEW_REFUSALS,
    GUEST,
    GUEST_OVERRIDE,
    SPOKE_2_FILE,
    edge_device_settings,
    spoke_2_networks,
    spoke_2_vlan,
    spoke_profile_family,
    stated,
    ui_add_edge_only,
)

CAMS: Final = (
    "local_vlans:\n  40: {name: cams, address: 10.2.40.1/26, advertise: true,"
    " pool: {start: 10, size: 20}}\n"
)


def spoke_settings(fake: FakeVco) -> Row:
    return device_settings_row(fake, configuration_named(fake, SPOKE.name))


def spoke_networks(fake: FakeVco) -> list[Row]:
    return spoke_settings(fake)["data"]["lan"]["networks"]


def spoke_vlans(fake: FakeVco, state: Path, edge: ResourceKey) -> dict[int, Row]:
    rows = edge_device_settings(fake, state, edge)["lan"]["networks"]
    return {row["vlanId"]: row for row in rows}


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
        f"refused: profiles/{profile}.yaml:vlans.20: removing VLAN 20 (guest)"
        " is refused while edge ut1-spoke-2 takes it over in the VCO, which would"
        " keep it as a local VLAN of the edge; give it back on the edge first"
    )
    assert len(writes(fake)) == sent


async def test_changing_a_vlan_id_an_edge_takes_over_is_refused_before_any_call(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    folder = copy_hub_and_spokes(tmp_path)
    assert (await run(fake, stated(folder, remove=GUEST, add=GUEST_OVERRIDE), state)).ok
    renumber(folder, corp=10, guest=21)
    sent = len(writes(fake))
    report = await run(fake, load(folder), state)
    assert report.refused == (
        "refused: profiles/ut1-spoke.yaml:vlans.20: removing VLAN 20 (guest) is"
        " refused while edge ut1-spoke-2 takes it over in the VCO, which would keep it"
        " as a local VLAN of the edge; give it back on the edge first"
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
        f"refused: profiles/ut1-spoke.yaml:vlans.40: adding VLAN 40 (lab) is"
        f" refused while edge ut1-spoke-2 has local VLAN {vlan_id} ({name})"
        f" with the same {same} in the VCO, {outcome}; remove it from the edge first"
    )
    assert len(writes(fake)) == sent


async def test_a_held_vlan_id_change_does_not_refuse_the_run(tmp_path: Path) -> None:
    fake, state, folder = await guest_taken_over(tmp_path)
    make_vlan_unreadable(spoke_settings(fake))
    renumber(folder, corp=10, guest=21)
    edit(folder, SPOKE_FILE, "priority: high", "priority: low")
    since = len(fake.calls)
    report = await run(fake, load(folder), state)
    assert report.refused is None
    assert report.schedule is not None
    assert (SPOKE, ("vlans", "20", "name")) in {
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
        Named(SPOKE, ("vlans", "20", "dhcp")),
        Named(SPOKE_2, ("vlans", "20")),
    )
    since = len(fake.calls)
    docs = load(copy_hub_and_spokes(tmp_path))
    with pytest.raises(SelectionRefused) as refused:
        _ = await rolled(fake, docs, state, *named)
    assert str(refused.value) == (
        "refused: Profile ut1-spoke vlans.20.dhcp: part of vlans.20, which the"
        " VCO no longer has; it is rolled back whole; name vlans.20"
    )
    assert writes(fake, since) == []


PASSES: Final = (
    "refused while edge ut1-spoke-2 takes it over in the VCO, which would pass the"
    " take-over to VLAN corp; give it back on the edge first"
)
CARRIED: Final = (
    "refused: profiles/ut1-spoke.yaml:vlans.20.name: changing the VLAN ID of"
    " VLAN guest from 20 to 10 is refused while port GE1 of edge ut1-spoke-2 carries"
    " VLAN ID 20 in the VCO, which would then be VLAN corp; take it off GE1 first"
)


@AWAITS_NEW_REFUSALS
@pytest.mark.parametrize("guest", [10, 21])
async def test_a_vlan_id_that_an_edge_takes_over_is_not_passed_to_another_vlan(
    tmp_path: Path, guest: int
) -> None:
    fake, state, folder = await guest_taken_over(tmp_path)
    renumber(folder, corp=20, guest=guest)
    since = len(fake.calls)
    assert (await run(fake, load(folder), state)).refused == (
        "refused: profiles/ut1-spoke.yaml:vlans.20.name: changing the VLAN ID of"
        f" VLAN guest from 20 to {guest} is {PASSES}"
    )
    assert writes(fake, since) == []


async def test_two_vlans_swap_their_ids_once_the_edge_gives_its_take_over_back(
    tmp_path: Path,
) -> None:
    fake, state, folder = await guest_taken_over(tmp_path)
    edit(folder, SPOKE_2_FILE, GUEST_OVERRIDE, "")
    edit(folder, SPOKE_2_FILE, "vlans:\n", f"vlans:\n{GUEST}")
    assert (await run(fake, load(folder), state)).ok
    renumber(folder, corp=20, guest=10)
    assert (await run(fake, load(folder), state)).ok
    assert await converged(fake, load(folder), state)
    assert spoke_2_vlan(fake, state, 10)["cidrIp"] == "10.2.20.1"


@AWAITS_NEW_REFUSALS
async def test_a_vlan_id_that_an_edge_takes_over_is_not_reused_as_its_vlan_is_removed(
    tmp_path: Path,
) -> None:
    fake, state, folder = await guest_taken_over(tmp_path)
    edit(folder, SPOKE_2_FILE, GUEST_OVERRIDE, "")
    remove_guest_vlan(folder)
    remove_guest_addresses(folder, SPOKE_EDGE_FILES[0])
    renumber(folder, corp=20, guest=20)
    since = len(fake.calls)
    assert (await run(fake, load(folder), state)).refused == (
        "refused: profiles/ut1-spoke.yaml:vlans.20: removing VLAN 20 (guest)"
        f" is {PASSES}"
    )
    assert writes(fake, since) == []


def own_port(port: str) -> str:
    return f"overrides:\n  interfaces:\n    GE1: {port}\n"


ON_GUEST: Final = own_port("{mode: access, vlan: 20}")
GUEST_UNTAGGED: Final = "{mode: trunk, vlans: [10, 20], untagged: 20}"


async def with_own_port(tmp_path: Path, port: str) -> tuple[FakeVco, Path, Path]:
    fake, state = await u1_applied(tmp_path)
    folder = copy_hub_and_spokes(tmp_path)
    edit(folder, SPOKE_2_FILE, "  GE1: {}\n", "")
    assert (await run(fake, stated(folder, add=port), state)).ok
    renumber(folder, corp=20, guest=10)
    return fake, state, folder


@AWAITS_NEW_REFUSALS
async def test_a_vlan_id_that_an_edges_own_port_carries_is_not_passed_to_another_vlan(
    tmp_path: Path,
) -> None:
    fake, state, folder = await with_own_port(tmp_path, ON_GUEST)
    since = len(fake.calls)
    assert (await run(fake, load(folder), state)).refused == CARRIED
    assert writes(fake, since) == []


@AWAITS_NEW_REFUSALS
@pytest.mark.parametrize(
    ("before", "after"),
    [("[20]", None), ("[20, 30]", "[10]"), ("[20]", "[20, 10]")],
)
async def test_a_trunk_edit_does_not_let_a_vlan_id_pass_under_an_edges_own_port(
    tmp_path: Path, before: str, after: str | None
) -> None:
    trunk = own_port(f"{{mode: trunk, vlans: {before}}}")
    fake, state, folder = await with_own_port(tmp_path, trunk)
    if after is None:
        edit(folder, SPOKE_2_FILE, trunk.replace("20", "10"), "")
        edit(folder, SPOKE_2_FILE, "  GE2: {}\n", "  GE1: {}\n  GE2: {}\n")
    else:
        edit(folder, SPOKE_2_FILE, before.replace("20", "10"), after)
    since = len(fake.calls)
    assert (await run(fake, load(folder), state)).refused == CARRIED
    assert writes(fake, since) == []


@pytest.mark.parametrize("own", ["take-over", "port"])
async def test_a_vlan_that_an_edge_takes_over_or_carries_is_renamed(
    tmp_path: Path, own: str
) -> None:
    if own == "port":
        fake, state, folder = await with_own_port(tmp_path, ON_GUEST)
        renumber(folder, corp=20, guest=10)
    else:
        fake, state, folder = await guest_taken_over(tmp_path)
    edit(folder, SPOKE_FILE, "name: guest", "name: visitors")
    since = len(fake.calls)
    assert (await run(fake, load(folder), state)).ok
    assert writes(fake, since) == ["configuration/updateConfigurationModule"]
    assert spoke_2_vlan(fake, state, 20)["name"] == "visitors"
    assert await converged(fake, load(folder), state)


async def test_rolling_back_part_of_an_entry_not_yet_applied_finds_no_drift(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    docs = stated(copy_hub_and_spokes(tmp_path), add=CAMS)
    part = Named(SPOKE_2, ("local_vlans", "40", "address"))
    with pytest.raises(SelectionRefused, match="no drift or conflict to rollback"):
        _ = await rolled(fake, docs, state, part)


@pytest.mark.parametrize("after", ["[20, 10]", "[10]"])
async def test_two_vlans_swap_their_ids_where_an_edges_own_port_carries_both(
    tmp_path: Path, after: str
) -> None:
    both = own_port("{mode: trunk, vlans: [10, 20], untagged: drop}")
    fake, state, folder = await with_own_port(tmp_path, both)
    edit(folder, SPOKE_2_FILE, "[20, 10]", after)
    assert (await run(fake, load(folder), state)).ok
    assert await converged(fake, load(folder), state)


UNTAGGED: Final = (
    "refused: profiles/ut1-spoke.yaml:vlans.20.name: changing the VLAN ID of"
    " VLAN guest from 20 to 10 is refused while port GE1 of edge ut1-spoke-2 carries"
    " VLAN ID 20 untagged in the VCO, which would then be VLAN corp; "
)
DROP_FIRST: Final = (
    "have GE1 drop untagged traffic on the edge first, or name corp as its untagged"
    " VLAN"
)


@AWAITS_NEW_REFUSALS
@pytest.mark.parametrize("after", ["10", "drop"])
async def test_the_vlan_id_that_an_edges_own_trunk_carries_untagged_is_not_passed(
    tmp_path: Path, after: str
) -> None:
    fake, state, folder = await with_own_port(tmp_path, own_port(GUEST_UNTAGGED))
    edit(folder, SPOKE_2_FILE, "untagged: 10", f"untagged: {after}")
    since = len(fake.calls)
    assert (await run(fake, load(folder), state)).refused == UNTAGGED + DROP_FIRST
    assert writes(fake, since) == []


async def test_an_edges_own_trunk_names_the_vlan_its_untagged_id_passes_to(
    tmp_path: Path,
) -> None:
    fake, state, folder = await with_own_port(tmp_path, own_port(GUEST_UNTAGGED))
    edit(folder, SPOKE_2_FILE, "untagged: 10", "untagged: 20")
    assert (await run(fake, load(folder), state)).ok
    assert await converged(fake, load(folder), state)


async def with_disabled_port(
    tmp_path: Path, on_profile: str
) -> tuple[FakeVco, Path, Path]:
    fake, state = await u1_applied(tmp_path)
    folder = copy_hub_and_spokes(tmp_path)
    edit(folder, SPOKE_FILE, "{mode: access, vlan: 10}", on_profile)
    edit(folder, SPOKE_2_FILE, "  GE1: {}\n", "")
    docs = stated(folder, add=own_port("{mode: disabled}"))
    assert (await run(fake, docs, state)).ok
    renumber(folder, corp=20, guest=10)
    return fake, state, folder


@pytest.mark.parametrize(
    "after",
    [
        "{mode: disabled}",
        "{mode: trunk, vlans: [10, 20], untagged: 20}",
        "{mode: access, vlan: 20}",
        "{mode: access, vlan: 30}",
    ],
)
@pytest.mark.parametrize(
    "untagged", [pytest.param(True, marks=AWAITS_NEW_REFUSALS), False]
)
async def test_a_vlan_id_is_not_passed_under_a_port_that_an_edge_has_disabled(
    tmp_path: Path, after: str, *, untagged: bool
) -> None:
    on_profile = GUEST_UNTAGGED if untagged else "{mode: access, vlan: 20}"
    fake, state, folder = await with_disabled_port(tmp_path, on_profile)
    edit(folder, SPOKE_2_FILE, "{mode: disabled}", after)
    since = len(fake.calls)
    refused = (await run(fake, load(folder), state)).refused or ""
    if untagged:
        assert refused.startswith(UNTAGGED)
    assert refused.endswith("give GE1 back on the edge first, which enables it")
    assert writes(fake, since) == []


@pytest.mark.parametrize("after", ["{mode: disabled}", "{mode: access, vlan: 30}"])
async def test_a_profiles_trunk_names_the_vlan_its_untagged_id_passes_to(
    tmp_path: Path, after: str
) -> None:
    fake, state, folder = await with_disabled_port(tmp_path, GUEST_UNTAGGED)
    edit(folder, SPOKE_FILE, "untagged: 10", "untagged: 20")
    edit(folder, SPOKE_2_FILE, "{mode: disabled}", after)
    assert (await run(fake, load(folder), state)).ok
    assert await converged(fake, load(folder), state)


async def test_two_vlans_swap_their_ids_once_the_edge_gives_its_disabled_port_back(
    tmp_path: Path,
) -> None:
    fake, state, folder = await with_disabled_port(tmp_path, GUEST_UNTAGGED)
    renumber(folder, corp=20, guest=10)
    edit(folder, SPOKE_2_FILE, own_port("{mode: disabled}"), "")
    edit(folder, SPOKE_2_FILE, "  GE2: {}\n", "  GE1: {}\n  GE2: {}\n")
    assert (await run(fake, load(folder), state)).ok
    renumber(folder, corp=20, guest=10)
    assert (await run(fake, load(folder), state)).ok
    assert await converged(fake, load(folder), state)


@pytest.mark.parametrize("other", [pytest.param(20, marks=AWAITS_NEW_REFUSALS), 30])
@pytest.mark.parametrize(
    ("before", "now"),
    [
        ("{mode: access, vlan: 20}", "{mode: access, vlan: 10}"),
        (GUEST_UNTAGGED, "{mode: trunk, vlans: [20, 10], untagged: 10}"),
    ],
)
async def test_two_vlans_swap_their_ids_as_an_edges_own_port_leaves_one(
    tmp_path: Path, before: str, now: str, other: int
) -> None:
    fake, state, folder = await with_own_port(tmp_path, own_port(before))
    edit(folder, SPOKE_2_FILE, now, f"{{mode: access, vlan: {other}}}")
    assert (await run(fake, load(folder), state)).ok
    assert await converged(fake, load(folder), state)


@pytest.mark.parametrize(
    ("name", "row"),
    [("local_vlans.40.address", "cams"), ("wan_links.isp.mtu", "isp")],
)
async def test_part_of_an_edges_entry_deleted_in_the_vco_is_not_rolled_back_alone(
    tmp_path: Path, name: str, row: str
) -> None:
    fake, state = await u1_applied(tmp_path)
    link = "wan_links:\n  isp: {mode: public, interfaces: [GE3]}\n"
    docs = stated(copy_hub_and_spokes(tmp_path), add=CAMS + link)
    assert (await run(fake, docs, state)).ok
    links = held(fake, edge_configuration(fake, state, SPOKE_2), "WAN")["data"]["links"]
    rows = links if row == "isp" else spoke_2_networks(fake, state)
    rows.remove(row_named(rows, row))
    path = parse_path(name)
    entry = render_path(path[:2])
    since = len(fake.calls)
    with pytest.raises(SelectionRefused) as refused:
        _ = await rolled(fake, docs, state, Named(SPOKE_2, path))
    assert str(refused.value) == (
        f"refused: Edge ut1-spoke-2 {name}: part of {entry}, which the VCO no longer"
        f" has; it is rolled back whole; name {entry}"
    )
    assert writes(fake, since) == []
    assert (await rolled(fake, docs, state, Named(SPOKE_2, path[:2]))).ok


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
    assert "removing VLAN 20 (guest) is refused" in refused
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
    assert (SPOKE, ("vlans", "20", "name")) in {
        (hold.resource, hold.change.path) for hold in report.schedule.held
    }
    assert writes(fake, since) == []


@pytest.mark.parametrize(
    ("remove", "add", "why"),
    [
        (GUEST, GUEST_OVERRIDE, "edge ut1-spoke-2 takes it over in the VCO"),
        (
            "  GE2: {}\n",
            "overrides:\n  interfaces:\n    GE2: {mode: access, vlan: 20}\n",
            "port GE2 of edge ut1-spoke-2 carries it in the VCO",
        ),
    ],
    ids=["take-over", "own port"],
)
async def test_a_vlan_is_not_removed_under_an_edge_whose_move_off_the_profile_is_held(
    tmp_path: Path, remove: str, add: str, why: str
) -> None:
    fake, state = await u1_applied(tmp_path)
    folder = copy_hub_and_spokes(tmp_path)
    add_spoke_b(folder)
    assert (await run(fake, stated(folder, remove=remove, add=add), state)).ok
    _ = own_rule(fake, SPOKE_2.name)
    edit(folder, SPOKE_2_FILE, "profile: ut1-spoke\n", "profile: ut1-spoke-b\n")
    remove_guest_vlan(folder)
    remove_guest_addresses(folder, SPOKE_EDGE_FILES[0])
    since = len(fake.calls)
    refused = (await run(fake, load(folder), state)).refused or ""
    assert f"removing VLAN 20 (guest) is refused while {why}" in refused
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


def sent_modules(fake: FakeVco, since: int) -> list[Json]:
    return [
        params["id"]
        for method, params in fake.calls[since:]
        if method == "configuration/updateConfigurationModule"
    ]


@pytest.mark.parametrize(
    "names",
    [{"guest": "visitors"}, {"corp": "guest", "guest": "corp"}],
    ids=["one renamed", "two traded"],
)
async def test_renamed_vlans_are_one_profile_write_that_changes_only_names(
    tmp_path: Path, names: Mapping[str, str]
) -> None:
    fake, state = await u1_applied(tmp_path)
    folder = copy_hub_and_spokes(tmp_path)
    before = deepcopy(spoke_networks(fake))
    text = (folder / SPOKE_FILE).read_text()
    for old in names:
        text = text.replace(f"name: {old}\n", f"name: <{old}>\n")
    for old, new in names.items():
        text = text.replace(f"<{old}>", new)
    _ = (folder / SPOKE_FILE).write_text(text)
    since = len(fake.calls)
    assert (await run(fake, load(folder), state)).ok
    assert sent_modules(fake, since) == [spoke_settings(fake)["id"]]
    assert spoke_networks(fake) == [
        row | {"name": names.get(row["name"], row["name"])} for row in before
    ]
    assert await converged(fake, load(folder), state)


async def test_a_vlan_id_changed_everywhere_is_a_profile_write_then_one_for_each_edge(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    folder = copy_hub_and_spokes(tmp_path)
    before = {row["name"]: deepcopy(row) for row in spoke_networks(fake)}
    addresses = {
        edge: spoke_vlans(fake, state, edge)[20]["cidrIp"]
        for edge in (SPOKE_1, SPOKE_2)
    }
    renumber(folder, corp=10, guest=21)
    since = len(fake.calls)
    assert (await run(fake, load(folder), state)).ok
    edges = [
        device_settings_row(fake, edge_configuration(fake, state, edge))["id"]
        for edge in (SPOKE_1, SPOKE_2)
    ]
    assert sent_modules(fake, since) == [spoke_settings(fake)["id"], *edges]
    after = {row["name"]: row for row in spoke_networks(fake)}
    assert after == before | {"guest": before["guest"] | {"vlanId": 21}}
    for edge, address in addresses.items():
        rows = spoke_vlans(fake, state, edge)
        assert 20 not in rows
        assert (rows[21]["name"], rows[21]["cidrIp"]) == ("guest", address)
    assert await converged(fake, load(folder), state)


async def test_a_local_vlan_that_gets_another_id_is_one_edge_write(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    folder = copy_hub_and_spokes(tmp_path)
    assert (await run(fake, stated(folder, add=CAMS), state)).ok
    before = deepcopy(spoke_2_vlan(fake, state, 40))
    edit(folder, SPOKE_2_FILE, "  40: {name: cams", "  41: {name: cams")
    since = len(fake.calls)
    assert (await run(fake, load(folder), state)).ok
    assert len(sent_modules(fake, since)) == len(writes(fake, since)) == 1
    rows = spoke_vlans(fake, state, SPOKE_2)
    assert 40 not in rows
    assert rows[41] == before | {"vlanId": 41}
    assert await converged(fake, load(folder), state)


RECORDED_BY_NAME: Final = """\
kind: "Profile"
models.edge6X0.interfaces.GE1: {"mode": "access", "vlan": "corp"}
models.edge6X0.interfaces.GE2: {"mode": "trunk", "untagged": "drop", "vlans": ["corp"]}
name: "ut1-spoke"
version: 1
vlans.corp.addressing: {"mode": "per_edge", "prefix_length": 24}
vlans.corp.segment: "Global Segment"
vlans.corp.vlan_id: 10
"""


async def test_a_run_on_state_that_records_vlans_by_name_is_refused_before_any_call(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    file = "lab/resources/profiles/ut1-spoke.yaml"
    _ = (state / file).write_text(RECORDED_BY_NAME)
    since = len(fake.calls)
    with pytest.raises(StateError) as refused:
        _ = await run(fake, load(copy_hub_and_spokes(tmp_path)), state)
    assert str(refused.value) == (
        f"{file}:2: models.edge6X0.interfaces.GE1: recorded with VLAN names as keys,"
        " which this version does not read"
    )
    assert len(fake.calls) == since
