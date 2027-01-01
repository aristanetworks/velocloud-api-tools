from collections.abc import Callable, Mapping
from copy import deepcopy
from pathlib import Path, PurePosixPath
from typing import Final

import pytest
from drift_helpers import rolled
from execute_helpers import (
    configuration_named,
    converged,
    device_settings_row,
    edge_configuration,
    make_cloud_security_unreadable,
    make_segments_unreadable,
    make_vlan_unreadable,
    run,
    u1_applied,
    writes,
)
from fake_vco import DELETE_EDGE, UPDATE, FakeVco, held
from fake_vco_seed import Row
from fill_helpers import row_named
from held_vlan_helpers import SPOKE_3_FILE, add_spoke_3, remove_guest
from hub_role_ways import own_rule
from pyvelo.core.json import Json
from pyvelo.manage.flatten import parse_path, render_path
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.run_report import render_report
from pyvelo.manage.selection import Named, SelectionRefused
from pyvelo.manage.state import StateError
from schedule_documents import retiring
from schedule_edits import (
    SPOKE_EDGE_FILES,
    SPOKE_FILE,
    add_lab_vlan,
    add_spoke_b,
    remove_guest_addresses,
    remove_guest_vlan,
    renumber,
    trade_vlans,
)
from schedule_helpers import (
    SPOKE,
    SPOKE_1,
    SPOKE_2,
    copy_hub_and_spokes,
    drop,
    edit,
    load,
)
from vlan_override_helpers import (
    CAMS,
    CORP,
    GUEST,
    GUEST_OVERRIDE,
    NEW_VLAN,
    SPOKE_2_FILE,
    add_beside_voice,
    add_branch_segment,
    append,
    edge_device_settings,
    in_the_vco,
    name_profile_vlan,
    own_port,
    spoke_2_lan,
    spoke_2_networks,
    spoke_2_vlan,
    spoke_profile_family,
    stated,
    ui_add_edge_only,
    with_lab_on_no_port,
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


@pytest.mark.parametrize("mode", ["{mode: off}", "{mode: relay, servers: [10.9.9.9]}"])
@pytest.mark.parametrize(
    "served",
    [
        "lease: 12h}",
        "lease: 4h, options: [{code: 15, type: domain, value: example.com}]}",
    ],
    ids=["lease", "options"],
)
async def test_a_take_over_without_a_dhcp_server_outlives_changes_of_the_profiles(
    tmp_path: Path, mode: str, served: str
) -> None:
    fake, state = await u1_applied(tmp_path)
    folder = copy_hub_and_spokes(tmp_path)
    own = GUEST_OVERRIDE.replace("{mode: server, lease: 4h}", mode)
    assert (await run(fake, stated(folder, remove=GUEST, add=own), state)).ok
    edit(folder, SPOKE_FILE, "lease: 4h}", served)
    assert (await run(fake, load(folder), state)).ok
    assert await converged(fake, load(folder), state)
    edit(folder, SPOKE_2_FILE, "10.2.20.1/25", "10.2.77.1/25")
    assert (await run(fake, load(folder), state)).ok
    assert spoke_2_vlan(fake, state, 20)["cidrIp"] == "10.2.77.1"
    edit(folder, SPOKE_2_FILE, mode, "{mode: server, lease: 1h}")
    assert (await run(fake, load(folder), state)).ok
    guest = spoke_2_vlan(fake, state, 20)["dhcp"]
    assert (guest["leaseTimeSeconds"], guest["options"]) == (3600, [])
    assert await converged(fake, load(folder), state)


@pytest.mark.parametrize("mode", ["{mode: off}", "{mode: relay, servers: [10.9.9.9]}"])
@pytest.mark.parametrize("vlan_id", [20, 40], ids=["take-over", "local"])
async def test_a_write_keeps_the_unused_dhcp_settings_of_an_edges_vlan(
    tmp_path: Path, mode: str, vlan_id: int
) -> None:
    fake, state = await u1_applied(tmp_path)
    folder = copy_hub_and_spokes(tmp_path)
    if vlan_id == 20:
        own = GUEST_OVERRIDE.replace("{mode: server, lease: 4h}", mode)
        docs = stated(folder, remove=GUEST, add=own)
    else:
        docs = stated(folder, add=CAMS.replace("pool: ", f"dhcp: {mode}, pool: "))
    assert (await run(fake, docs, state)).ok
    unused: Row = {
        "leaseTimeSeconds": 3600,
        "options": [{"option": 15, "type": "domain", "value": "example.com"}],
    }
    table = spoke_2_vlan(fake, state, vlan_id)["dhcp"]
    assert isinstance(table, dict)
    table |= unused
    assert await converged(fake, docs, state)
    text = (folder / SPOKE_2_FILE).read_text()
    before, stated_on, after = text.rpartition("advertise: true")
    assert stated_on
    _ = (folder / SPOKE_2_FILE).write_text(f"{before}advertise: false{after}")
    assert (await run(fake, load(folder), state)).ok
    row = spoke_2_vlan(fake, state, vlan_id)
    assert row["advertise"] is False
    assert isinstance(row["dhcp"], dict)
    assert {key: row["dhcp"][key] for key in unused} == unused
    assert await converged(fake, load(folder), state)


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


async def test_adding_a_profile_vlan_with_the_id_of_a_local_one_is_refused(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    ui_add_edge_only(fake, state, vlan_id=40)
    folder = copy_hub_and_spokes(tmp_path)
    add_lab_vlan(folder)
    since = len(fake.calls)
    assert (await run(fake, load(folder), state)).refused == (
        "refused: profiles/ut1-spoke.yaml:vlans.40: adding VLAN 40 (lab) is refused"
        " while edge ut1-spoke-2 has local VLAN 40 (edgeonly) with the same VLAN ID in"
        " the VCO, which would turn the local VLAN into a take-over of the profile's;"
        " remove it from the edge first"
    )
    assert writes(fake, since) == []


def name_refused(vlan_id: int, name: str, local: str = "cams") -> str:
    return (
        f"refused: profiles/ut1-spoke.yaml:vlans.{vlan_id}.name: the name {name} is"
        f" refused while edge ut1-spoke-2 has local VLAN 40 ({local}), because the VCO"
        " would then refuse every write of the edge's settings; roll the edge back"
        " or rename the local VLAN in the VCO first"
    )


@pytest.mark.parametrize("name", ["cams", "CAMS"])
@pytest.mark.parametrize("vlan_id", [20, 50])
async def test_a_profile_vlan_does_not_get_the_name_of_an_edges_local_vlan(
    tmp_path: Path, vlan_id: int, name: str
) -> None:
    fake, state = await u1_applied(tmp_path)
    ui_add_edge_only(fake, state, name="cams", vlan_id=40)
    folder = copy_hub_and_spokes(tmp_path)
    name_profile_vlan(folder, vlan_id, name)
    since = len(fake.calls)
    refused = (await run(fake, load(folder), state)).refused
    assert refused == name_refused(vlan_id, name)
    assert writes(fake, since) == []


async def test_a_name_that_a_local_vlan_already_shares_does_not_refuse_another_change(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    ui_add_edge_only(fake, state, name="Guest", vlan_id=40)
    folder = copy_hub_and_spokes(tmp_path)
    edit(folder, SPOKE_FILE, "lease: 4h", "lease: 12h")
    assert (await run(fake, load(folder), state)).refused is None
    guest = row_named(spoke_networks(fake), "guest")
    assert guest["dhcp"]["leaseTimeSeconds"] == 43200


def rename_guest_to_cams(networks: list[Row]) -> None:
    row_named(networks, "guest")["name"] = "cams"


def rename_corp_to_cams(networks: list[Row]) -> None:
    row_named(networks, "corp")["name"] = "cams"


def edge_first(local: str, theirs: str) -> str:
    vlan_id = local.partition(" ")[0]
    return (
        f"refused: {SPOKE_2_FILE}:local_vlans.{vlan_id}: edge ut1-spoke-2 cannot have"
        f" local VLAN {local} while profile ut1-spoke still has VLAN {theirs}: this run"
        f" writes the edge first; remove VLAN {theirs} in a run before"
    )


def name_in_the_vco(vlan_id: int, file: str = "ut1-spoke-2") -> str:
    return (
        f"refused: edges/{file}.yaml:local_vlans.40: profile ut1-spoke has VLAN"
        f" {vlan_id} (cams) in the VCO, which refuses every write of the edge's"
        " settings while local VLAN 40 (cams) has the same name; "
    )


SETTLE_GUEST: Final = (
    "settle VLAN 20 (cams) of the profile with adopt or rollback first"
)


def roll_back_first(vlan: str, file: str = "ut1-spoke-2") -> str:
    return (
        f"take edge {file}'s changes out of the files and roll VLAN {vlan} back first"
    )


ID_IN_THE_VCO: Final = (
    "refused: edges/ut1-spoke-2.yaml:local_vlans.40: profile ut1-spoke has VLAN 40 (x)"
    " in the VCO, so the edge cannot have local VLAN 40 (cams); "
)


@pytest.mark.parametrize(
    ("outside", "refused"),
    [
        (rename_guest_to_cams, name_in_the_vco(20) + SETTLE_GUEST),
        (
            add_beside_voice(77, "cams"),
            name_in_the_vco(77) + roll_back_first("77 (cams)"),
        ),
        (add_beside_voice(40, "x"), ID_IN_THE_VCO + roll_back_first("40 (x)")),
    ],
    ids=["renamed", "added name", "added ID"],
)
@pytest.mark.parametrize("profile", ["changed", "unchanged", "held"])
async def test_a_local_vlan_is_not_added_beside_one_the_profile_got_in_the_vco(
    tmp_path: Path, outside: Callable[[list[Row]], None], refused: str, profile: str
) -> None:
    fake, state = await u1_applied(tmp_path)
    in_the_vco(fake, state, outside)
    folder = copy_hub_and_spokes(tmp_path)
    append(folder, CAMS)
    if profile != "unchanged":
        edit(folder, SPOKE_FILE, "lease: 4h", "lease: 12h")
    if profile == "held":
        _ = make_cloud_security_unreadable(fake, SPOKE.name)
    since = len(fake.calls)
    assert (await run(fake, load(folder), state)).refused == refused
    assert writes(fake, since) == []


@pytest.mark.parametrize("edge", ["written", "not written"])
async def test_an_edge_is_not_written_beside_a_name_the_profile_got_in_the_vco(
    tmp_path: Path, edge: str
) -> None:
    fake, state, folder = await with_cams(tmp_path)
    in_the_vco(fake, state, rename_guest_to_cams)
    edit(folder, SPOKE_FILE, "lease: 4h", "lease: 12h")
    if edge == "written":
        edit(folder, SPOKE_2_FILE, "10.2.10.1/24", "10.2.10.2/24")
    since = len(fake.calls)
    report = await run(fake, load(folder), state)
    if edge == "written":
        assert report.refused == name_in_the_vco(20) + SETTLE_GUEST
        assert writes(fake, since) == []
    else:
        assert report.refused is None
        assert sent_modules(fake, since) == [spoke_settings(fake)["id"]]


async def test_an_edge_that_only_loses_a_removed_vlan_does_not_refuse_the_run(
    tmp_path: Path,
) -> None:
    fake, state, folder = await with_cams(tmp_path)
    in_the_vco(fake, state, rename_corp_to_cams)
    remove_guest(folder)
    since = len(fake.calls)
    report = await run(fake, load(folder), state)
    assert report.refused is None
    assert report.executed is not None
    assert report.executed.stop is None
    assert sent_modules(fake, since) == [spoke_settings(fake)["id"]]


async def test_a_local_vlan_is_added_once_the_name_of_the_profiles_is_rolled_back(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    in_the_vco(fake, state, rename_guest_to_cams)
    docs = stated(copy_hub_and_spokes(tmp_path), add=CAMS)
    renamed = Named(SPOKE, ("vlans", "20", "name"))
    assert (await rolled(fake, docs, state, renamed)).refused is None
    assert (await run(fake, docs, state)).ok
    assert await converged(fake, docs, state)


@pytest.mark.parametrize(("vlan_id", "name"), [(77, "cams"), (40, "x")])
async def test_a_local_vlan_is_added_once_the_profiles_is_rolled_back(
    tmp_path: Path, vlan_id: int, name: str
) -> None:
    fake, state = await u1_applied(tmp_path)
    in_the_vco(fake, state, add_beside_voice(vlan_id, name))
    folder = copy_hub_and_spokes(tmp_path)
    added = Named(SPOKE, ("vlans", str(vlan_id)))
    assert (await rolled(fake, load(folder), state, added)).ok
    docs = stated(folder, add=CAMS)
    assert (await run(fake, docs, state)).ok
    assert await converged(fake, docs, state)


async def test_an_edge_with_a_local_vlan_is_written_once_the_profiles_is_rolled_back(
    tmp_path: Path,
) -> None:
    fake, state, folder = await with_cams(tmp_path)
    in_the_vco(fake, state, add_beside_voice(77, "cams"))
    before = load(folder)
    edit(folder, SPOKE_2_FILE, "10.2.10.1/24", "10.2.10.2/24")
    docs = load(folder)
    refused = (await run(fake, docs, state)).refused
    assert refused == name_in_the_vco(77) + roll_back_first("77 (cams)")
    added = Named(SPOKE, ("vlans", "77"))
    assert (await rolled(fake, before, state, added)).ok
    assert (await run(fake, docs, state)).ok
    assert await converged(fake, docs, state)


@pytest.mark.parametrize(
    "local", ["40: {name: lab", "50: {name: other", "50: {name: lab"]
)
@pytest.mark.parametrize("profile", ["only loses it", "changes too"])
async def test_a_local_vlan_takes_what_a_profile_vlan_gives_up_in_one_run(
    tmp_path: Path, local: str, profile: str
) -> None:
    fake, state, folder = await with_lab_on_no_port(tmp_path)
    edit(folder, SPOKE_FILE, NEW_VLAN.format("lab"), "")
    if profile == "changes too":
        edit(folder, SPOKE_FILE, "lease: 4h", "lease: 12h")
    docs = stated(folder, add=CAMS.replace("40: {name: cams", local))
    since = len(fake.calls)
    assert (await run(fake, docs, state)).ok
    assert len(writes(fake, since)) == 2
    assert await converged(fake, docs, state)
    vlan_id, _, name = local.partition(": {name: ")
    assert spoke_2_vlan(fake, state, int(vlan_id))["name"] == name
    assert "lab" not in {row["name"] for row in spoke_networks(fake)}


async def test_a_vlan_goes_before_an_edge_with_its_name_in_the_vco_is_written(
    tmp_path: Path,
) -> None:
    fake, state, folder = await with_lab_on_no_port(tmp_path)
    ui_add_edge_only(fake, state, name="Lab", vlan_id=40)
    edit(folder, SPOKE_FILE, NEW_VLAN.format("lab"), "")
    edit(folder, SPOKE_2_FILE, "10.2.10.1/24", "10.2.10.2/24")
    since = len(fake.calls)
    report = await run(fake, load(folder), state)
    assert report.refused is None
    assert report.executed is not None
    assert report.executed.stop is None
    assert len(writes(fake, since)) == 2


async def test_a_run_stopped_after_a_profile_gives_up_a_vlan_resumes(
    tmp_path: Path,
) -> None:
    fake, state, folder = await with_lab_on_no_port(tmp_path)
    edit(folder, SPOKE_FILE, NEW_VLAN.format("lab"), "")
    docs = stated(folder, add=CAMS.replace("cams", "lab"))
    first = await run(fake, docs, state, limit=1)
    assert first.executed is not None
    assert first.executed.done == 1
    assert 50 not in {row["vlanId"] for row in spoke_networks(fake)}
    assert (await run(fake, docs, state)).ok
    assert await converged(fake, docs, state)


SPOKE_3: Final = ResourceKey("Edge", "ut1-spoke-3")
ON_LAB: Final = "{mode: access, vlan: 50}"
HUB_FILE: Final = "profiles/ut1-hub.yaml"
AS_HUB: Final = "vpn: {hubs: [ut1-spoke-3]}"


async def with_spoke_3(
    tmp_path: Path, port: str, *, name: str = "GE1", is_hub: bool = False
) -> tuple[FakeVco, Path, Path]:
    fake, state, folder = await with_lab_on_no_port(tmp_path)
    add_spoke_3(folder)
    edit(folder, SPOKE_3_FILE, f"  {name}: {{}}\n", "")
    append(folder, own_port(port).replace("GE1", name), to=PurePosixPath(SPOKE_3_FILE))
    if is_hub:
        edit(folder, HUB_FILE, "vpn: {}", AS_HUB)
    assert (await run(fake, load(folder), state)).ok
    drop(folder, SPOKE_3_FILE)
    edit(folder, SPOKE_FILE, NEW_VLAN.format("lab"), "")
    if is_hub:
        edit(folder, HUB_FILE, AS_HUB, "vpn: {}")
    return fake, state, folder


def deletions_and_writes(fake: FakeVco, since: int) -> list[str]:
    return [m for m in writes(fake, since) if m in {DELETE_EDGE, UPDATE}]


MAY_CARRY: Final = [
    ("GE1", ON_LAB, True),
    ("GE1", "{mode: disabled}", True),
    ("GE1", CORP, False),
    ("GE3", "{mode: wan, addressing: dhcp, advertise: false}", False),
]


@pytest.mark.parametrize(("name", "port", "may_carry"), MAY_CARRY)
async def test_an_edge_whose_port_may_carry_a_removed_vlan_is_deleted_first(
    tmp_path: Path, name: str, port: str, *, may_carry: bool
) -> None:
    fake, state, folder = await with_spoke_3(tmp_path, port, name=name)
    edit(folder, SPOKE_FILE, "lease: 4h", "lease: 12h")
    docs = retiring(load(folder), SPOKE_3)
    since = len(fake.calls)
    report = await run(fake, docs, state)
    assert report.ok, render_report(report)
    order = [DELETE_EDGE, UPDATE] if may_carry else [UPDATE, DELETE_EDGE]
    assert deletions_and_writes(fake, since) == order
    assert 50 not in {row["vlanId"] for row in spoke_networks(fake)}
    assert await converged(fake, docs, state)


async def test_a_profile_made_beside_an_edge_deleted_first_is_filled_after_it_is_made(
    tmp_path: Path,
) -> None:
    fake, state, folder = await with_spoke_3(tmp_path, ON_LAB)
    edit(folder, SPOKE_FILE, "lease: 4h", "lease: 12h")
    text = (folder / HUB_FILE).read_text().replace("ut1-hub", "ut1-branch")
    _ = (folder / "profiles/ut1-branch.yaml").write_text(text)
    docs = retiring(load(folder), SPOKE_3)
    report = await run(fake, docs, state)
    assert report.ok, render_report(report)
    steps = render_report(report).splitlines()
    assert steps.index("remove") < steps.index("build")
    assert await converged(fake, docs, state)


async def test_a_deleted_edge_that_also_takes_the_removed_vlan_over_goes_last(
    tmp_path: Path,
) -> None:
    fake, state, folder = await with_lab_on_no_port(tmp_path)
    add_spoke_3(folder)
    edit(folder, SPOKE_3_FILE, "  GE1: {}\n", "")
    edit(folder, SPOKE_3_FILE, GUEST, "")
    own = f"{GUEST_OVERRIDE}  interfaces:\n    GE1: {{mode: access, vlan: 20}}\n"
    append(folder, own, to=PurePosixPath(SPOKE_3_FILE))
    assert (await run(fake, load(folder), state)).ok
    drop(folder, SPOKE_3_FILE)
    remove_guest(folder)
    edit(folder, SPOKE_FILE, "lease: 24h}\n  30:", "lease: 12h}\n  30:")
    docs = retiring(load(folder), SPOKE_3)
    since = len(fake.calls)
    report = await run(fake, docs, state)
    assert report.ok, render_report(report)
    assert deletions_and_writes(fake, since)[-1] == DELETE_EDGE


@pytest.mark.parametrize("name", ["40: {name: lab", "50: {name: other"])
async def test_an_edge_takes_a_vlan_that_the_port_of_a_deleted_one_carries(
    tmp_path: Path, name: str
) -> None:
    fake, state, folder = await with_spoke_3(tmp_path, ON_LAB)
    docs = retiring(stated(folder, add=CAMS.replace("40: {name: cams", name)), SPOKE_3)
    since = len(fake.calls)
    report = await run(fake, docs, state)
    assert report.ok, render_report(report)
    assert deletions_and_writes(fake, since) == [DELETE_EDGE, UPDATE, UPDATE]
    assert await converged(fake, docs, state)


async def test_an_edge_that_a_resource_refers_to_is_not_deleted_before_a_vlan(
    tmp_path: Path,
) -> None:
    fake, state, folder = await with_spoke_3(tmp_path, ON_LAB, is_hub=True)
    edit(folder, SPOKE_FILE, "lease: 4h", "lease: 12h")
    since = len(fake.calls)
    docs = retiring(load(folder), SPOKE_3)
    assert (await run(fake, docs, state)).refused == (
        "refused: profiles/ut1-spoke.yaml:vlans.50: removing VLAN 50 (lab) is refused"
        " while port GE1 of edge ut1-spoke-3 carries it in the VCO, which refuses the"
        " change; this run cannot delete the edge first, as it is used by Profile"
        " ut1-hub; delete it in a run before"
    )
    assert writes(fake, since) == []


async def test_a_disabled_port_without_the_vlan_does_not_refuse_the_run(
    tmp_path: Path,
) -> None:
    fake, state, folder = await with_spoke_3(tmp_path, "{mode: disabled}", is_hub=True)
    edit(folder, SPOKE_FILE, "lease: 4h", "lease: 12h")
    docs = retiring(load(folder), SPOKE_3)
    report = await run(fake, docs, state)
    assert report.ok, render_report(report)
    assert await converged(fake, docs, state)


async def test_a_new_edge_takes_what_a_profile_vlan_gives_up_in_that_run(
    tmp_path: Path,
) -> None:
    fake, state, folder = await with_lab_on_no_port(tmp_path)
    edit(folder, SPOKE_FILE, NEW_VLAN.format("lab"), "")
    add_spoke_3(folder)
    with (folder / SPOKE_3_FILE).open("a") as file:
        _ = file.write(CAMS.replace("cams", "Lab"))
    assert (await run(fake, load(folder), state)).ok
    assert await converged(fake, load(folder), state)


async def test_a_profile_vlan_is_rolled_back_before_a_local_vlan_gets_its_name(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    in_the_vco(fake, state, add_beside_voice(77, "cams"))
    docs = stated(copy_hub_and_spokes(tmp_path), add=CAMS)
    assert (await rolled(fake, docs, state, Named(SPOKE, ("vlans", "77")))).ok
    assert 77 not in {row["vlanId"] for row in spoke_networks(fake)}
    assert (await run(fake, docs, state)).ok
    assert await converged(fake, docs, state)


async def test_a_local_vlan_leaves_a_name_that_the_profile_got_in_the_vco(
    tmp_path: Path,
) -> None:
    fake, state, folder = await with_cams(tmp_path)
    in_the_vco(fake, state, rename_guest_to_cams)
    edit(folder, SPOKE_2_FILE, "name: cams", "name: doors")
    report = await run(fake, load(folder), state)
    assert report.refused is None
    assert report.executed is not None
    assert report.executed.stop is None
    assert spoke_2_vlan(fake, state, 40)["name"] == "doors"


async def test_a_local_vlan_made_in_the_vco_with_a_name_of_the_files_stops_edge_writes(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    folder = copy_hub_and_spokes(tmp_path)
    name_profile_vlan(folder, 20, "cams")
    assert (await run(fake, load(folder), state)).ok
    ui_add_edge_only(fake, state, name="cams", vlan_id=40)
    edit(folder, SPOKE_2_FILE, "10.2.10.1/24", "10.2.10.2/24")
    since = len(fake.calls)
    assert (await run(fake, load(folder), state)).refused == (
        f"{name_in_the_vco(20)}roll the edge back or rename the local VLAN in the VCO"
        " first"
    )
    assert writes(fake, since) == []
    whole = Named(SPOKE_2, ("local_vlans", "40"))
    docs = load(folder)
    assert (await rolled(fake, docs, state, whole)).refused is None
    assert (await run(fake, docs, state)).ok


@pytest.mark.parametrize("held", [False, True])
async def test_a_new_edge_is_not_made_beside_a_name_the_profile_got_in_the_vco(
    tmp_path: Path, *, held: bool
) -> None:
    fake, state = await u1_applied(tmp_path)
    in_the_vco(fake, state, rename_guest_to_cams)
    folder = copy_hub_and_spokes(tmp_path)
    add_spoke_3(folder)
    with (folder / SPOKE_3_FILE).open("a") as file:
        _ = file.write(CAMS)
    if held:
        _ = make_cloud_security_unreadable(fake, SPOKE.name)
    since = len(fake.calls)
    refused = (await run(fake, load(folder), state)).refused
    assert refused == name_in_the_vco(20, "ut1-spoke-3") + SETTLE_GUEST
    assert writes(fake, since) == []


@pytest.mark.parametrize("vlan_id", [20, 50])
async def test_a_profile_vlan_gets_the_name_of_a_local_vlan_in_another_segment(
    tmp_path: Path, vlan_id: int
) -> None:
    fake, state = await u1_applied(tmp_path)
    ui_add_edge_only(fake, state, name="cams", vlan_id=40)
    spoke_2_vlan(fake, state, 40)["segmentId"] = 1
    add_branch_segment(fake, state)
    folder = copy_hub_and_spokes(tmp_path)
    name_profile_vlan(folder, vlan_id, "cams")
    assert (await run(fake, load(folder), state)).refused is None
    assert row_named(spoke_networks(fake), "cams")["vlanId"] == vlan_id


async def with_cams(tmp_path: Path) -> tuple[FakeVco, Path, Path]:
    fake, state = await u1_applied(tmp_path)
    folder = copy_hub_and_spokes(tmp_path)
    assert (await run(fake, stated(folder, add=CAMS), state)).ok
    return fake, state, folder


@pytest.mark.parametrize("vlan_id", [20, 50])
@pytest.mark.parametrize("now", ["", CAMS.replace("cams", "doors")])
async def test_a_profile_vlan_gets_the_name_that_an_edges_local_vlan_gives_up(
    tmp_path: Path, vlan_id: int, now: str
) -> None:
    fake, state, folder = await with_cams(tmp_path)
    edit(folder, SPOKE_2_FILE, CAMS, now)
    name_profile_vlan(folder, vlan_id, "Cams")
    since = len(fake.calls)
    assert (await run(fake, load(folder), state)).ok
    edge = edge_configuration(fake, state, SPOKE_2)
    assert sent_modules(fake, since) == [
        spoke_settings(fake)["id"],
        device_settings_row(fake, edge)["id"],
    ]
    assert await converged(fake, load(folder), state)


@pytest.mark.parametrize("now", ["", CAMS.replace("cams", "doors")])
@pytest.mark.parametrize("held_by", ["edge", "local VLAN"])
async def test_a_local_vlan_whose_new_name_is_held_still_has_its_name(
    tmp_path: Path, now: str, held_by: str
) -> None:
    fake, state, folder = await with_cams(tmp_path)
    if held_by == "edge":
        make_segments_unreadable(fake, SPOKE_2.name)
    else:
        spoke_2_vlan(fake, state, 40)["dhcp"]["leaseTimeSeconds"] = "soon"
    edit(folder, SPOKE_2_FILE, CAMS, now)
    name_profile_vlan(folder, 20, "cams")
    since = len(fake.calls)
    assert (await run(fake, load(folder), state)).refused == name_refused(20, "cams")
    assert writes(fake, since) == []


async def test_a_local_vlan_named_in_the_vco_keeps_that_name_as_its_address_is_written(
    tmp_path: Path,
) -> None:
    fake, state, folder = await with_cams(tmp_path)
    spoke_2_vlan(fake, state, 40)["name"] = "doors"
    edit(folder, SPOKE_2_FILE, "10.2.40.1/26", "10.2.40.2/26")
    name_profile_vlan(folder, 20, "doors")
    since = len(fake.calls)
    refused = (await run(fake, load(folder), state)).refused
    assert refused == name_refused(20, "doors", local="doors")
    assert writes(fake, since) == []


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


@pytest.mark.parametrize("gone", ["another ID", "removed"])
async def test_a_vlan_with_a_setting_changed_outside_does_not_leave_the_files(
    tmp_path: Path, gone: str
) -> None:
    fake, state = await u1_applied(tmp_path)
    spoke_2_vlan(fake, state, 20)["cidrIp"] = "10.2.20.9"
    folder = copy_hub_and_spokes(tmp_path)
    if gone == "removed":
        remove_guest_vlan(folder)
        remove_guest_addresses(folder, *SPOKE_EDGE_FILES)
    else:
        renumber(folder, corp=10, guest=21)
    since = len(fake.calls)
    assert (await run(fake, load(folder), state)).refused == (
        "refused: Edge ut1-spoke-2 vlans.20.address: last applied, files and VCO all"
        " differ; put VLAN 20 back in the files, settle it with adopt or rollback, then"
        " remove it or change its ID"
    )
    assert writes(fake, since) == []


@pytest.mark.parametrize("now", ["taken over", "shared"])
async def test_a_vlan_changed_outside_that_stays_in_the_files_is_a_plain_conflict(
    tmp_path: Path, now: str
) -> None:
    fake, state = await u1_applied(tmp_path)
    spoke_2_vlan(fake, state, 20)["cidrIp"] = "10.2.20.9"
    folder = copy_hub_and_spokes(tmp_path)
    if now == "taken over":
        docs = stated(folder, remove=GUEST, add=GUEST_OVERRIDE)
    else:
        guest = "name: guest\n    segment: Global Segment\n    addressing: "
        shared = f"{guest}{{mode: shared, address: 172.16.20.1/24}}"
        edit(folder, SPOKE_FILE, f"{guest}{{mode: per_edge}}", shared)
        remove_guest_addresses(folder, *SPOKE_EDGE_FILES)
        docs = load(folder)
    assert (await run(fake, docs, state)).refused == (
        "refused: Edge ut1-spoke-2 vlans.20.address: last applied, files and VCO all"
        " differ"
    )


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


async def test_a_vlan_gets_another_id_once_the_edge_gives_its_take_over_back(
    tmp_path: Path,
) -> None:
    fake, state, folder = await guest_taken_over(tmp_path)
    edit(folder, SPOKE_2_FILE, GUEST_OVERRIDE, "")
    edit(folder, SPOKE_2_FILE, "vlans:\n", f"vlans:\n{GUEST}")
    assert (await run(fake, load(folder), state)).ok
    edit(folder, SPOKE_2_FILE, GUEST, "")
    append(folder, GUEST_OVERRIDE)
    renumber(folder, corp=10, guest=21)
    assert (await run(fake, load(folder), state)).ok
    assert await converged(fake, load(folder), state)
    assert spoke_2_vlan(fake, state, 21)["override"] is True
    assert 20 not in spoke_vlans(fake, state, SPOKE_2)


async def test_a_vlan_gets_another_id_once_the_edges_own_port_is_off_it(
    tmp_path: Path,
) -> None:
    fake, state, folder = await with_own_port(tmp_path, ON_GUEST)
    edit(folder, SPOKE_2_FILE, ON_GUEST, own_port("{mode: access, vlan: 30}"))
    assert (await run(fake, load(folder), state)).ok
    edit(folder, SPOKE_2_FILE, own_port("{mode: access, vlan: 30}"), ON_GUEST)
    renumber(folder, corp=10, guest=21)
    assert (await run(fake, load(folder), state)).ok
    assert await converged(fake, load(folder), state)
    assert spoke_2_port_vlans(fake, state) == [21]


ON_GUEST: Final = own_port("{mode: access, vlan: 20}")
GUEST_UNTAGGED: Final = "{mode: trunk, vlans: [10, 20], untagged: 20}"
CORP_OVERRIDE: Final = (
    "overrides:\n  vlans:\n    10: {address: 10.2.10.1/25, advertise: true}\n"
)


async def with_own_port(tmp_path: Path, port: str) -> tuple[FakeVco, Path, Path]:
    fake, state = await u1_applied(tmp_path)
    folder = copy_hub_and_spokes(tmp_path)
    edit(folder, SPOKE_2_FILE, "  GE1: {}\n", "")
    assert (await run(fake, stated(folder, add=port), state)).ok
    return fake, state, folder


async def with_disabled_port(
    tmp_path: Path, on_profile: str
) -> tuple[FakeVco, Path, Path]:
    fake, state = await u1_applied(tmp_path)
    folder = copy_hub_and_spokes(tmp_path)
    edit(folder, SPOKE_FILE, "{mode: access, vlan: 10}", on_profile)
    assert (await run(fake, load(folder), state)).ok
    edit(folder, SPOKE_2_FILE, "  GE1: {}\n", "")
    docs = stated(folder, add=own_port("{mode: disabled}"))
    assert (await run(fake, docs, state)).ok
    return fake, state, folder


def spoke_2_port_vlans(fake: FakeVco, state: Path) -> Json:
    return row_named(spoke_2_lan(fake, state)["interfaces"], "GE1")["vlanIds"]


@pytest.mark.parametrize("change", ["removed", "another ID"])
@pytest.mark.parametrize("disabled", [False, True])
async def test_a_vlan_that_an_edges_own_port_carries_is_not_taken_away(
    tmp_path: Path, change: str, *, disabled: bool
) -> None:
    if disabled:
        on_guest = "{mode: access, vlan: 20}"
        fake, state, folder = await with_disabled_port(tmp_path, on_guest)
        edit(folder, SPOKE_FILE, on_guest, "{mode: access, vlan: 10}")
    else:
        fake, state, folder = await with_own_port(tmp_path, ON_GUEST)
    if change == "removed":
        remove_guest_vlan(folder)
        remove_guest_addresses(folder, *SPOKE_EDGE_FILES)
        if not disabled:
            edit(folder, SPOKE_2_FILE, "vlan: 20", "vlan: 10")
    else:
        renumber(folder, corp=10, guest=21)
    since = len(fake.calls)
    way_out = "give GE1 back" if disabled else "take it off GE1"
    assert (await run(fake, load(folder), state)).refused == (
        "refused: profiles/ut1-spoke.yaml:vlans.20: removing VLAN 20 (guest) is"
        " refused while port GE1 of edge ut1-spoke-2 carries it in the VCO, which"
        f" refuses the change; {way_out} on the edge first"
    )
    assert writes(fake, since) == []


async def test_a_vlan_is_removed_once_the_edge_gives_its_disabled_port_back(
    tmp_path: Path,
) -> None:
    on_guest = "{mode: access, vlan: 20}"
    fake, state, folder = await with_disabled_port(tmp_path, on_guest)
    edit(folder, SPOKE_2_FILE, own_port("{mode: disabled}"), "")
    edit(folder, SPOKE_2_FILE, "  GE2: {}\n", "  GE1: {}\n  GE2: {}\n")
    assert (await run(fake, load(folder), state)).ok
    edit(folder, SPOKE_FILE, on_guest, "{mode: access, vlan: 10}")
    remove_guest_vlan(folder)
    remove_guest_addresses(folder, *SPOKE_EDGE_FILES)
    assert (await run(fake, load(folder), state)).ok
    assert await converged(fake, load(folder), state)
    assert 20 not in spoke_vlans(fake, state, SPOKE_2)


@pytest.mark.parametrize("use", ["take-over", "own port", "untagged", "disabled port"])
async def test_two_vlans_trade_names_and_settings_under_an_edge_that_uses_one(
    tmp_path: Path, use: str
) -> None:
    match use:
        case "take-over":
            fake, state = await u1_applied(tmp_path)
            folder = copy_hub_and_spokes(tmp_path)
            corp = "  10: {address: 10.2.10.1/24}\n"
            docs = stated(folder, remove=corp, add=CORP_OVERRIDE)
            assert (await run(fake, docs, state)).ok
        case "own port":
            fake, state, folder = await with_own_port(tmp_path, ON_GUEST)
        case "untagged":
            trunk = own_port("{mode: trunk, vlans: [10, 20], untagged: 10}")
            fake, state, folder = await with_own_port(tmp_path, trunk)
        case _:
            fake, state, folder = await with_disabled_port(tmp_path, GUEST_UNTAGGED)
    before = deepcopy(spoke_vlans(fake, state, SPOKE_2))
    ports = deepcopy(spoke_2_lan(fake, state).get("interfaces"))
    trade_vlans(folder, 10, 20, SPOKE_FILE)
    since = len(fake.calls)
    assert (await run(fake, load(folder), state)).ok
    assert sent_modules(fake, since) == [spoke_settings(fake)["id"]]
    after = spoke_vlans(fake, state, SPOKE_2)
    assert (after[10]["name"], after[20]["name"]) == ("guest", "corp")
    for vlan_id, row in before.items():
        kept = ("vlanId", "cidrIp", "cidrPrefix", "override")
        assert [after[vlan_id][key] for key in kept] == [row[key] for key in kept]
    assert spoke_2_lan(fake, state).get("interfaces") == ports
    assert await converged(fake, load(folder), state)


@pytest.mark.parametrize("guest", [10, 21])
async def test_a_take_over_follows_its_vlan_to_another_id_as_the_old_one_stays(
    tmp_path: Path, guest: int
) -> None:
    fake, state, folder = await guest_taken_over(tmp_path)
    renumber(folder, corp=20, guest=guest)
    assert (await run(fake, load(folder), state)).ok
    rows = spoke_vlans(fake, state, SPOKE_2)
    assert {n: row["name"] for n, row in rows.items() if row["override"]} == {
        guest: "guest"
    }
    assert await converged(fake, load(folder), state)


async def test_a_vlan_takes_the_id_of_a_removed_one_that_an_edge_gives_back(
    tmp_path: Path,
) -> None:
    fake, state, folder = await guest_taken_over(tmp_path)
    edit(folder, SPOKE_2_FILE, GUEST_OVERRIDE, "")
    remove_guest_vlan(folder)
    remove_guest_addresses(folder, SPOKE_EDGE_FILES[0])
    renumber(folder, corp=20, guest=20)
    assert (await run(fake, load(folder), state)).ok
    row = spoke_2_vlan(fake, state, 20)
    assert (row["name"], row["override"]) == ("corp", False)
    assert await converged(fake, load(folder), state)


@pytest.mark.parametrize(
    ("before", "now"),
    [
        ("{mode: access, vlan: 20}", "{mode: access, vlan: 10}"),
        ("{mode: access, vlan: 20}", "{mode: access, vlan: 30}"),
        ("{mode: trunk, vlans: [20, 30]}", "{mode: trunk, vlans: [10]}"),
        (GUEST_UNTAGGED, "{mode: trunk, vlans: [10, 20], untagged: 10}"),
        (GUEST_UNTAGGED, "{mode: trunk, vlans: [10, 20], untagged: drop}"),
    ],
)
async def test_an_edges_own_port_changes_as_two_vlans_trade_names_and_settings(
    tmp_path: Path, before: str, now: str
) -> None:
    fake, state, folder = await with_own_port(tmp_path, own_port(before))
    trade_vlans(folder, 10, 20, SPOKE_FILE)
    edit(folder, SPOKE_2_FILE, own_port(before), own_port(now))
    assert (await run(fake, load(folder), state)).ok
    assert await converged(fake, load(folder), state)


@pytest.mark.parametrize("own", ["take-over", "port"])
async def test_a_vlan_that_an_edge_takes_over_or_carries_is_renamed(
    tmp_path: Path, own: str
) -> None:
    if own == "port":
        fake, state, folder = await with_own_port(tmp_path, ON_GUEST)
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


async def test_a_vlan_an_edge_gives_back_is_removed_beside_one_added_in_the_vco(
    tmp_path: Path,
) -> None:
    fake, state, folder = await guest_taken_over(tmp_path)
    add_outside_vlan(fake, state)
    edit(folder, SPOKE_2_FILE, GUEST_OVERRIDE, "")
    remove_guest_vlan(folder)
    remove_guest_addresses(folder, SPOKE_EDGE_FILES[0])
    since = len(fake.calls)
    report = await run(fake, load(folder), state)
    assert report.refused is None
    assert report.executed is not None
    assert report.executed.stop is None
    assert len(writes(fake, since)) == 2
    assert 20 not in spoke_vlans(fake, state, SPOKE_2)
    names = {row["name"] for row in spoke_networks(fake)}
    assert "extra" in names
    assert "guest" not in names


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
