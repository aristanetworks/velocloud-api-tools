from pathlib import Path
from typing import Final

import pytest
from execute_helpers import (
    converged,
    make_cloud_security_unreadable,
    run,
    u1_applied,
    writes,
)
from fake_vco import UPDATE, FakeVco
from held_vlan_helpers import (
    HELD_WITH,
    SPOKE_3_FILE,
    add_spoke_3,
    make_readable,
    remove_guest,
)
from pyvelo.core.json import ABSENT, Json
from pyvelo.manage.compare import FieldChange, FieldOutcome
from pyvelo.manage.draft.planning import draft_plan
from pyvelo.manage.flatten import Flat
from pyvelo.manage.local_vlan_waits import (
    KeptVlan,
    by_name,
    local_vlans_waiting,
)
from pyvelo.manage.model.common import GLOBAL_SEGMENT
from pyvelo.manage.plan import Plan
from pyvelo.manage.run_report import RunReport, render_report
from pyvelo.manage.schedule import Schedule
from pyvelo.manage.steps import Hold, HoldCause, KeptWith, WaitedVlan
from schedule_edits import SPOKE_FILE
from schedule_helpers import SPOKE, SPOKE_2, copy_hub_and_spokes, edit, load
from vlan_override_helpers import (
    SPOKE_2_FILE,
    append,
    spoke_2_lan,
    spoke_2_networks,
)

OWN_GE2: Final = "overrides:\n  interfaces:\n    GE2: {{mode: access, vlan: {}}}\n"


def local(**vlans: int) -> str:
    rows = (
        f"  {number}: {{name: {name}, address: 10.2.{number + 50}.1/26,"
        " advertise: true}\n"
        for name, number in vlans.items()
    )
    return f"local_vlans:\n{''.join(rows)}"


def rows(fake: FakeVco, state: Path) -> dict[int, str]:
    return {row["vlanId"]: row["name"] for row in spoke_2_networks(fake, state)}


def waits(setting: str, vlan: str = "VLAN 20 (guest)", change: str = "removal") -> str:
    return (
        f"? Edge ut1-spoke-2 {setting}: waits while Profile ut1-spoke keeps {vlan},"
        f" whose {change} is held with {HELD_WITH}\n"
    )


def give_voice_id_31(files: Path) -> None:
    edit(files, SPOKE_FILE, "  30:\n", "  31:\n")
    edit(files, SPOKE_FILE, "[10, 20, 30]", "[10, 20, 31]")


def stuck(entry: str) -> str:
    return (
        f"Edge ut1-spoke-2: stuck: the files change {entry}, which waits until Profile"
        " ut1-spoke can be written\n"
    )


async def held_run(fake: FakeVco, files: Path, state: Path) -> tuple[RunReport, Json]:
    provider = make_cloud_security_unreadable(fake, SPOKE.name)
    report = await run(fake, load(files), state)
    assert report.refused is None
    assert report.executed is not None
    assert report.executed.stop is None
    assert not report.ok
    return report, provider


async def finishes(fake: FakeVco, files: Path, state: Path, provider: Json) -> None:
    make_readable(fake, provider)
    assert (await run(fake, load(files), state)).ok
    assert await converged(fake, load(files), state)


@pytest.mark.parametrize(
    ("name", "vlan_id"), [("cams", 20), ("guest", 20), ("guest", 50), ("Guest", 50)]
)
async def test_a_local_vlan_waits_for_the_name_and_id_of_a_vlan_the_profile_keeps(
    tmp_path: Path, name: str, vlan_id: int
) -> None:
    fake, state = await u1_applied(tmp_path)
    files = copy_hub_and_spokes(tmp_path)
    remove_guest(files)
    append(files, local(**{name: vlan_id}))
    edit(files, SPOKE_2_FILE, "10.2.10.1/24", "10.2.11.1/24")
    since = len(fake.calls)
    report, provider = await held_run(fake, files, state)
    assert writes(fake, since) == [UPDATE]
    assert rows(fake, state) == {10: "corp", 20: "guest", 30: "voice"}
    assert spoke_2_networks(fake, state)[0]["cidrIp"] == "10.2.11.1"
    text = render_report(report)
    assert waits(f"local_vlans.{vlan_id}.name") in text
    assert stuck(f"local_vlans.{vlan_id}") in text
    await finishes(fake, files, state, provider)
    assert rows(fake, state) == {10: "corp", vlan_id: name, 30: "voice"}


@pytest.mark.parametrize("unreadable", ["address", "profile"])
async def test_a_local_vlan_waits_on_an_edge_that_is_not_as_the_files_state_it(
    tmp_path: Path, unreadable: str
) -> None:
    fake, state = await u1_applied(tmp_path)
    files = copy_hub_and_spokes(tmp_path)
    if unreadable == "address":
        spoke_2_networks(fake, state)[1].update({"cidrIp": None, "cidrPrefix": None})
    else:
        for edge in fake.store.edges.values():
            if edge["name"] == SPOKE_2.name:
                edge["licenses"] = [{"name": "first"}, {"name": "second"}]
    remove_guest(files)
    append(files, local(cams=20))
    since = len(fake.calls)
    report, _ = await held_run(fake, files, state)
    assert writes(fake, since) == []
    assert waits("local_vlans.20.name") in render_report(report)


async def test_a_local_vlan_waits_for_the_id_of_a_vlan_that_gets_another_id(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    files = copy_hub_and_spokes(tmp_path)
    give_voice_id_31(files)
    append(files, local(cams=30))
    report, _ = await held_run(fake, files, state)
    assert rows(fake, state) == {10: "corp", 20: "guest", 30: "voice"}
    text = render_report(report)
    assert waits("local_vlans.30.name", "VLAN 30 (voice)") in text


async def test_a_local_vlan_waits_for_the_name_that_a_profile_vlan_gives_up(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    files = copy_hub_and_spokes(tmp_path)
    edit(files, SPOKE_FILE, "name: guest", "name: visitors")
    append(files, local(Guest=40))
    since = len(fake.calls)
    report, provider = await held_run(fake, files, state)
    assert writes(fake, since) == []
    text = render_report(report)
    assert waits("local_vlans.40.name", change="new name") in text
    assert stuck("local_vlans.40") in text
    await finishes(fake, files, state, provider)
    assert rows(fake, state) == {10: "corp", 20: "visitors", 30: "voice", 40: "Guest"}


@pytest.mark.parametrize(
    ("segment", "waiting"), [("Branch", []), (GLOBAL_SEGMENT, [40])]
)
def test_a_local_vlan_waits_only_for_a_name_in_its_own_segment(
    tmp_path: Path, segment: str, waiting: list[int]
) -> None:
    files = copy_hub_and_spokes(tmp_path)
    append(files, local(guests=40))
    edge = load(files).edges[SPOKE_2.name]
    vlan = WaitedVlan(20, "Guests", segment, "new name")
    kept = {20: KeptVlan(vlan, ("vlans", "20", "name"))}
    found = local_vlans_waiting(edge, kept, by_name(kept))
    assert [vlan_id for vlan_id, _ in found] == waiting


async def test_only_the_port_that_carries_a_waiting_local_vlan_waits_with_it(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    files = copy_hub_and_spokes(tmp_path)
    remove_guest(files)
    for port in ("GE1", "GE2"):
        edit(files, SPOKE_2_FILE, f"  {port}: {{}}\n", "")
    append(files, local(cams=20, doors=41) + OWN_GE2.format(20))
    append(files, "    GE1: {mode: access, vlan: 41}\n")
    report, provider = await held_run(fake, files, state)
    assert rows(fake, state) == {10: "corp", 20: "guest", 30: "voice", 41: "doors"}
    ports = spoke_2_lan(fake, state)["interfaces"]
    assert [(port["name"], port["vlanIds"]) for port in ports] == [("GE1", [41])]
    text = render_report(report)
    assert stuck("overrides.interfaces.GE2") in text
    assert "doors" not in "".join(
        line for line in text.splitlines() if line.startswith(("?", "Edge"))
    )
    await finishes(fake, files, state, provider)


@pytest.mark.parametrize("new", ["cams", "Cams"])
async def test_a_local_vlan_waits_for_the_name_that_a_waiting_one_still_has(
    tmp_path: Path, new: str
) -> None:
    fake, state = await u1_applied(tmp_path)
    files = copy_hub_and_spokes(tmp_path)
    append(files, local(cams=40))
    assert (await run(fake, load(files), state)).ok
    remove_guest(files)
    edit(files, SPOKE_2_FILE, local(cams=40), local(guest=40, **{new: 41}))
    report, provider = await held_run(fake, files, state)
    assert rows(fake, state) == {10: "corp", 20: "guest", 30: "voice", 40: "cams"}
    text = render_report(report)
    assert stuck("local_vlans.40") in text
    assert stuck("local_vlans.41") in text
    await finishes(fake, files, state, provider)


async def test_a_local_vlan_is_renamed_while_a_new_one_with_its_old_name_waits(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    files = copy_hub_and_spokes(tmp_path)
    append(files, local(cams=40))
    assert (await run(fake, load(files), state)).ok
    remove_guest(files)
    edit(files, SPOKE_2_FILE, local(cams=40), local(cams=20, doors=40))
    report, provider = await held_run(fake, files, state)
    assert rows(fake, state) == {10: "corp", 20: "guest", 30: "voice", 40: "doors"}
    assert stuck("local_vlans.20") in render_report(report)
    await finishes(fake, files, state, provider)


async def test_a_local_vlan_stays_while_the_port_that_leaves_it_waits(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    files = copy_hub_and_spokes(tmp_path)
    edit(files, SPOKE_2_FILE, "  GE2: {}\n", "")
    append(files, local(old=41) + OWN_GE2.format(41))
    assert (await run(fake, load(files), state)).ok
    remove_guest(files)
    edit(files, SPOKE_2_FILE, local(old=41), local(cams=20))
    edit(files, SPOKE_2_FILE, "vlan: 41", "vlan: 20")
    report, provider = await held_run(fake, files, state)
    assert rows(fake, state) == {10: "corp", 20: "guest", 30: "voice", 41: "old"}
    (port,) = spoke_2_lan(fake, state)["interfaces"]
    assert port["vlanIds"] == [41]
    assert stuck("local_vlans.41") in render_report(report)
    await finishes(fake, files, state, provider)


async def test_a_new_edge_whose_local_vlan_needs_a_name_not_yet_given_up_is_refused(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    files = copy_hub_and_spokes(tmp_path)
    edit(files, SPOKE_FILE, "name: guest", "name: visitors")
    add_spoke_3(files)
    with (files / SPOKE_3_FILE).open("a") as file:
        _ = file.write(local(Guest=40))
    _ = make_cloud_security_unreadable(fake, SPOKE.name)
    since = len(fake.calls)
    assert (await run(fake, load(files), state)).refused == (
        f"refused: {SPOKE_3_FILE}:local_vlans.40: profile ut1-spoke keeps VLAN 20"
        " (guest), whose new name is held, and this edge is new; make the profile"
        " readable first"
    )
    assert writes(fake, since) == []


async def test_a_new_edge_with_a_local_vlan_that_would_wait_is_refused(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    files = copy_hub_and_spokes(tmp_path)
    give_voice_id_31(files)
    add_spoke_3(files)
    with (files / SPOKE_3_FILE).open("a") as file:
        _ = file.write(local(cams=30))
    _ = make_cloud_security_unreadable(fake, SPOKE.name)
    since = len(fake.calls)
    assert (await run(fake, load(files), state)).refused == (
        f"refused: {SPOKE_3_FILE}:local_vlans.30: profile ut1-spoke keeps VLAN 30"
        " (voice), whose removal is held, and this edge is new; make the profile"
        " readable first"
    )
    assert writes(fake, since) == []


def test_a_draft_names_the_profile_that_a_local_vlan_waits_for() -> None:
    path, held_field = ("local_vlans", "20", "name"), ("segments", "a", "firewall")
    change = FieldChange(path, FieldOutcome.HELD, ABSENT, "cams", ABSENT, "no rule")
    vlan = WaitedVlan(20, "guest", GLOBAL_SEGMENT, "removal")
    kept_with = KeptWith(SPOKE, path[:2], waits_for=vlan)
    hold = Hold(
        SPOKE_2, change, HoldCause.KEPT_WITH_OTHER, held_field, kept_with=kept_with
    )
    edited = {SPOKE_2: Flat({}, frozenset())}
    (refused,) = draft_plan(Plan(()), Schedule((), (hold,), ()), edited).refused
    assert refused == (
        "edge ut1-spoke-2: local_vlans[20].name cannot be changed while profile"
        ' ut1-spoke keeps VLAN 20 (guest): its segments["a"].firewall cannot'
        " be read: no rule"
    )
