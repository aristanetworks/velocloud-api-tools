from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Final

import pytest
import yaml
from drift_helpers import adopted, adopted_converge, lines, rolled
from edge_port_helpers import (
    LAN,
    USER_DEFINED,
    WAN,
    Ports,
    edge_folder,
    link,
    link_rows,
    make_links_unreadable,
    port_row,
    refusal,
    with_ports,
    with_ports_applied,
)
from execute_helpers import converged, run, u1_applied, writes
from fake_vco import FakeVco, snapshot_of
from fake_vco_seed import Row
from fill_helpers import row_named
from high_availability_helpers import STATED_PAIR, ui_turns_on
from lag_helpers import (
    MEMBER_ROW,
    lag,
    lag_folder,
    member_names,
    ui_joins,
    with_lags,
    with_lags_applied,
)
from pyvelo.core.json import Json
from pyvelo.manage.adopt import Adopted
from pyvelo.manage.problems import DocumentError
from pyvelo.manage.read import read_snapshot
from pyvelo.manage.selection import Named
from pyvelo.manage.yaml_write import WriteRefused
from schedule_helpers import SPOKE_2, copy_hub_and_spokes, load
from vlan_override_helpers import (
    SPOKE_2_FILE,
    edge_device_settings,
    spoke_2_vlan,
    spoke_profile_family,
    stated,
)

MEMBERS: Final[Ports] = {"LAG1": lag("GE3", "GE4")}
LAG1: Final = Named(SPOKE_2, ("lags", "LAG1"))


def switched_ports(fake: FakeVco, state: Path) -> list[str]:
    lan = edge_device_settings(fake, state)["lan"]
    return [row["name"] for row in lan.get("interfaces", [])]


def is_profiles_row(fake: FakeVco, state: Path, port: str) -> bool:
    made = row_named(spoke_profile_family(fake, state)["routedInterfaces"], port)
    row = port_row(fake, state, port)
    return not row["override"] and all(row[key] == made[key] for key in made)


async def test_a_lag_is_taken_over_and_its_members_hold_only_membership(
    tmp_path: Path,
) -> None:
    fake, state = await with_lags_applied(tmp_path, MEMBERS)
    row = port_row(fake, state, "LAG1")
    assert (row["override"], row["slaveInterfaces"]) == (
        True,
        [{"name": "GE3"}, {"name": "GE4"}],
    )
    assert row["vnfInsertion"] is False
    for port in ("GE3", "GE4"):
        assert port_row(fake, state, port) == MEMBER_ROW | {"name": port}
    assert await converged(fake, with_lags(tmp_path, MEMBERS), state)


@pytest.mark.parametrize(
    ("one", "stored"),
    [
        (WAN, {"disabled": False, "wanOverlay": "AUTO_DISCOVERED", "segmentId": -1}),
        ({"mode": "disabled"}, {"disabled": True}),
        (
            {**LAN, "members": ["GE3"]},
            {"disabled": False, "wanOverlay": "DISABLED", "segmentId": 0},
        ),
    ],
    ids=["no members", "disabled", "lan"],
)
async def test_every_state_of_a_lag_overrides_and_reads_back(
    tmp_path: Path, one: Mapping[str, Json], stored: Row
) -> None:
    fake, state = await with_lags_applied(tmp_path, {"LAG1": one})
    row = port_row(fake, state, "LAG1")
    assert row["override"] is True
    assert {key: row[key] for key in stored} == stored
    assert await converged(fake, with_lags(tmp_path, {"LAG1": one}), state)


async def test_a_member_that_leaves_and_a_lag_left_out_get_the_profiles_rows(
    tmp_path: Path,
) -> None:
    fake, state = await with_lags_applied(tmp_path, MEMBERS)
    fewer = with_lags(tmp_path, {"LAG1": lag("GE4")})
    assert (await run(fake, fewer, state)).ok
    assert is_profiles_row(fake, state, "GE3")
    assert member_names(fake, state, "LAG1") == ["GE4"]
    assert await converged(fake, fewer, state)
    none = load(copy_hub_and_spokes(tmp_path))
    assert (await run(fake, none, state)).ok
    assert is_profiles_row(fake, state, "GE4")
    assert is_profiles_row(fake, state, "LAG1")
    assert await converged(fake, none, state)


async def test_a_member_can_leave_to_be_taken_over_and_come_back(
    tmp_path: Path,
) -> None:
    fake, state = await with_lags_applied(tmp_path, MEMBERS)
    static = with_lags(tmp_path, {"LAG1": lag("GE4")}, {"GE3": LAN})
    assert (await run(fake, static, state)).ok
    row = port_row(fake, state, "GE3")
    assert (row["addressing"]["cidrIp"], row.get("slave", False)) == (
        "192.0.2.9",
        False,
    )
    assert await converged(fake, static, state)
    assert (await run(fake, with_lags(tmp_path, MEMBERS), state)).ok
    assert port_row(fake, state, "GE3") == MEMBER_ROW | {"name": "GE3"}
    assert await converged(fake, with_lags(tmp_path, MEMBERS), state)


async def test_a_member_moves_between_lags_in_one_write(tmp_path: Path) -> None:
    fake, state = await with_lags_applied(tmp_path, MEMBERS)
    moved = with_lags(tmp_path, {"LAG1": lag("GE4"), "LAG2": lag("GE3")})
    since = len(writes(fake))
    assert (await run(fake, moved, state)).ok
    assert len(writes(fake)) == since + 1
    assert member_names(fake, state, "LAG1") == ["GE4"]
    assert member_names(fake, state, "LAG2") == ["GE3"]
    assert await converged(fake, moved, state)


async def test_a_switched_port_that_joins_leaves_its_vlans_until_it_is_back(
    tmp_path: Path,
) -> None:
    fake, state = await with_lags_applied(
        tmp_path, {}, {"GE1": {"mode": "access", "vlan": 20}}
    )
    assert switched_ports(fake, state) == ["GE1"]
    joined = with_lags(tmp_path, {"LAG1": lag("GE1")})
    assert (await run(fake, joined, state)).ok
    assert switched_ports(fake, state) == []
    assert port_row(fake, state, "GE1") == MEMBER_ROW | {"name": "GE1"}
    assert spoke_2_vlan(fake, state, 10)["interfaces"] == ["GE2"]
    assert await converged(fake, joined, state)
    assert (await run(fake, load(copy_hub_and_spokes(tmp_path)), state)).ok
    rows = edge_device_settings(fake, state)["routedInterfaces"]
    assert "GE1" not in [row["name"] for row in rows]
    assert sorted(spoke_2_vlan(fake, state, 10)["interfaces"]) == ["GE1", "GE2"]


async def test_the_stored_order_of_members_is_kept(tmp_path: Path) -> None:
    fake, state = await with_lags_applied(tmp_path, MEMBERS)
    port_row(fake, state, "LAG1")["slaveInterfaces"].reverse()
    assert await converged(fake, with_lags(tmp_path, MEMBERS), state)
    described = with_lags(tmp_path, {"LAG1": lag("GE3", "GE4", description="uplink")})
    assert (await run(fake, described, state)).ok
    assert member_names(fake, state, "LAG1") == ["GE4", "GE3"]


def not_taken_over(fake: FakeVco, state: Path) -> None:
    port_row(fake, state, "LAG1")["override"] = False


def fast_rate(fake: FakeVco, state: Path) -> None:
    port_row(fake, state, "LAG1")["lacp"]["lacpRate"] = 1


def passive(fake: FakeVco, state: Path) -> None:
    port_row(fake, state, "LAG1")["lacp"]["mode"] = "Passive"


def member_described(fake: FakeVco, state: Path) -> None:
    port_row(fake, state, "GE3")["description"] = "own text"


@pytest.mark.parametrize(
    "change", [not_taken_over, fast_rate, passive, member_described]
)
async def test_a_lag_that_cannot_be_read_is_kept_with_its_members(
    tmp_path: Path, change: Callable[[FakeVco, Path], None]
) -> None:
    fake, state = await u1_applied(tmp_path)
    ui_joins(fake, state, "GE3")
    change(fake, state)
    rows = {port: dict(port_row(fake, state, port)) for port in ("LAG1", "GE3")}
    docs = with_lags(tmp_path, {}, {"GE4": WAN})
    assert (await run(fake, docs, state)).ok
    assert port_row(fake, state, "GE4")["override"] is True
    assert {port: port_row(fake, state, port) for port in rows} == rows
    sent = len(writes(fake))
    assert (await run(fake, docs, state)).ok
    assert len(writes(fake)) == sent


async def test_a_member_row_in_no_lag_is_held(tmp_path: Path) -> None:
    fake, state = await u1_applied(tmp_path)
    ui_joins(fake, state, "GE3")
    port_row(fake, state, "LAG1")["slaveInterfaces"] = []
    docs = with_lags(tmp_path, {"LAG1": WAN}, {"GE4": WAN})
    assert (await run(fake, docs, state)).ok
    assert port_row(fake, state, "GE3")["slave"] is True


async def test_a_member_and_its_lag_are_changed_together_or_not_at_all(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    ui_joins(fake, state, "GE3")
    fast_rate(fake, state)
    held_lag = await refusal(fake, with_lags(tmp_path, {"LAG1": lag("GE4")}), state)
    assert "lags.LAG1.members.GE4: GE4 cannot join or leave LAG1 while" in held_lag
    held_port = await refusal(fake, with_lags(tmp_path, {"LAG2": lag("GE3")}), state)
    assert "lags.LAG2.members.GE3: GE3 cannot join or leave LAG2 while" in held_port


async def test_a_port_with_a_link_joins_in_a_second_run(tmp_path: Path) -> None:
    ge3 = {"GE3": {**WAN, **USER_DEFINED}}
    fake, state = await with_lags_applied(tmp_path, {}, ge3, wan_links=link("GE3"))
    said = await refusal(fake, with_lags(tmp_path, {"LAG1": lag("GE3")}), state)
    assert (
        "lags.LAG1.members.GE3: GE3 joins LAG1, and the edge's WAN links in the VCO"
        " still use GE3; remove that use first, then make this change in a run"
        " of its own" in said
    )
    moved = with_lags(tmp_path, {}, {"GE3": WAN}, wan_links=link("GE5"))
    assert (await run(fake, moved, state)).ok
    joined = with_lags(tmp_path, {"LAG1": lag("GE3")}, wan_links=link("GE5"))
    assert (await run(fake, joined, state)).ok
    assert await converged(fake, joined, state)


@pytest.mark.parametrize(
    ("lags", "at"),
    [
        ({"LAG1": WAN}, "lags.LAG1"),
        ({"LAG1": {"mode": "disabled"}}, "lags.LAG1"),
        ({}, "lags.LAG1"),
    ],
    ids=["emptied", "disabled", "given back"],
)
async def test_a_lag_with_a_link_loses_its_members_in_a_second_run(
    tmp_path: Path, lags: Ports, at: str
) -> None:
    linked = {"LAG1": lag("GE3", **USER_DEFINED)}
    fake, state = await with_lags_applied(tmp_path, linked, wan_links=link("LAG1"))
    assert await converged(
        fake, with_lags(tmp_path, linked, wan_links=link("LAG1")), state
    )
    said = await refusal(fake, with_lags(tmp_path, lags), state)
    assert f"{at}: LAG1 would have no members, and the edge's WAN links in the VCO" in (
        said
    )
    moved = with_lags(tmp_path, {"LAG1": lag("GE3")}, wan_links=link("GE5"))
    assert (await run(fake, moved, state)).ok
    changed = with_lags(tmp_path, lags, wan_links=link("GE5"))
    assert (await run(fake, changed, state)).ok
    assert await converged(fake, changed, state)


async def test_a_port_that_a_static_route_uses_cannot_join(tmp_path: Path) -> None:
    fake, state = await u1_applied(tmp_path)
    segment = edge_device_settings(fake, state)["segments"][0]
    segment.setdefault("routes", {})["static"] = [{"wanInterface": "GE3"}]
    said = await refusal(fake, with_lags(tmp_path, {"LAG1": lag("GE3")}), state)
    assert "GE3 joins LAG1, and the edge's device settings in the VCO still" in said
    assert (await run(fake, with_lags(tmp_path, {"LAG1": lag("GE4")}), state)).ok


async def test_a_pairs_port_does_not_join_and_a_member_joins_no_pair(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    ui_turns_on(fake, state)
    said = await refusal(fake, with_lags(tmp_path, {"LAG1": lag("GE1")}), state)
    assert "lags.LAG1.members.GE1: GE1 joins the edge's high availability" in said
    folder = lag_folder(tmp_path, {"LAG1": lag("GE1")})
    with pytest.raises(DocumentError, match="GE1 is a member of LAG1 on this edge"):
        _ = stated(folder, add=f"{STATED_PAIR}  interface: GE1\n")


async def test_a_lag_made_in_the_vco_is_adopted_with_its_members(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    ui_joins(fake, state, "GE3")
    folder = copy_hub_and_spokes(tmp_path)
    before = (folder / SPOKE_2_FILE).read_text()
    assert "lags" in "".join(await lines(fake, load(folder), state))
    for half in (LAG1, Named(SPOKE_2, ("interfaces", "GE3"))):
        with pytest.raises(WriteRefused):
            _ = await adopted(fake, load(folder), folder, state, half)
        assert (folder / SPOKE_2_FILE).read_text() == before
    result = await adopted(fake, load(folder), folder, state, Named(SPOKE_2))
    assert isinstance(result, Adopted)
    data = yaml.safe_load((folder / SPOKE_2_FILE).read_text())
    assert "GE3" not in data["interfaces"]
    assert data["lags"]["LAG1"]["members"] == ["GE3"]
    assert await adopted_converge(fake, folder, state)


async def test_a_lag_changed_in_the_vco_is_rolled_back_with_its_members(
    tmp_path: Path,
) -> None:
    fake, state = await with_lags_applied(tmp_path, {"LAG1": lag("GE3")})
    docs = with_lags(tmp_path, {"LAG1": lag("GE3")})
    ui_joins(fake, state, "GE4")
    made = spoke_profile_family(fake, state)["routedInterfaces"]
    port_row(fake, state, "GE3").update(row_named(made, "GE3") | {"slave": False})
    port_row(fake, state, "GE3")["override"] = False
    assert await lines(fake, docs, state) != []
    assert (await rolled(fake, docs, state, Named(SPOKE_2))).ok
    assert member_names(fake, state, "LAG1") == ["GE3"]
    assert port_row(fake, state, "GE3") == MEMBER_ROW | {"name": "GE3"}
    assert is_profiles_row(fake, state, "GE4")
    assert await converged(fake, docs, state)


async def test_a_link_on_a_lag_that_cannot_be_read_is_held_with_it(
    tmp_path: Path,
) -> None:
    linked = {"LAG1": lag("GE3", **USER_DEFINED)}
    fake, state = await with_lags_applied(tmp_path, linked, wan_links=link("LAG1"))
    fast_rate(fake, state)
    seen = read_snapshot(await snapshot_of(fake, load(copy_hub_and_spokes(tmp_path))))[
        SPOKE_2
    ]
    assert {("lags", "LAG1"), ("interfaces", "GE3"), ("wan_links",)} <= {*seen.held}


async def test_a_new_link_waits_while_the_change_of_its_lag_is_held(
    tmp_path: Path,
) -> None:
    fake, state = await with_lags_applied(tmp_path, {"LAG1": lag("GE3")})
    fast_rate(fake, state)
    linked = {"LAG1": lag("GE3", **USER_DEFINED)}
    docs = with_lags(tmp_path, linked, wan_links=link("LAG1"))
    since = len(writes(fake))
    report = await run(fake, docs, state)
    assert report.schedule is not None, report.refused
    assert ("wan_links",) in {held.change.path[:1] for held in report.schedule.held}
    assert len(writes(fake)) == since


async def test_an_edge_does_not_move_to_another_profile_with_a_lag(
    tmp_path: Path,
) -> None:
    fake, state = await with_lags_applied(tmp_path, MEMBERS)
    kept = with_lags(tmp_path, MEMBERS, vlans={}, profile="ut1-hub")
    said = await refusal(fake, kept, state)
    assert (
        "Edge ut1-spoke-2: moving to profile ut1-hub while overriding LAG1 is not"
        " supported yet; move the edge in a run that states no overrides or lags"
        in said
    )
    dropped = with_lags(tmp_path, {}, {"GE4": WAN}, vlans={}, profile="ut1-hub")
    said = await refusal(fake, dropped, state)
    assert "while turning off the overrides of LAG1 is not supported yet" in said


async def test_an_own_subinterface_on_a_joining_port_is_not_deleted(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    port_row(fake, state, "GE3")["subinterfaces"] = [
        {"subinterfaceId": 300, "subinterfaceType": "SUB_INTERFACE", "override": True}
    ]
    said = await refusal(fake, with_lags(tmp_path, MEMBERS), state)
    assert "lags.LAG1.members.GE3: writing the override of GE3 would delete" in said


async def test_a_port_that_joined_a_lag_in_the_vco_does_not_join_another(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    ui_joins(fake, state, "GE3")
    said = await refusal(fake, with_lags(tmp_path, {"LAG2": lag("GE3")}), state)
    assert "GE3 is also in lags.LAG1.members" in said


async def test_a_lag_changes_while_a_member_added_in_the_vco_stays(
    tmp_path: Path,
) -> None:
    fake, state = await with_lags_applied(tmp_path, {"LAG1": lag("GE3")})
    row = port_row(fake, state, "LAG1")
    row["slaveInterfaces"].append({"name": "GE4"})
    ge4 = port_row(fake, state, "GE4")
    ge4.clear()
    ge4 |= MEMBER_ROW | {"name": "GE4"}
    changed = with_lags(tmp_path, {"LAG1": lag("GE3", description="uplink")})
    report = await run(fake, changed, state)
    assert (report.refused, report.stuck) == (None, ())
    assert port_row(fake, state, "LAG1")["description"] == "uplink"
    assert member_names(fake, state, "LAG1") == ["GE3", "GE4"]
    assert port_row(fake, state, "GE4")["slave"] is True


async def test_two_lags_that_list_the_same_port_are_both_held(tmp_path: Path) -> None:
    fake, state = await u1_applied(tmp_path)
    for name in ("LAG1", "LAG2"):
        port_row(fake, state, name).update(
            {"override": True, "slaveInterfaces": [{"name": "GE3"}]}
        )
    port_row(fake, state, "GE3").update(MEMBER_ROW | {"name": "GE3"})
    held = {name: dict(port_row(fake, state, name)) for name in ("LAG1", "LAG2", "GE3")}
    docs = with_lags(tmp_path, {}, {"GE4": WAN})
    assert (await run(fake, docs, state)).ok
    assert port_row(fake, state, "GE4")["override"] is True
    assert {name: port_row(fake, state, name) for name in held} == held


def ui_empties(fake: FakeVco, state: Path, port: str) -> None:
    made = spoke_profile_family(fake, state)["routedInterfaces"]
    row = port_row(fake, state, port)
    row.clear()
    row |= row_named(made, port) | {"override": False}
    port_row(fake, state, "LAG1")["slaveInterfaces"] = []


@pytest.mark.parametrize("links_read", [True, False], ids=["read", "unread links"])
@pytest.mark.parametrize("named", ["lags", "interfaces"])
async def test_half_of_a_join_made_in_the_vco_is_not_rolled_back(
    tmp_path: Path, named: str, *, links_read: bool
) -> None:
    fake, state = await with_ports_applied(tmp_path, wan_links=link("GE5"))
    docs = with_ports(tmp_path, wan_links=link("GE5"))
    ui_joins(fake, state, "GE3")
    if not links_read:
        make_links_unreadable(fake, state)
    since = len(writes(fake))
    report = await rolled(fake, docs, state, Named(SPOKE_2, (named,)))
    assert "GE3" in (report.refused or "")
    assert len(writes(fake)) == since


async def test_a_port_in_another_lag_does_not_join_while_the_links_are_unread(
    tmp_path: Path,
) -> None:
    fake, state = await with_ports_applied(tmp_path, wan_links=link("GE5"))
    ui_joins(fake, state, "GE3", "LAG2")
    make_links_unreadable(fake, state)
    docs = with_lags(tmp_path, {"LAG1": lag("GE3")}, wan_links=link("GE5"))
    assert "GE3 is also in lags.LAG2.members" in await refusal(fake, docs, state)


async def test_a_member_of_a_lag_that_cannot_be_read_is_not_rolled_back(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    ui_joins(fake, state, "GE3")
    fast_rate(fake, state)
    since = len(writes(fake))
    docs = load(copy_hub_and_spokes(tmp_path))
    report = await rolled(fake, docs, state, Named(SPOKE_2, ("interfaces", "GE3")))
    assert (
        "lags.LAG1.members.GE3: GE3 cannot join or leave LAG1 while one of them"
        " cannot be read: port LAG1: a LAG with LACP settings of its own is not"
        " supported yet; change that in the VCO first" in (report.refused or "")
    )
    assert len(writes(fake)) == since


async def test_no_link_is_added_on_a_port_that_joined_a_lag_in_the_vco(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    ui_joins(fake, state, "GE6")
    said = await refusal(fake, with_ports(tmp_path, wan_links=link("GE6")), state)
    assert (
        "wan_links.isp.interfaces: GE6 would be no routed wan port on the edge after"
        " this run, which keeps what was changed in the VCO; roll that back, or make"
        " the files state it, then add the link" in said
    )


async def test_no_link_is_added_on_a_lag_emptied_in_the_vco(tmp_path: Path) -> None:
    lags = {"LAG1": lag("GE3")}
    fake, state = await with_lags_applied(tmp_path, lags)
    ui_empties(fake, state, "GE3")
    docs = with_lags(tmp_path, lags, wan_links=link("LAG1"))
    said = await refusal(fake, docs, state)
    assert "wan_links.isp.interfaces: LAG1 would be no routed wan port" in said


async def test_a_lag_with_a_link_becomes_lan_in_a_second_run(tmp_path: Path) -> None:
    linked = {"LAG1": lag("GE3", **USER_DEFINED)}
    lan = {"LAG1": lag("GE3", **LAN)}
    fake, state = await with_lags_applied(tmp_path, linked, wan_links=link("LAG1"))
    docs = with_lags(tmp_path, lan, wan_links=link("GE5"))
    assert "lags.LAG1: LAG1 would be no routed wan port, and the edge's WAN links" in (
        await refusal(fake, docs, state)
    )
    moved = with_lags(tmp_path, {"LAG1": lag("GE3")}, wan_links=link("GE5"))
    assert (await run(fake, moved, state)).ok
    assert (await run(fake, docs, state)).ok
    assert await converged(fake, docs, state)


async def test_a_link_changes_beside_a_lag_that_cannot_be_read(tmp_path: Path) -> None:
    lags = {"LAG1": lag("GE3")}
    fake, state = await with_lags_applied(tmp_path, lags, wan_links=link("GE5"))
    fast_rate(fake, state)
    docs = with_lags(tmp_path, lags, wan_links=link("GE6"))
    assert (await run(fake, docs, state)).ok
    assert [row["interfaces"] for row in link_rows(fake, state)] == [["GE6"]]


async def test_a_lag_that_the_profile_disables_is_taken_over_enabled(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    made = spoke_profile_family(fake, state)["routedInterfaces"]
    row_named(made, "LAG1")["disabled"] = True
    port_row(fake, state, "LAG1")["disabled"] = True
    docs = with_lags(tmp_path, {"LAG1": WAN})
    assert (await run(fake, docs, state)).ok
    row = port_row(fake, state, "LAG1")
    assert (row["override"], row["disabled"]) == (True, False)
    assert await converged(fake, docs, state)


def no_profile_row(rows: list[Row]) -> None:
    rows.remove(row_named(rows, "LAG1"))


def large_frames(rows: list[Row]) -> None:
    row_named(rows, "LAG1")["l2"]["MTU"] = 9000


@pytest.mark.parametrize("edge", ["ut1-spoke-2", "ut1-new"], ids=["stored", "new"])
@pytest.mark.parametrize(
    ("change", "reason"),
    [
        (no_profile_row, "the profile has no routed row for this port"),
        (large_frames, "its row in the profile l2: MTU is 9000"),
    ],
)
async def test_a_lag_is_not_taken_over_from_a_profile_row_it_cannot_copy(
    tmp_path: Path, edge: str, change: Callable[[list[Row]], None], reason: str
) -> None:
    fake, state = await u1_applied(tmp_path)
    change(spoke_profile_family(fake, state)["routedInterfaces"])
    folder = lag_folder(tmp_path, MEMBERS)
    if edge != "ut1-spoke-2":
        data = yaml.safe_load((folder / SPOKE_2_FILE).read_text())
        vlans = {
            10: {"address": "10.7.10.1/24"},
            20: {"address": "10.7.20.1/24"},
        }
        data |= {"name": edge, "vlans": vlans}
        file = (folder / SPOKE_2_FILE).with_name(f"{edge}.yaml")
        _ = file.write_text(yaml.safe_dump(data, sort_keys=False))
        _ = (folder / SPOKE_2_FILE).write_text(
            (edge_folder(tmp_path) / SPOKE_2_FILE).read_text()
        )
    said = await refusal(fake, load(folder), state)
    assert f"edges/{edge}.yaml:lags.LAG1: port LAG1: {reason}" in said


async def test_a_lag_is_kept_while_its_profile_row_is_not_read(tmp_path: Path) -> None:
    fake, state = await with_lags_applied(tmp_path, {"LAG1": lag("GE3")})
    large_frames(spoke_profile_family(fake, state)["routedInterfaces"])
    row = dict(port_row(fake, state, "LAG1"))
    docs = with_lags(tmp_path, {"LAG1": lag("GE3")}, {"GE5": WAN})
    seen = read_snapshot(await snapshot_of(fake, docs))[SPOKE_2]
    assert "l2: MTU is 9000" in seen.held["lags", "LAG1"]
    assert (await run(fake, docs, state)).ok
    assert port_row(fake, state, "GE5")["override"] is True
    assert port_row(fake, state, "LAG1") == row
    renamed = with_lags(tmp_path, {"LAG1": lag("GE3", description="up")}, {"GE5": WAN})
    assert not (await run(fake, renamed, state)).ok
    assert port_row(fake, state, "LAG1") == row


async def test_a_lag_disabled_in_the_vco_with_its_address_kept_says_so(
    tmp_path: Path,
) -> None:
    lags = {"LAG1": lag("GE3", **LAN)}
    fake, state = await with_lags_applied(tmp_path, lags)
    port_row(fake, state, "LAG1")["disabled"] = True
    ui_empties(fake, state, "GE3")
    seen = read_snapshot(await snapshot_of(fake, with_lags(tmp_path, lags)))[SPOKE_2]
    held = seen.held["lags", "LAG1"]
    assert held.startswith("port LAG1, disabled with settings of its own: ")


async def test_adopting_a_join_without_its_moved_link_is_refused(
    tmp_path: Path,
) -> None:
    fake, state = await with_ports_applied(tmp_path, wan_links=link("GE3"))
    ui_joins(fake, state, "GE3")
    (row,) = link_rows(fake, state)
    row["interfaces"] = ["GE5"]
    folder = edge_folder(tmp_path, wan_links=link("GE3"))
    before = (folder / SPOKE_2_FILE).read_text()
    ports = (Named(SPOKE_2, ("lags",)), Named(SPOKE_2, ("interfaces",)))
    with pytest.raises(WriteRefused, match="GE3 is not a routed wan port"):
        _ = await adopted(fake, load(folder), folder, state, *ports)
    assert (folder / SPOKE_2_FILE).read_text() == before
    assert isinstance(
        await adopted(fake, load(folder), folder, state, Named(SPOKE_2)), Adopted
    )
    assert await adopted_converge(fake, folder, state)
