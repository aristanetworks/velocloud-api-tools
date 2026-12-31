import copy
from collections.abc import Awaitable, Callable
from pathlib import Path, PurePosixPath
from typing import Final

import pytest
import yaml
from drift_helpers import adopted, adopted_converge, lines, rolled
from execute_helpers import (
    converged,
    edge_configuration,
    edit_corp_address,
    make_vlan_unreadable,
    run,
    store_text,
    u1_applied,
    writes,
)
from fake_vco import FakeVco
from fake_vco_seed import Row
from fill_helpers import row_named
from pyvelo.core.json import merged
from pyvelo.manage.adopt import Adopted
from pyvelo.manage.bindings.override_rows import override_row
from pyvelo.manage.bindings.put_helpers import stamped
from pyvelo.manage.flatten import FieldPath, render_path
from pyvelo.manage.load import Documents
from pyvelo.manage.model.edge_overrides import RoutedWanOverride
from pyvelo.manage.run_report import Stuck
from pyvelo.manage.selection import Named, SelectionRefused
from pyvelo.manage.yaml_write import WriteRefused
from schedule_documents import DOCS
from schedule_edits import SPOKE_FILE
from schedule_helpers import SPOKE_2, copy_hub_and_spokes, edit, load
from vlan_override_helpers import edge_device_settings, spoke_profile_family

SPOKE_2_FILE: Final = PurePosixPath("edges/ut1-spoke-2.yaml")
GE3: Final = ("interfaces", "GE3")
OVERRIDE_GE3: Final = ("overrides", "interfaces", "GE3")
UI_WAN_DHCP: Final = RoutedWanOverride(mode="wan", addressing="dhcp", advertise=False)
TAKEN_OVER: Final = (
    "edges/ut1-spoke-2.yaml interfaces.GE3 (device settings): last applied and files"
    " inherited from the profile, VCO overridden"
)
GIVEN_BACK: Final = (
    "edges/ut1-spoke-2.yaml interfaces.GE3 (device settings): last applied and files"
    " overridden, VCO inherited from the profile"
)
OVERRIDES_YAML: Final = (
    "overrides:\n  interfaces:\n"
    "    GE3: {mode: wan, addressing: dhcp, advertise: false}\n"
)


def spoke_2_rows(fake: FakeVco, state: Path) -> list[Row]:
    return edge_device_settings(fake, state)["routedInterfaces"]


def ui_take_over(fake: FakeVco, state: Path, port: str) -> None:
    made = row_named(spoke_profile_family(fake, state)["routedInterfaces"], port)
    rows = spoke_2_rows(fake, state)
    row = row_named(rows, port)
    rows[rows.index(row)] = override_row(made, UI_WAN_DHCP, -1, of="wired", stored=row)


def ui_give_back(fake: FakeVco, state: Path, port: str) -> None:
    row_named(spoke_2_rows(fake, state), port)["override"] = False


def overriding(folder: Path, port: str) -> Documents:
    edit(folder, SPOKE_2_FILE, f"  {port}: {{}}\n", "")
    with (folder / SPOKE_2_FILE).open("a") as file:
        _ = file.write(OVERRIDES_YAML.replace("GE3", port))
    return load(folder)


def overriding_ge3(folder: Path) -> Documents:
    return overriding(folder, "GE3")


def ge3_row(fake: FakeVco, state: Path) -> Row:
    return copy.deepcopy(row_named(spoke_2_rows(fake, state), "GE3"))


async def test_a_take_over_made_in_the_vco_is_one_drift_line(tmp_path: Path) -> None:
    fake, state = await u1_applied(tmp_path)
    ui_take_over(fake, state, "GE3")
    assert await lines(fake, DOCS, state) == [TAKEN_OVER]


async def test_a_give_back_made_in_the_vco_is_one_drift_line(tmp_path: Path) -> None:
    fake, state = await u1_applied(tmp_path)
    docs = overriding_ge3(copy_hub_and_spokes(tmp_path))
    assert (await run(fake, docs, state)).ok
    ui_give_back(fake, state, "GE3")
    assert await lines(fake, docs, state) == [GIVEN_BACK]


async def test_a_change_inside_a_stated_override_is_a_line_per_field(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    docs = overriding_ge3(copy_hub_and_spokes(tmp_path))
    assert (await run(fake, docs, state)).ok
    ge3 = row_named(spoke_2_rows(fake, state), "GE3")
    ge3["addressing"] |= {
        "type": "STATIC",
        "cidrIp": "192.0.2.2",
        "cidrPrefix": 30,
        "netmask": "255.255.255.252",
    }
    ge3 |= merged(ge3, stamped("edge_routed_first_address"))
    assert await lines(fake, docs, state) == [
        (
            f"{SPOKE_2_FILE} overrides.interfaces.GE3.address (device settings): last"
            " applied and files absent, VCO 192.0.2.2/30"
        ),
        (
            f"{SPOKE_2_FILE} overrides.interfaces.GE3.addressing (device settings):"
            " last"
            " applied and files dhcp, VCO static"
        ),
    ]


def ui_turn_to_lan(fake: FakeVco, state: Path) -> Row:
    row = row_named(spoke_2_rows(fake, state), "GE3")
    row |= {"segmentId": 0, "wanOverlay": "DISABLED"}
    row["v6Detail"]["wanOverlay"] = "DISABLED"
    return row


@pytest.mark.parametrize("part", ["mode", "overlay", "segment", "description"])
@pytest.mark.parametrize("verb", [adopted, rolled])
async def test_part_of_a_change_of_side_is_not_settled_alone(
    tmp_path: Path, part: str, verb: Callable[..., Awaitable[object]]
) -> None:
    fake, state = await u1_applied(tmp_path)
    folder = copy_hub_and_spokes(tmp_path)
    docs = overriding_ge3(folder)
    assert (await run(fake, docs, state)).ok
    ui_turn_to_lan(fake, state)["description"] = "to the core"
    folders = (folder, state) if verb is adopted else (state,)
    named = Named(SPOKE_2, (*OVERRIDE_GE3, part))
    with pytest.raises(SelectionRefused) as refused:
        _ = await verb(fake, docs, *folders, named)
    at = render_path(named.path)
    assert str(refused.value) == (
        f"refused: Edge ut1-spoke-2 {at}: part of overrides.interfaces.GE3,"
        " which is settled whole; name overrides.interfaces.GE3"
    )


async def test_a_change_of_side_in_the_vco_is_adopted_whole(tmp_path: Path) -> None:
    fake, state = await u1_applied(tmp_path)
    folder = copy_hub_and_spokes(tmp_path)
    docs = overriding_ge3(folder)
    assert (await run(fake, docs, state)).ok
    row = ui_turn_to_lan(fake, state)
    row |= {"natDirect": False, "advertise": True}
    named = Named(SPOKE_2, OVERRIDE_GE3)
    assert isinstance(await adopted(fake, docs, folder, state, named), Adopted)
    written = yaml.safe_load((folder / SPOKE_2_FILE).read_text())
    assert written["overrides"]["interfaces"]["GE3"] == {
        "mode": "lan",
        "addressing": "dhcp",
        "advertise": True,
        "edge_to_edge_encryption": True,
        "underlay_accounting": True,
    }
    assert await adopted_converge(fake, folder, state)


async def test_adopting_a_change_of_side_keeps_the_files_own_edits(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    folder = copy_hub_and_spokes(tmp_path)
    assert (await run(fake, overriding_ge3(folder), state)).ok
    _ = ui_turn_to_lan(fake, state)
    edit(folder, SPOKE_2_FILE, "advertise: false}", "advertise: false, lldp: true}")
    named = Named(SPOKE_2, OVERRIDE_GE3)
    result = await adopted(fake, load(folder), folder, state, named)
    assert isinstance(result, Adopted)
    port = yaml.safe_load((folder / SPOKE_2_FILE).read_text())["overrides"][
        "interfaces"
    ]["GE3"]
    assert port["mode"] == "lan"
    assert port["lldp"] is True


async def test_adopting_an_overlay_does_not_undo_the_files_change_of_side(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    folder = copy_hub_and_spokes(tmp_path)
    assert (await run(fake, overriding_ge3(folder), state)).ok
    row_named(spoke_2_rows(fake, state), "GE3")["wanOverlay"] = "USER_DEFINED"
    edit(folder, SPOKE_2_FILE, "mode: wan", "mode: lan")
    before = (folder / SPOKE_2_FILE).read_text()
    named = Named(SPOKE_2, (*OVERRIDE_GE3, "overlay"))
    with pytest.raises(WriteRefused, match=r"GE3\.overlay: Extra inputs"):
        _ = await adopted(fake, load(folder), folder, state, named)
    assert (folder / SPOKE_2_FILE).read_text() == before


async def test_a_change_of_side_in_the_vco_is_rolled_back_whole(tmp_path: Path) -> None:
    fake, state = await u1_applied(tmp_path)
    docs = overriding_ge3(copy_hub_and_spokes(tmp_path))
    assert (await run(fake, docs, state)).ok
    before = ge3_row(fake, state)
    ui_turn_to_lan(fake, state)["description"] = "to the core"
    assert (await rolled(fake, docs, state, Named(SPOKE_2, OVERRIDE_GE3))).ok
    assert ge3_row(fake, state) == before


def pppoe(fake: FakeVco, state: Path, port: str) -> None:
    ui_take_over(fake, state, port)
    row_named(spoke_2_rows(fake, state), port)["addressing"]["type"] = "PPPOE"


async def test_adopting_a_take_over_moves_the_port_into_overrides(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    folder = copy_hub_and_spokes(tmp_path)
    before = (folder / SPOKE_2_FILE).read_text()
    ui_take_over(fake, state, "GE3")
    result = await adopted(fake, DOCS, folder, state, Named(SPOKE_2, GE3))
    assert isinstance(result, Adopted)
    assert (folder / SPOKE_2_FILE).read_text() == (
        before.replace("  GE3: {}\n", "") + OVERRIDES_YAML
    )
    assert await adopted_converge(fake, folder, state)


async def test_adopting_a_give_back_moves_the_port_out_of_overrides(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    folder = copy_hub_and_spokes(tmp_path)
    before = (folder / SPOKE_2_FILE).read_text()
    docs = overriding_ge3(folder)
    assert (await run(fake, docs, state)).ok
    ui_give_back(fake, state, "GE3")
    result = await adopted(fake, docs, folder, state, Named(SPOKE_2, OVERRIDE_GE3))
    assert isinstance(result, Adopted)
    assert (folder / SPOKE_2_FILE).read_text() == (
        before.replace("  GE3: {}\n", "").replace(
            "  SFP2: {}\n", "  SFP2: {}\n  GE3: {}\n"
        )
    )
    assert await adopted_converge(fake, folder, state)


async def test_naming_part_of_a_moved_port_is_refused(tmp_path: Path) -> None:
    fake, state = await u1_applied(tmp_path)
    ui_take_over(fake, state, "GE3")
    with pytest.raises(SelectionRefused) as refused:
        _ = await adopted(
            fake, DOCS, tmp_path, state, Named(SPOKE_2, (*OVERRIDE_GE3, "mode"))
        )
    assert str(refused.value) == (
        "refused: Edge ut1-spoke-2 overrides.interfaces.GE3.mode: part of"
        " interfaces.GE3, which is settled whole; name interfaces.GE3"
    )


async def test_adopting_a_held_port_is_refused(tmp_path: Path) -> None:
    fake, state = await u1_applied(tmp_path)
    pppoe(fake, state, "GE3")
    with pytest.raises(SelectionRefused) as refused:
        _ = await adopted(fake, DOCS, tmp_path, state, Named(SPOKE_2, GE3))
    assert str(refused.value) == (
        "refused: Edge ut1-spoke-2 interfaces.GE3: cannot be read: port GE3:"
        ' addressing.type "PPPOE" is not supported yet; only roll back settles it,'
        " writing it whole"
    )


async def test_rolling_back_a_take_over_writes_the_inherited_row(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    applied = ge3_row(fake, state)
    ui_take_over(fake, state, "GE3")
    assert (await rolled(fake, DOCS, state, Named(SPOKE_2, GE3))).ok
    assert ge3_row(fake, state) == {**applied, "override": False}
    assert await converged(fake, DOCS, state)


async def test_rolling_back_a_give_back_writes_the_whole_override(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    docs = overriding_ge3(copy_hub_and_spokes(tmp_path))
    assert (await run(fake, docs, state)).ok
    applied = ge3_row(fake, state)
    ui_give_back(fake, state, "GE3")
    assert (await rolled(fake, docs, state, Named(SPOKE_2, GE3))).ok
    assert ge3_row(fake, state) == applied
    assert await converged(fake, docs, state)


async def test_rolling_back_a_held_override_writes_the_inherited_row(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    applied = ge3_row(fake, state)
    pppoe(fake, state, "GE3")
    assert (await rolled(fake, DOCS, state, Named(SPOKE_2, GE3))).ok
    assert ge3_row(fake, state) == {**applied, "override": False}
    assert await converged(fake, DOCS, state)


async def test_rolling_back_a_held_override_writes_the_files_override_whole(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    docs = overriding_ge3(copy_hub_and_spokes(tmp_path))
    assert (await run(fake, docs, state)).ok
    applied = ge3_row(fake, state)
    row_named(spoke_2_rows(fake, state), "GE3")["addressing"]["type"] = "PPPOE"
    assert (await rolled(fake, docs, state, Named(SPOKE_2, OVERRIDE_GE3))).ok
    assert ge3_row(fake, state) == applied
    assert await converged(fake, docs, state)


async def test_a_wanted_change_under_a_held_port_is_stuck(tmp_path: Path) -> None:
    fake, state = await u1_applied(tmp_path)
    pppoe(fake, state, "GE3")
    folder = copy_hub_and_spokes(tmp_path)
    edit(folder, SPOKE_2_FILE, "  GE3: {}\n  GE4: {}\n", "")
    with (folder / SPOKE_2_FILE).open("a") as file:
        _ = file.write(
            OVERRIDES_YAML
            + "    GE4: {mode: wan, addressing: dhcp, advertise: false}\n"
        )
    stuck = (Stuck(SPOKE_2, (GE3, OVERRIDE_GE3)),)
    assert (await run(fake, load(folder), state)).stuck == stuck
    assert row_named(spoke_2_rows(fake, state), "GE4")["override"] is True
    sent = len(writes(fake))
    assert (await run(fake, load(folder), state)).stuck == stuck
    assert len(writes(fake)) == sent


async def test_a_lag_taken_over_in_the_vco_drifts_and_other_ports_are_written(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    ui_take_over(fake, state, "LAG1")
    lag = copy.deepcopy(row_named(spoke_2_rows(fake, state), "LAG1"))
    docs = overriding_ge3(copy_hub_and_spokes(tmp_path))
    report = await run(fake, docs, state)
    assert (report.refused, report.stuck) == (None, ())
    assert ge3_row(fake, state)["override"] is True
    assert row_named(spoke_2_rows(fake, state), "LAG1") == lag
    drifted = await lines(fake, docs, state)
    assert drifted
    assert all(f"{SPOKE_2_FILE} lags.LAG1" in line for line in drifted)


def give_own_subinterface(fake: FakeVco, state: Path, port: str) -> None:
    row = row_named(spoke_2_rows(fake, state), port)
    row["subinterfaces"] = [
        {"subinterfaceId": 300, "subinterfaceType": "SUB_INTERFACE", "override": True}
    ]


def own_subinterfaces(fake: FakeVco, state: Path, port: str) -> list[int]:
    row = row_named(spoke_2_rows(fake, state), port)
    return [sub["subinterfaceId"] for sub in row["subinterfaces"]]


async def test_an_override_that_deletes_the_edge_s_subinterface_is_refused(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    give_own_subinterface(fake, state, "GE3")
    since = len(fake.calls)
    documents = overriding_ge3(copy_hub_and_spokes(tmp_path))
    report = await run(fake, documents, state)
    assert (report.refused or "").endswith(
        "overrides.interfaces.GE3: writing the override of GE3 would delete the"
        " edge's own subinterfaces on it: 300; delete them in the VCO first"
    )
    assert writes(fake, since) == []


async def test_an_edge_s_subinterface_does_not_stop_overriding_another_port(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    give_own_subinterface(fake, state, "GE4")
    documents = overriding_ge3(copy_hub_and_spokes(tmp_path))
    assert (await run(fake, documents, state)).ok
    assert own_subinterfaces(fake, state, "GE4") == [300]


async def test_an_edge_s_subinterface_on_a_port_given_back_in_the_vco_is_no_refusal(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    documents = overriding_ge3(copy_hub_and_spokes(tmp_path))
    assert (await run(fake, documents, state)).ok
    ui_give_back(fake, state, "GE3")
    give_own_subinterface(fake, state, "GE3")
    assert (await run(fake, documents, state)).refused is None
    assert own_subinterfaces(fake, state, "GE3") == [300]


async def test_an_edge_s_subinterface_does_not_stop_a_run_that_holds_its_ports(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    give_own_subinterface(fake, state, "GE3")
    make_vlan_unreadable({"data": edge_device_settings(fake, state)})
    folder = copy_hub_and_spokes(tmp_path)
    edit(folder, SPOKE_FILE, "priority: high", "priority: low")
    since = len(fake.calls)
    report = await run(fake, overriding_ge3(folder), state)
    assert report.refused is None
    assert len(writes(fake, since)) == 1
    assert own_subinterfaces(fake, state, "GE3") == [300]


ROLLED_BACK: Final = (
    "writing the override of GE3 would delete the edge's own subinterfaces on it: 300;"
    " delete them in the VCO first"
)
STATIC_YAML: Final = OVERRIDES_YAML.replace(
    "addressing: dhcp", "addressing: static, address: 192.0.2.2/30"
)


async def overridden_with_own_subinterface(
    tmp_path: Path,
) -> tuple[FakeVco, Path, Path]:
    fake, state = await u1_applied(tmp_path)
    folder = copy_hub_and_spokes(tmp_path)
    assert (await run(fake, overriding_ge3(folder), state)).ok
    give_own_subinterface(fake, state, "GE3")
    return fake, state, folder


@pytest.mark.parametrize("named", [GE3, OVERRIDE_GE3], ids=render_path)
async def test_a_roll_back_that_deletes_the_edge_s_subinterface_is_refused(
    tmp_path: Path, named: FieldPath
) -> None:
    fake, state, folder = await overridden_with_own_subinterface(tmp_path)
    since, stored = len(fake.calls), store_text(state)
    report = await rolled(fake, load(folder), state, Named(SPOKE_2, named))
    assert report.refused == (
        f"refused: {SPOKE_2_FILE}:overrides.interfaces.GE3: {ROLLED_BACK}"
    )
    assert writes(fake, since) == []
    assert store_text(state) == stored
    assert own_subinterfaces(fake, state, "GE3") == [300]


async def test_a_roll_back_to_a_changed_override_is_refused_too(
    tmp_path: Path,
) -> None:
    fake, state, folder = await overridden_with_own_subinterface(tmp_path)
    edit(folder, SPOKE_2_FILE, OVERRIDES_YAML, STATIC_YAML)
    since = len(fake.calls)
    report = await rolled(fake, load(folder), state, Named(SPOKE_2, OVERRIDE_GE3))
    assert (report.refused or "").endswith(ROLLED_BACK)
    assert writes(fake, since) == []


async def test_a_roll_back_of_a_give_back_that_deletes_the_subinterface_is_refused(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    documents = overriding_ge3(copy_hub_and_spokes(tmp_path))
    assert (await run(fake, documents, state)).ok
    ui_give_back(fake, state, "GE3")
    give_own_subinterface(fake, state, "GE3")
    since = len(fake.calls)
    report = await rolled(fake, documents, state, Named(SPOKE_2, OVERRIDE_GE3))
    assert (report.refused or "").endswith(ROLLED_BACK)
    assert writes(fake, since) == []
    assert own_subinterfaces(fake, state, "GE3") == [300]


@pytest.mark.parametrize("applied", [False, True], ids=["inherited", "overridden"])
async def test_a_roll_back_that_gives_the_override_up_removes_the_subinterface(
    tmp_path: Path, *, applied: bool
) -> None:
    fake, state = await u1_applied(tmp_path)
    if applied:
        overriding = overriding_ge3(copy_hub_and_spokes(tmp_path))
        assert (await run(fake, overriding, state)).ok
    else:
        ui_take_over(fake, state, "GE3")
    give_own_subinterface(fake, state, "GE3")
    assert (await rolled(fake, DOCS, state, Named(SPOKE_2, GE3))).ok
    assert "subinterfaces" not in ge3_row(fake, state)
    assert await converged(fake, DOCS, state)


@pytest.mark.parametrize("named", [("vlans", "corp", "address"), ()], ids=render_path)
async def test_a_roll_back_of_something_else_keeps_the_edge_s_subinterface(
    tmp_path: Path, named: FieldPath
) -> None:
    fake, state, folder = await overridden_with_own_subinterface(tmp_path)
    edit_corp_address(fake, edge_configuration(fake, state, SPOKE_2), "10.2.10.5")
    since = len(fake.calls)
    report = await rolled(fake, load(folder), state, Named(SPOKE_2, named))
    assert report.refused is None
    assert len(writes(fake, since)) == 1
    assert own_subinterfaces(fake, state, "GE3") == [300]


async def test_a_run_that_does_not_touch_the_overridden_port_is_not_refused(
    tmp_path: Path,
) -> None:
    fake, state, folder = await overridden_with_own_subinterface(tmp_path)
    edit(folder, SPOKE_2_FILE, "10.2.10.1/24", "10.2.10.9/24")
    since = len(fake.calls)
    assert (await run(fake, load(folder), state)).refused is None
    assert len(writes(fake, since)) == 1
    assert own_subinterfaces(fake, state, "GE3") == [300]


async def test_a_file_change_to_the_overridden_port_is_stuck_and_not_refused(
    tmp_path: Path,
) -> None:
    fake, state, folder = await overridden_with_own_subinterface(tmp_path)
    edit(folder, SPOKE_2_FILE, OVERRIDES_YAML, STATIC_YAML)
    since = len(fake.calls)
    report = await run(fake, load(folder), state)
    assert report.refused is None
    assert report.stuck == (Stuck(SPOKE_2, (OVERRIDE_GE3,)),)
    assert writes(fake, since) == []
