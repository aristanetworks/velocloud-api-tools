import copy
from pathlib import Path
from typing import Final

import pytest
from drift_helpers import adopted, adopted_converge, lines, rolled
from execute_helpers import converged, run, u1_applied, writes
from fake_vco import FakeVco
from fake_vco_seed import Row
from fill_helpers import row_named
from pyvelo.core.json import Json
from pyvelo.manage.adopt import Adopted
from pyvelo.manage.bindings.switched_rows import switched_override_row
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.model.profile import Trunk
from pyvelo.manage.selection import Named, SelectionRefused
from schedule_documents import DOCS
from schedule_helpers import (
    HUB_1,
    SPOKE_2,
    copy_hub_and_spokes,
    edit,
    load,
)
from vlan_override_helpers import (
    SPOKE_2_FILE,
    edge_device_settings,
    spoke_2_lan,
    spoke_2_vlan,
    spoke_profile_family,
)

GE2: Final = ("interfaces", "GE2")
OVERRIDE_GE2: Final = ("overrides", "interfaces", "GE2")
UI_TRUNK: Final = Trunk(mode="trunk", vlans=("corp", "guest"))
IDS: Final = {"corp": 10, "guest": 20, "voice": 30, "cams": 40}
CAMS: Final = (
    "local_vlans:\n  cams: {vlan_id: 40, address: 10.2.40.1/26, advertise: true}\n"
)
OVERRIDES_YAML: Final = (
    "overrides:\n  interfaces:\n    GE2: {mode: trunk, vlans: [corp, guest]}\n"
)
TAKEN_OVER: Final = (
    "edges/ut1-spoke-2.yaml interfaces.GE2 (device settings): last applied and files"
    " inherited from the profile, VCO overridden"
)
GIVEN_BACK: Final = (
    "edges/ut1-spoke-2.yaml interfaces.GE2 (device settings): last applied and files"
    " overridden, VCO inherited from the profile"
)


def ui_take_over(
    fake: FakeVco, state: Path, trunk: Trunk = UI_TRUNK, **changes: Json
) -> None:
    made = row_named(spoke_profile_family(fake, state)["lan"]["interfaces"], "GE2")
    row = switched_override_row(made, trunk, IDS) | changes
    spoke_2_lan(fake, state)["interfaces"] = [row]
    spoke_2_vlan(fake, state, 30)["interfaces"] = []


def ui_give_back(fake: FakeVco, state: Path) -> None:
    del spoke_2_lan(fake, state)["interfaces"]
    spoke_2_vlan(fake, state, 30)["interfaces"] = ["GE2"]


def overriding_ge2(folder: Path) -> None:
    edit(folder, SPOKE_2_FILE, "  GE2: {}\n", "")
    with (folder / SPOKE_2_FILE).open("a") as file:
        _ = file.write(OVERRIDES_YAML)


def ge2_rows(fake: FakeVco, state: Path) -> list[Row] | None:
    return copy.deepcopy(spoke_2_lan(fake, state).get("interfaces"))


async def test_a_switched_take_over_made_in_the_vco_is_one_drift_line(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    ui_take_over(fake, state)
    assert await lines(fake, DOCS, state) == [TAKEN_OVER]


async def test_a_switched_give_back_made_in_the_vco_is_one_drift_line(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    folder = copy_hub_and_spokes(tmp_path)
    overriding_ge2(folder)
    assert (await run(fake, load(folder), state)).ok
    ui_give_back(fake, state)
    assert await lines(fake, load(folder), state) == [GIVEN_BACK]


async def test_adopting_a_switched_take_over_names_its_vlans(tmp_path: Path) -> None:
    fake, state = await u1_applied(tmp_path)
    folder = copy_hub_and_spokes(tmp_path)
    before = (folder / SPOKE_2_FILE).read_text()
    ui_take_over(fake, state)
    result = await adopted(fake, DOCS, folder, state, Named(SPOKE_2, GE2))
    assert isinstance(result, Adopted)
    assert (folder / SPOKE_2_FILE).read_text() == (
        before.replace("  GE2: {}\n", "")
        + "overrides:\n  interfaces:\n    GE2:\n      mode: trunk\n"
        + "      vlans: [corp, guest]\n"
    )
    assert await adopted_converge(fake, folder, state)


async def test_adopting_a_take_over_names_a_local_vlan_by_name(tmp_path: Path) -> None:
    fake, state = await u1_applied(tmp_path)
    folder = copy_hub_and_spokes(tmp_path)
    with (folder / SPOKE_2_FILE).open("a") as file:
        _ = file.write(CAMS)
    docs = load(folder)
    assert (await run(fake, docs, state)).ok
    ui_take_over(fake, state, Trunk(mode="trunk", vlans=("cams", "corp")))
    result = await adopted(fake, docs, folder, state, Named(SPOKE_2, GE2))
    assert isinstance(result, Adopted)
    assert "    GE2:\n      mode: trunk\n      vlans: [cams, corp]\n" in (
        (folder / SPOKE_2_FILE).read_text()
    )
    assert await adopted_converge(fake, folder, state)


async def test_adopting_a_switched_give_back_moves_the_port_out_of_overrides(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    folder = copy_hub_and_spokes(tmp_path)
    before = (folder / SPOKE_2_FILE).read_text()
    overriding_ge2(folder)
    assert (await run(fake, load(folder), state)).ok
    ui_give_back(fake, state)
    result = await adopted(
        fake, load(folder), folder, state, Named(SPOKE_2, OVERRIDE_GE2)
    )
    assert isinstance(result, Adopted)
    assert (folder / SPOKE_2_FILE).read_text() == (
        before.replace("  GE2: {}\n", "").replace(
            "  SFP2: {}\n", "  SFP2: {}\n  GE2: {}\n"
        )
    )
    assert await adopted_converge(fake, folder, state)


async def test_rolling_back_a_switched_take_over_drops_the_row(tmp_path: Path) -> None:
    fake, state = await u1_applied(tmp_path)
    ui_take_over(fake, state)
    assert (await rolled(fake, DOCS, state, Named(SPOKE_2, GE2))).ok
    assert ge2_rows(fake, state) == []
    assert spoke_2_vlan(fake, state, 30)["interfaces"] == ["GE2"]
    assert await converged(fake, DOCS, state)


async def test_rolling_back_a_switched_give_back_writes_the_row_whole(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    folder = copy_hub_and_spokes(tmp_path)
    overriding_ge2(folder)
    docs = load(folder)
    assert (await run(fake, docs, state)).ok
    applied = ge2_rows(fake, state)
    ui_give_back(fake, state)
    assert (await rolled(fake, docs, state, Named(SPOKE_2, OVERRIDE_GE2))).ok
    assert ge2_rows(fake, state) == applied
    assert await converged(fake, docs, state)


async def test_a_held_switched_take_over_is_rolled_back_not_adopted(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    ui_take_over(fake, state, cwp=True)
    with pytest.raises(SelectionRefused) as refused:
        _ = await adopted(fake, DOCS, tmp_path, state, Named(SPOKE_2, GE2))
    assert str(refused.value) == (
        "refused: Edge ut1-spoke-2 interfaces.GE2: cannot be read: port GE2:"
        " cwp is true, not false; only roll back settles it, writing it whole"
    )
    assert (await rolled(fake, DOCS, state, Named(SPOKE_2, GE2))).ok
    assert ge2_rows(fake, state) == []
    assert await converged(fake, DOCS, state)


GE3: Final = ("interfaces", "GE3")
OVERRIDE_GE3: Final = ("overrides", "interfaces", "GE3")
ROUTED_GE3: Final = (
    "overrides:\n  interfaces:\n"
    "    GE3: {mode: wan, addressing: dhcp, advertise: false}\n"
)


def named(rows: list[Row] | None, port: str) -> list[Row]:
    return [row for row in rows or [] if row["name"] == port]


def ui_made_routed(fake: FakeVco, state: Path, port: str) -> None:
    data = edge_device_settings(fake, state)
    data["lan"]["interfaces"] = [
        row for row in data["lan"].get("interfaces") or [] if row["name"] != port
    ]
    row = row_named(data["routedInterfaces"], "GE3") | {"name": port}
    data["routedInterfaces"].append(copy.deepcopy(row) | {"override": True})


def ui_made_switched(
    fake: FakeVco, state: Path, port: str, edge: ResourceKey = SPOKE_2
) -> None:
    made = row_named(spoke_profile_family(fake, state)["lan"]["interfaces"], "GE1")
    data = edge_device_settings(fake, state, edge)
    data["routedInterfaces"] = [
        row for row in data["routedInterfaces"] if row["name"] != port
    ]
    lan = data.setdefault("lan", {})
    row = copy.deepcopy(made) | {"name": port, "override": True}
    lan["interfaces"] = [*(lan.get("interfaces") or []), row]


async def test_rolling_back_a_switched_take_over_made_routed_drops_the_routed_row(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    folder = copy_hub_and_spokes(tmp_path)
    overriding_ge2(folder)
    docs = load(folder)
    assert (await run(fake, docs, state)).ok
    applied = ge2_rows(fake, state)
    ui_made_routed(fake, state, "GE2")
    assert (await rolled(fake, docs, state, Named(SPOKE_2, OVERRIDE_GE2))).ok
    assert named(edge_device_settings(fake, state)["routedInterfaces"], "GE2") == []
    assert ge2_rows(fake, state) == applied
    assert await converged(fake, docs, state)


async def test_rolling_back_a_routed_take_over_made_switched_drops_the_switched_row(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    folder = copy_hub_and_spokes(tmp_path)
    edit(folder, SPOKE_2_FILE, "  GE3: {}\n", "")
    with (folder / SPOKE_2_FILE).open("a") as file:
        _ = file.write(ROUTED_GE3)
    docs = load(folder)
    assert (await run(fake, docs, state)).ok
    applied = named(edge_device_settings(fake, state)["routedInterfaces"], "GE3")
    ui_made_switched(fake, state, "GE3")
    assert (await rolled(fake, docs, state, Named(SPOKE_2, OVERRIDE_GE3))).ok
    data = edge_device_settings(fake, state)
    assert named(data["lan"]["interfaces"], "GE3") == []
    assert named(data["routedInterfaces"], "GE3") == applied
    assert await converged(fake, docs, state)


async def test_rolling_back_a_routed_port_made_switched_rebuilds_its_inherited_row(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    applied = named(edge_device_settings(fake, state, HUB_1)["routedInterfaces"], "GE4")
    ui_made_switched(fake, state, "GE4", HUB_1)
    assert (await rolled(fake, DOCS, state, Named(HUB_1, ("interfaces", "GE4")))).ok
    data = edge_device_settings(fake, state, HUB_1)
    assert named(data["lan"].get("interfaces"), "GE4") == []
    assert named(data["routedInterfaces"], "GE4") == applied
    assert await converged(fake, DOCS, state)


async def test_rolling_back_a_switched_port_made_routed_drops_the_routed_row(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    ui_made_routed(fake, state, "GE2")
    assert (await rolled(fake, DOCS, state, Named(SPOKE_2, GE2))).ok
    assert named(edge_device_settings(fake, state)["routedInterfaces"], "GE2") == []
    assert await converged(fake, DOCS, state)


async def test_a_vlan_write_does_not_list_a_port_made_routed_in_the_vco(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    ui_made_routed(fake, state, "GE2")
    for vlan_id in (10, 20, 30):
        row = spoke_2_vlan(fake, state, vlan_id)
        row["interfaces"] = [port for port in row["interfaces"] if port != "GE2"]
    before = {i: spoke_2_vlan(fake, state, i)["interfaces"] for i in (10, 20, 30)}
    assert before == {10: ["GE1"], 20: [], 30: []}
    folder = copy_hub_and_spokes(tmp_path)
    edit(folder, SPOKE_2_FILE, "10.2.10.1/24", "10.2.10.9/24")
    since = len(writes(fake))
    assert (await run(fake, load(folder), state)).refused is None
    assert len(writes(fake)) == since + 1
    assert spoke_2_vlan(fake, state, 10)["cidrIp"] == "10.2.10.9"
    assert {i: spoke_2_vlan(fake, state, i)["interfaces"] for i in before} == before
    assert (await rolled(fake, load(folder), state, Named(SPOKE_2, GE2))).ok
    assert "GE2" in spoke_2_vlan(fake, state, 30)["interfaces"]
