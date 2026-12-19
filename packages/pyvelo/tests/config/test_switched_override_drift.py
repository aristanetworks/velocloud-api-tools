import copy
from pathlib import Path
from typing import Any, Final

import pytest
from drift_helpers import adopted, adopted_converge, lines, rolled
from execute_helpers import converged, device_settings_row, ids_of, run, u1_applied
from fake_vco import FakeVco
from fill_helpers import row_named
from pyvelo.config.adopt import Adopted
from pyvelo.config.bindings.switched_rows import switched_override_row
from pyvelo.config.model.profile import Trunk
from pyvelo.config.selection import Named, SelectionRefused
from schedule_documents import DOCS
from schedule_helpers import SPOKE, SPOKE_2, copy_hub_and_spokes, edit, load
from vlan_override_helpers import SPOKE_2_FILE, spoke_2_networks

GE2: Final = ("interfaces", "GE2")
OVERRIDE_GE2: Final = ("overrides", "interfaces", "GE2")
UI_TRUNK: Final = Trunk(mode="trunk", vlans=("corp", "guest"))
IDS: Final = {"corp": 10, "guest": 20, "voice": 30, "cams": 40}
CAMS: Final = "local_vlans:\n  cams: {vlan_id: 40, address: 10.2.40.1/26}\n"
OVERRIDES_YAML: Final = (
    "overrides:\n  interfaces:\n    GE2: {mode: trunk, vlans: [corp, guest]}\n"
)
TAKEN_OVER: Final = (
    "edges/ut1-spoke-2.yaml interfaces.GE2 (deviceSettings): last applied and files"
    " inherited from the profile, VCO overridden"
)
GIVEN_BACK: Final = (
    "edges/ut1-spoke-2.yaml interfaces.GE2 (deviceSettings): last applied and files"
    " overridden, VCO inherited from the profile"
)


def spoke_2_lan(fake: FakeVco, state: Path) -> Any:
    stack = fake.store.stacks[ids_of(state)[SPOKE_2]][0]
    return device_settings_row(fake, stack)["data"]["lan"]


def ui_take_over(
    fake: FakeVco, state: Path, trunk: Trunk = UI_TRUNK, **changes: Any
) -> None:
    profile: Any = device_settings_row(fake, ids_of(state)[SPOKE])["data"]
    made = row_named(profile["models"]["edge6X0"]["lan"]["interfaces"], "GE2")
    row = switched_override_row(made, trunk, IDS) | changes
    spoke_2_lan(fake, state)["interfaces"] = [row]
    row_named_vlan(fake, state, 30)["interfaces"] = []


def row_named_vlan(fake: FakeVco, state: Path, vlan_id: int) -> Any:
    return next(r for r in spoke_2_networks(fake, state) if r["vlanId"] == vlan_id)


def ui_give_back(fake: FakeVco, state: Path) -> None:
    del spoke_2_lan(fake, state)["interfaces"]
    row_named_vlan(fake, state, 30)["interfaces"] = ["GE2"]


def overriding_ge2(folder: Path) -> None:
    edit(folder, SPOKE_2_FILE, "  GE2: {}\n", "")
    with (folder / SPOKE_2_FILE).open("a") as file:
        _ = file.write(OVERRIDES_YAML)


def ge2_rows(fake: FakeVco, state: Path) -> Any:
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
    assert row_named_vlan(fake, state, 30)["interfaces"] == ["GE2"]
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
