import copy
import json
from pathlib import Path, PurePosixPath
from typing import Any, Final

import pytest
from execute_helpers import (
    converged,
    device_settings_row,
    ids_of,
    run,
    u1_applied,
    writes,
)
from fake_vco import FakeVco
from pyvelo.config.adopt import Adopted, adopt
from pyvelo.config.drift_report import drift_lines
from pyvelo.config.load import Documents
from pyvelo.config.run import roll_back
from pyvelo.config.run_report import RunReport
from pyvelo.config.selection import Named, SelectionRefused
from schedule_documents import DOCS
from schedule_helpers import SPOKE_2, copy_hub_and_spokes, edit, load

SPOKE_2_FILE: Final = PurePosixPath("edges/ut1-spoke-2.yaml")
GUEST: Final = ("vlans", "guest")
OVERRIDE_GUEST: Final = ("overrides", "vlans", "guest")
EDGE_ONLY: Final = ("local_vlans", "edgeonly")
GUEST_LINE: Final = "  guest: {address: 10.2.20.1/24}\n"
GUEST_OVERRIDE: Final = (
    "overrides:\n  vlans:\n    guest:\n      dhcp: {mode: server, lease: 4h}\n"
    "      address: 10.2.20.1/24\n"
)
UI_ROWS: Final = (
    Path(__file__).parents[1] / "fixtures/lab/7.0.1.2/overrides/vlan_rows.jsonl"
)


def networks(fake: FakeVco, state: Path) -> Any:
    stack = fake.store.stacks[ids_of(state)[SPOKE_2]][0]
    return device_settings_row(fake, stack)["data"]["lan"]["networks"]


def vlan_row(fake: FakeVco, state: Path, vlan_id: int) -> Any:
    return next(row for row in networks(fake, state) if row["vlanId"] == vlan_id)


def ui_take_over(fake: FakeVco, state: Path) -> None:
    guest = vlan_row(fake, state, 20)
    guest["override"] = True
    for block in ("dhcp", "ospf"):
        guest[block] = {**guest.get(block, {"enabled": False}), "override": True}
    guest["angularUpdate"] = True


def ui_give_back(fake: FakeVco, state: Path) -> None:
    guest = vlan_row(fake, state, 20)
    guest["override"] = False
    for block in ("dhcp", "ospf"):
        guest[block]["override"] = False


def ui_edge_only_row() -> Any:
    last = json.loads(UI_ROWS.read_text().splitlines()[-1])
    return next(row for row in last["edge"] if row["name"] == "edgeonly")


def ui_add_edge_only(fake: FakeVco, state: Path) -> None:
    networks(fake, state).append(ui_edge_only_row())


def overriding_guest(folder: Path) -> Documents:
    edit(folder, SPOKE_2_FILE, GUEST_LINE, "")
    with (folder / SPOKE_2_FILE).open("a") as file:
        _ = file.write(GUEST_OVERRIDE)
    return load(folder)


def hold(fake: FakeVco, state: Path, vlan_id: int) -> None:
    vlan_row(fake, state, vlan_id)["unknownKey"] = 1


async def lines(fake: FakeVco, docs: Documents, state: Path) -> list[str]:
    report = await run(fake, docs, state)
    return [*drift_lines(report.plan, report.guarded, report.files)]


async def adopted(
    fake: FakeVco, docs: Documents, folder: Path, state: Path, *named: Named
) -> Adopted | RunReport:
    return await adopt(
        docs, fake.client(), state, named, directory=folder, version=lambda: "v"
    )


async def rolled(
    fake: FakeVco, docs: Documents, state: Path, *named: Named
) -> RunReport:
    return await roll_back(
        docs, fake.client(), state, named, commit="back", version=lambda: "v"
    )


async def quiet(fake: FakeVco, folder: Path, state: Path) -> bool:
    sent = len(writes(fake))
    return (
        (await run(fake, load(folder), state)).ok
        and len(writes(fake)) == sent
        and await converged(fake, load(folder), state)
    )


async def test_a_take_over_made_in_the_vco_is_one_drift_line(tmp_path: Path) -> None:
    fake, state = await u1_applied(tmp_path)
    ui_take_over(fake, state)
    assert await lines(fake, DOCS, state) == [
        (
            "edges/ut1-spoke-2.yaml vlans.guest (deviceSettings): last applied and"
            " files inherited from the profile, VCO overridden"
        )
    ]


async def test_a_give_back_made_in_the_vco_is_one_drift_line(tmp_path: Path) -> None:
    fake, state = await u1_applied(tmp_path)
    docs = overriding_guest(copy_hub_and_spokes(tmp_path))
    assert (await run(fake, docs, state)).ok
    ui_give_back(fake, state)
    assert await lines(fake, docs, state) == [
        (
            "edges/ut1-spoke-2.yaml vlans.guest (deviceSettings): last applied and"
            " files overridden, VCO inherited from the profile"
        )
    ]


async def test_adopting_a_take_over_moves_the_vlan_into_overrides(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    folder = copy_hub_and_spokes(tmp_path)
    before = (folder / SPOKE_2_FILE).read_text()
    ui_take_over(fake, state)
    result = await adopted(fake, DOCS, folder, state, Named(SPOKE_2, GUEST))
    assert isinstance(result, Adopted)
    assert (folder / SPOKE_2_FILE).read_text() == (
        before.replace(GUEST_LINE, "") + GUEST_OVERRIDE
    )
    assert await quiet(fake, folder, state)


async def test_adopting_a_give_back_moves_the_vlan_out_of_overrides(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    folder = copy_hub_and_spokes(tmp_path)
    before = (folder / SPOKE_2_FILE).read_text()
    docs = overriding_guest(folder)
    assert (await run(fake, docs, state)).ok
    ui_give_back(fake, state)
    result = await adopted(fake, docs, folder, state, Named(SPOKE_2, OVERRIDE_GUEST))
    assert isinstance(result, Adopted)
    assert (folder / SPOKE_2_FILE).read_text() == before
    assert await quiet(fake, folder, state)


async def test_adopting_a_vlan_made_in_the_vco_writes_it_into_local_vlans(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    folder = copy_hub_and_spokes(tmp_path)
    before = (folder / SPOKE_2_FILE).read_text()
    ui_add_edge_only(fake, state)
    result = await adopted(fake, DOCS, folder, state, Named(SPOKE_2, EDGE_ONLY))
    assert isinstance(result, Adopted)
    assert (folder / SPOKE_2_FILE).read_text() == before + (
        "local_vlans:\n  edgeonly: {address: 10.1.50.1/24, vlan_id: 50}\n"
    )
    assert await quiet(fake, folder, state)


async def test_adopting_a_held_vlan_is_refused(tmp_path: Path) -> None:
    fake, state = await u1_applied(tmp_path)
    ui_take_over(fake, state)
    hold(fake, state, 20)
    with pytest.raises(SelectionRefused) as refused:
        _ = await adopted(fake, DOCS, tmp_path, state, Named(SPOKE_2, GUEST))
    assert str(refused.value) == (
        "refused: Edge ut1-spoke-2 vlans.guest: cannot be read: VLAN 20 'guest':"
        " unknownKey is 1, not absent; an override that changes it is not supported"
        " yet; only roll back settles it, writing it whole"
    )


async def test_rolling_back_a_take_over_writes_the_inherited_row(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    applied = copy.deepcopy(vlan_row(fake, state, 20))
    ui_take_over(fake, state)
    assert (await rolled(fake, DOCS, state, Named(SPOKE_2, GUEST))).ok
    assert vlan_row(fake, state, 20) == applied
    assert await converged(fake, DOCS, state)


async def test_rolling_back_a_give_back_writes_the_whole_override(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    docs = overriding_guest(copy_hub_and_spokes(tmp_path))
    assert (await run(fake, docs, state)).ok
    applied = copy.deepcopy(vlan_row(fake, state, 20))
    ui_give_back(fake, state)
    assert (await rolled(fake, docs, state, Named(SPOKE_2, GUEST))).ok
    assert vlan_row(fake, state, 20) == applied
    assert await converged(fake, docs, state)


async def test_rolling_back_a_vlan_made_in_the_vco_removes_it(tmp_path: Path) -> None:
    fake, state = await u1_applied(tmp_path)
    ui_add_edge_only(fake, state)
    assert (await rolled(fake, DOCS, state, Named(SPOKE_2, EDGE_ONLY))).ok
    assert 50 not in [row["vlanId"] for row in networks(fake, state)]
    assert await converged(fake, DOCS, state)


async def test_rolling_back_a_held_take_over_writes_the_inherited_row(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    applied = copy.deepcopy(vlan_row(fake, state, 20))
    ui_take_over(fake, state)
    hold(fake, state, 20)
    assert (await rolled(fake, DOCS, state, Named(SPOKE_2, GUEST))).ok
    assert vlan_row(fake, state, 20) == applied
    assert await converged(fake, DOCS, state)


async def test_rolling_back_a_held_override_writes_the_files_override_whole(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    docs = overriding_guest(copy_hub_and_spokes(tmp_path))
    assert (await run(fake, docs, state)).ok
    applied = copy.deepcopy(vlan_row(fake, state, 20))
    hold(fake, state, 20)
    assert (await rolled(fake, docs, state, Named(SPOKE_2, OVERRIDE_GUEST))).ok
    assert vlan_row(fake, state, 20) == applied
    assert await converged(fake, docs, state)


async def test_a_vlan_made_in_the_vco_is_drift_under_local_vlans(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    ui_add_edge_only(fake, state)
    found = await lines(fake, DOCS, state)
    assert (
        "edges/ut1-spoke-2.yaml local_vlans.edgeonly.address (deviceSettings): last"
        " applied and files absent, VCO 10.1.50.1/24"
    ) in found
    assert all(
        line.startswith("edges/ut1-spoke-2.yaml local_vlans.edgeonly.")
        for line in found
    )
