import copy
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
from fill_helpers import row_named
from pyvelo.config.adopt import Adopted, adopt
from pyvelo.config.bindings.override_rows import override_row
from pyvelo.config.bindings.put_helpers import fill_absent, stamped
from pyvelo.config.drift_report import drift_lines
from pyvelo.config.load import Documents
from pyvelo.config.model.edge_overrides import RoutedOverride
from pyvelo.config.run import roll_back
from pyvelo.config.run_report import RunReport, Stuck
from pyvelo.config.selection import Named, SelectionRefused
from schedule_documents import DOCS
from schedule_helpers import SPOKE, SPOKE_2, copy_hub_and_spokes, edit, load

SPOKE_2_FILE: Final = PurePosixPath("edges/ut1-spoke-2.yaml")
GE3: Final = ("interfaces", "GE3")
OVERRIDE_GE3: Final = ("overrides", "interfaces", "GE3")
UI_WAN_DHCP: Final = RoutedOverride(mode="routed", role="wan", addressing="dhcp")
TAKEN_OVER: Final = (
    "edges/ut1-spoke-2.yaml interfaces.GE3 (deviceSettings): last applied and files"
    " inherited from the profile, VCO overridden"
)
GIVEN_BACK: Final = (
    "edges/ut1-spoke-2.yaml interfaces.GE3 (deviceSettings): last applied and files"
    " overridden, VCO inherited from the profile"
)
OVERRIDES_YAML: Final = (
    "overrides:\n  interfaces:\n    GE3: {mode: routed, role: wan, addressing: dhcp}\n"
)


def spoke_2_rows(fake: FakeVco, state: Path) -> Any:
    stack = fake.store.stacks[ids_of(state)[SPOKE_2]][0]
    return device_settings_row(fake, stack)["data"]["routedInterfaces"]


def ui_take_over(fake: FakeVco, state: Path, port: str) -> None:
    profile: Any = device_settings_row(fake, ids_of(state)[SPOKE])["data"]
    made = row_named(profile["models"]["edge6X0"]["routedInterfaces"], port)
    rows = spoke_2_rows(fake, state)
    row = row_named(rows, port)
    rows[rows.index(row)] = override_row(made, UI_WAN_DHCP, -1, sfp=False, stored=row)


def ui_give_back(fake: FakeVco, state: Path, port: str) -> None:
    row_named(spoke_2_rows(fake, state), port)["override"] = False


def overriding(folder: Path, port: str) -> Documents:
    edit(folder, SPOKE_2_FILE, f"  {port}: {{}}\n", "")
    with (folder / SPOKE_2_FILE).open("a") as file:
        _ = file.write(OVERRIDES_YAML.replace("GE3", port))
    return load(folder)


def overriding_ge3(folder: Path) -> Documents:
    return overriding(folder, "GE3")


async def lines(fake: FakeVco, docs: Documents, state: Path) -> list[str]:
    report = await run(fake, docs, state)
    return [*drift_lines(report.plan, report.guarded, report.files)]


async def adopted(
    fake: FakeVco, docs: Documents, folder: Path, state: Path, *named: Named
) -> Adopted | RunReport:
    return await adopt(
        docs, fake.client(), state, named, directory=folder, version=lambda: "v"
    )


async def adopted_converge(fake: FakeVco, folder: Path, state: Path) -> bool:
    sent = len(writes(fake))
    return (
        (await run(fake, load(folder), state)).ok
        and len(writes(fake)) == sent
        and await converged(fake, load(folder), state)
    )


def ge3_row(fake: FakeVco, state: Path) -> Any:
    return copy.deepcopy(row_named(spoke_2_rows(fake, state), "GE3"))


async def rolled(
    fake: FakeVco, docs: Documents, state: Path, *named: Named
) -> RunReport:
    return await roll_back(
        docs, fake.client(), state, named, commit="back", version=lambda: "v"
    )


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
    fill_absent(ge3, stamped("edge_routed_first_address"))
    assert await lines(fake, docs, state) == [
        (
            f"{SPOKE_2_FILE} overrides.interfaces.GE3.address (deviceSettings): last"
            " applied and files absent, VCO 192.0.2.2/30"
        ),
        (
            f"{SPOKE_2_FILE} overrides.interfaces.GE3.addressing (deviceSettings): last"
            " applied and files dhcp, VCO static"
        ),
    ]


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
            fake, DOCS, tmp_path, state, Named(SPOKE_2, (*OVERRIDE_GE3, "role"))
        )
    assert str(refused.value) == (
        "refused: Edge ut1-spoke-2 overrides.interfaces.GE3.role: part of"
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
            OVERRIDES_YAML + "    GE4: {mode: routed, role: wan, addressing: dhcp}\n"
        )
    stuck = (Stuck(SPOKE_2, (GE3, OVERRIDE_GE3)),)
    assert (await run(fake, load(folder), state)).stuck == stuck
    assert row_named(spoke_2_rows(fake, state), "GE4")["override"] is True
    sent = len(writes(fake))
    assert (await run(fake, load(folder), state)).stuck == stuck
    assert len(writes(fake)) == sent


async def test_taking_over_a_lag_port_is_refused_before_any_call(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    docs = overriding(copy_hub_and_spokes(tmp_path), "LAG1")
    sent = len(writes(fake))
    report = await run(fake, docs, state)
    assert report.refused == (
        "refused: edges/ut1-spoke-2.yaml:overrides.interfaces.LAG1: port LAG1:"
        " overriding a LAG port is not supported yet"
    )
    assert len(writes(fake)) == sent
