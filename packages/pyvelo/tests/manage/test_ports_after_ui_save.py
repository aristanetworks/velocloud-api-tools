from ipaddress import IPv4Interface
from pathlib import Path, PurePosixPath
from typing import Final

import pytest
import yaml
from drift_helpers import adopted, adopted_converge, lines, rolled
from execute_helpers import (
    converged,
    device_settings_row,
    ids_of,
    run,
    u1_applied,
    writes,
)
from fake_vco import FakeVco, snapshot_of
from fake_vco_seed import Row
from fake_vco_ui import ui_drops_override
from fill_helpers import row_named
from lag_helpers import MEMBER_ROW, lag
from pyvelo.manage.adopt import Adopted
from pyvelo.manage.bindings.interface_rows import TYPICAL_ADDRESSING
from pyvelo.manage.model import Edge
from pyvelo.manage.model.edge_overrides import EdgeInterface
from pyvelo.manage.read import read_snapshot
from pyvelo.manage.selection import Named
from schedule_documents import DOCS
from schedule_helpers import HUB, HUB_1, copy_hub_and_spokes, edit, load
from vlan_override_helpers import edge_device_settings

HUB_1_FILE: Final = PurePosixPath("edges/ut1-hub-1.yaml")
GE4: Final = Named(HUB_1, ("interfaces", "GE4"))
ADDRESS: Final = "192.0.2.2/30"
MOVED: Final = "192.0.2.6/30"


def hub_rows(fake: FakeVco, state: Path) -> list[Row]:
    return edge_device_settings(fake, state, HUB_1)["routedInterfaces"]


def ge4(fake: FakeVco, state: Path) -> Row:
    return row_named(hub_rows(fake, state), "GE4")


async def ui_saved(root: Path) -> tuple[FakeVco, Path]:
    fake, state = await u1_applied(root)
    ui_drops_override(hub_rows(fake, state))
    return fake, state


async def test_a_ui_save_that_changes_nothing_is_no_drift_and_no_write(
    tmp_path: Path,
) -> None:
    fake, state = await ui_saved(tmp_path)
    assert await lines(fake, DOCS, state) == []
    assert await converged(fake, DOCS, state)


async def test_an_address_changed_in_the_ui_is_shown_and_adopted(
    tmp_path: Path,
) -> None:
    fake, state = await ui_saved(tmp_path)
    ge4(fake, state)["addressing"]["cidrIp"] = "192.0.2.6"
    assert await lines(fake, DOCS, state) == [
        (
            f"{HUB_1_FILE} interfaces.GE4.address (device settings): last applied and"
            f" files {ADDRESS}, VCO {MOVED}"
        )
    ]
    folder = copy_hub_and_spokes(tmp_path)
    assert isinstance(await adopted(fake, DOCS, folder, state, GE4), Adopted)
    assert MOVED in (folder / HUB_1_FILE).read_text()
    assert await adopted_converge(fake, folder, state)


async def test_an_address_changed_in_the_ui_is_rolled_back(tmp_path: Path) -> None:
    fake, state = await ui_saved(tmp_path)
    ge4(fake, state)["addressing"]["cidrIp"] = "192.0.2.6"
    assert (await rolled(fake, DOCS, state, GE4)).ok
    assert ge4(fake, state)["addressing"]["cidrIp"] == "192.0.2.2"
    assert await converged(fake, DOCS, state)


async def test_an_address_changed_in_the_files_is_written_after_a_ui_save(
    tmp_path: Path,
) -> None:
    fake, state = await ui_saved(tmp_path)
    folder = copy_hub_and_spokes(tmp_path)
    edit(folder, HUB_1_FILE, ADDRESS, MOVED)
    since = len(fake.calls)
    assert (await run(fake, load(folder), state)).ok
    assert len(writes(fake, since)) == 1
    assert ge4(fake, state)["addressing"]["cidrIp"] == "192.0.2.6"
    assert await converged(fake, load(folder), state)


async def test_an_address_is_read_after_a_ui_save(tmp_path: Path) -> None:
    fake, _ = await ui_saved(tmp_path)
    edge = read_snapshot(await snapshot_of(fake, DOCS))[HUB_1].value
    assert isinstance(edge, Edge)
    assert edge.interfaces["GE4"] == EdgeInterface(address=IPv4Interface(ADDRESS))


async def test_a_port_joins_a_lag_after_a_ui_save(tmp_path: Path) -> None:
    fake, state = await ui_saved(tmp_path)
    folder = copy_hub_and_spokes(tmp_path)
    path = folder / HUB_1_FILE
    data = yaml.safe_load(path.read_text())
    del data["interfaces"]["GE4"]
    data["lags"] = {"LAG1": lag("GE4")}
    _ = path.write_text(yaml.safe_dump(data, sort_keys=False))
    report = await run(fake, load(folder), state)
    assert (report.refused, report.ok) == (None, True)
    assert ge4(fake, state) == MEMBER_ROW | {"name": "GE4"}
    assert await converged(fake, load(folder), state)


@pytest.mark.parametrize("flag", [{}, {"override": False}])
@pytest.mark.parametrize("port", ["GE3", "GE4"])
async def test_an_inherited_row_of_a_port_the_model_lacks_does_not_matter(
    tmp_path: Path, flag: Row, port: str
) -> None:
    fake, state = await ui_saved(tmp_path)
    rows = hub_rows(fake, state)
    rows.append({**row_named(rows, port), **flag, "name": "GE99"})
    assert await converged(fake, DOCS, state)


@pytest.mark.parametrize("flag", [{}, {"override": False}])
async def test_only_an_address_is_unreadable_under_an_unreadable_profile(
    tmp_path: Path, flag: Row
) -> None:
    fake, state = await ui_saved(tmp_path)
    for row in hub_rows(fake, state):
        row.update(flag)
    profile = device_settings_row(fake, ids_of(state)[HUB])["data"]["models"]
    row_named(profile["edge6X0"]["routedInterfaces"], "GE3")["encryptOverlay"] = False

    async def is_held() -> bool:
        found = read_snapshot(await snapshot_of(fake, DOCS))[HUB_1]
        return ("interfaces",) in found.held

    assert await is_held()
    ge4(fake, state)["addressing"] |= TYPICAL_ADDRESSING
    assert not await is_held()
