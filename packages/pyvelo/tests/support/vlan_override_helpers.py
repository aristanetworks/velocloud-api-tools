import json
from pathlib import Path, PurePosixPath
from typing import Any, Final

from execute_helpers import device_settings_row, ids_of
from fake_vco import FakeVco
from pyvelo.config.load import Documents
from schedule_helpers import SPOKE_2, edit, load

SPOKE_2_FILE: Final = PurePosixPath("edges/ut1-spoke-2.yaml")
_UI_ROWS: Final = (
    Path(__file__).parents[1] / "fixtures/lab/7.0.1.2/overrides/vlan_rows.jsonl"
)


def spoke_2_networks(fake: FakeVco, state: Path) -> Any:
    stack = fake.store.stacks[ids_of(state)[SPOKE_2]][0]
    return device_settings_row(fake, stack)["data"]["lan"]["networks"]


def spoke_2_vlan(fake: FakeVco, state: Path, vlan_id: int) -> Any:
    rows = spoke_2_networks(fake, state)
    return next(row for row in rows if row["vlanId"] == vlan_id)


def stated(folder: Path, *, remove: str = "", add: str = "") -> Documents:
    if remove:
        edit(folder, SPOKE_2_FILE, remove, "")
    with (folder / SPOKE_2_FILE).open("a") as file:
        _ = file.write(add)
    return load(folder)


def ui_add_edge_only(fake: FakeVco, state: Path) -> None:
    last = json.loads(_UI_ROWS.read_text().splitlines()[-1])
    row = next(row for row in last["edge"] if row["name"] == "edgeonly")
    spoke_2_networks(fake, state).append(row)
