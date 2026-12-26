from pathlib import Path
from typing import Final

from fake_vco import FakeVco
from fake_vco_seed import Row
from schedule_edits import SPOKE_FILE
from schedule_helpers import edit
from vlan_override_helpers import edge_device_settings

STATED_NONE: Final = "high_availability:\n  mode: none\n"
STATED_PAIR: Final = "high_availability:\n  mode: active_standby\n"
ON_GE2: Final = f"{STATED_PAIR}  interface: GE2\n"
NEW_EDGE: Final[Row] = {"enabled": False, "interface": "GE1", "vmacoverride": False}
UI_FILL: Final[Row] = {
    "wanmacoverride": False,
    "nodes": [
        {"serialNumber": None, "instanceId": 1},
        {"serialNumber": None, "instanceId": 2},
    ],
    "preEmptSwitchover": False,
    "haGracefulSwitchover": False,
    "haFailoverCount": 7,
}


def make_ge2_access(folder: Path) -> None:
    edit(
        folder,
        SPOKE_FILE,
        "GE2: {mode: trunk, vlans: [corp, guest, voice], untagged: drop}",
        "GE2: {mode: access, vlan: corp}",
    )


def ui_turns_on(
    fake: FakeVco, state: Path, port: str = "GE1", *, unique: bool = False
) -> None:
    edge_device_settings(fake, state)["ha"] = {
        **UI_FILL,
        "enabled": True,
        "interface": port,
        "vmacoverride": unique,
    }


def ha_block(fake: FakeVco, state: Path) -> Row:
    return edge_device_settings(fake, state)["ha"]
