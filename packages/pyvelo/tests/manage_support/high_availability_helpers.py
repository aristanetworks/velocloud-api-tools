from pathlib import Path
from typing import Final

from fake_vco import FakeVco
from fake_vco_seed import Row
from vlan_override_helpers import edge_device_settings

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
