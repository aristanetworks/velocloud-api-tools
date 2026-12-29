from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any, Final

import yaml
from execute_helpers import edge_configuration, run, u1_applied, writes
from fake_vco import FakeVco
from fake_vco_seed import Row
from fill_helpers import row_named
from pyvelo.core.json import Json
from pyvelo.manage.load import Documents
from schedule_helpers import SPOKE_2, copy_hub_and_spokes, load
from vlan_override_helpers import SPOKE_2_FILE, edge_device_settings

type Ports = Mapping[str, Mapping[str, Json]]

WAN: Final[Mapping[str, Json]] = {
    "mode": "wan",
    "addressing": "dhcp",
    "advertise": False,
}
LAN: Final[Mapping[str, Json]] = {
    "mode": "lan",
    "addressing": "static",
    "address": "192.0.2.9/29",
    "advertise": True,
}
LINK: Final[Mapping[str, Json]] = {"mode": "public"}
USER_DEFINED: Final[Mapping[str, Json]] = {"overlay": "user_defined"}
LAN_ROW: Final[Mapping[str, Json]] = {
    "wanOverlay": "DISABLED",
    "segmentId": 0,
    "natDirect": False,
}


def link(port: str) -> dict[str, Json]:
    return {"isp": {**LINK, "interfaces": [port]}}


def edge_data(
    folder: Path,
    overrides: Ports | None = None,
    joined: Iterable[str] = (),
    /,
    **fields: Json,
) -> dict[str, Any]:
    data = yaml.safe_load((folder / SPOKE_2_FILE).read_text())
    for port in (*joined, *(overrides or {})):
        data["interfaces"].pop(port, None)
    data |= fields
    if overrides:
        data["overrides"] = {"interfaces": {p: dict(o) for p, o in overrides.items()}}
    return data


def edge_folder(
    root: Path,
    overrides: Ports | None = None,
    joined: Iterable[str] = (),
    /,
    **fields: Json,
) -> Path:
    root = root / f"files-{len([*root.iterdir()])}"
    root.mkdir()
    folder = copy_hub_and_spokes(root)
    data = edge_data(folder, overrides, joined, **fields)
    _ = (folder / SPOKE_2_FILE).write_text(yaml.safe_dump(data, sort_keys=False))
    return folder


def with_ports(root: Path, overrides: Ports | None = None, **fields: Json) -> Documents:
    return load(edge_folder(root, overrides, **fields))


async def with_ports_applied(
    root: Path, overrides: Ports | None = None, **fields: Json
) -> tuple[FakeVco, Path]:
    fake, state = await u1_applied(root)
    assert (await run(fake, with_ports(root, overrides, **fields), state)).ok
    return fake, state


def port_row(fake: FakeVco, state: Path, port: str) -> Row:
    return row_named(edge_device_settings(fake, state)["routedInterfaces"], port)


def link_rows(fake: FakeVco, state: Path) -> list[Row]:
    row = fake.store.module_row(edge_configuration(fake, state, SPOKE_2), "WAN")
    return row["data"].get("links", [])


def make_links_unreadable(fake: FakeVco, state: Path) -> None:
    for row in link_rows(fake, state):
        network = {"ref": "deviceSettings:x", "name": "corp-mpls"}
        row |= {"mode": "PRIVATE", "type": "WIRED", "privateNetwork": network}


async def refusal(fake: FakeVco, docs: Documents, state: Path) -> str:
    since = len(writes(fake))
    report = await run(fake, docs, state)
    assert len(writes(fake)) == since
    return report.refused or ""
