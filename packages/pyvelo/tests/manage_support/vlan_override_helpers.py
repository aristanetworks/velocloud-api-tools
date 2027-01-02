import json
from collections.abc import Callable, Iterator
from copy import deepcopy
from pathlib import Path, PurePosixPath
from typing import Final

from execute_helpers import (
    device_settings_row,
    edge_configuration,
    ids_of,
    run,
    u1_applied,
    writes,
)
from fake_vco import FakeVco
from fake_vco_seed import Row
from fill_helpers import row_named
from pyvelo.manage.load import Documents
from pyvelo.manage.model import ResourceKey
from schedule_edits import SPOKE_FILE, renumber
from schedule_helpers import SPOKE, SPOKE_1, SPOKE_2, copy_hub_and_spokes, edit, load

GUEST: Final = "  20: {address: 10.2.20.1/24}\n"
GUEST_OVERRIDE: Final = (
    "overrides:\n  vlans:\n    20:\n      address: 10.2.20.1/25\n"
    "      advertise: true\n"
    "      dhcp: {mode: server, lease: 4h}\n"
)
SPOKE_2_FILE: Final = PurePosixPath("edges/ut1-spoke-2.yaml")
CAMS: Final = (
    "local_vlans:\n  40: {name: cams, address: 10.2.40.1/26, advertise: true,"
    " pool: {start: 10, size: 20}}\n"
)
NEW_VLAN: Final = (
    "  50:\n    name: {}\n    segment: Global Segment\n"
    "    addressing: {{mode: shared, address: 172.16.50.1/24}}\n    advertise: false\n"
)
CORP: Final = "{mode: access, vlan: 10}"
ON_CORP: Final = f"GE1: {CORP}"
ON_VOICE: Final = "GE1: {mode: access, vlan: 30}"
_UI_ROWS: Final = (
    Path(__file__).parents[1] / "fixtures/lab/7.0.1.2/overrides/vlan_rows.jsonl"
)


def edge_device_settings(
    fake: FakeVco, state: Path, edge: ResourceKey = SPOKE_2
) -> Row:
    stack = edge_configuration(fake, state, edge)
    return device_settings_row(fake, stack)["data"]


def spoke_profile_family(fake: FakeVco, state: Path, family: str = "edge6X0") -> Row:
    return device_settings_row(fake, ids_of(state)[SPOKE])["data"]["models"][family]


def spoke_2_lan(fake: FakeVco, state: Path) -> Row:
    return edge_device_settings(fake, state)["lan"]


def spoke_2_networks(fake: FakeVco, state: Path) -> list[Row]:
    return spoke_2_lan(fake, state)["networks"]


def spoke_2_vlan(fake: FakeVco, state: Path, vlan_id: int) -> Row:
    rows = spoke_2_networks(fake, state)
    return next(row for row in rows if row["vlanId"] == vlan_id)


def _spoke_settings(fake: FakeVco, state: Path) -> Iterator[Row]:
    yield device_settings_row(fake, ids_of(state)[SPOKE])["data"]
    for edge in (SPOKE_1, SPOKE_2):
        yield edge_device_settings(fake, state, edge)


def in_the_vco(fake: FakeVco, state: Path, change: Callable[[list[Row]], None]) -> None:
    for data in _spoke_settings(fake, state):
        change(data["lan"]["networks"])


def add_beside_voice(
    vlan_id: int, name: str, *, segment_id: int = 0
) -> Callable[[list[Row]], None]:
    own = {"vlanId": vlan_id, "name": name, "segmentId": segment_id}

    def add(networks: list[Row]) -> None:
        voice = deepcopy(row_named(networks, "voice"))
        networks.append(voice | own | {"cidrIp": "172.16.77.1"})

    return add


def add_branch_segment(fake: FakeVco, state: Path) -> None:
    for data in _spoke_settings(fake, state):
        named = data["segments"][0]["segment"]
        branch = named | {"segmentId": 1, "name": "Branch", "type": "REGULAR"}
        data["segments"].append({"segment": branch})


def stated(folder: Path, *, remove: str = "", add: str = "") -> Documents:
    if remove:
        edit(folder, SPOKE_2_FILE, remove, "")
    append(folder, add)
    return load(folder)


def append(folder: Path, text: str, *, to: PurePosixPath = SPOKE_2_FILE) -> None:
    with (folder / to).open("a") as file:
        _ = file.write(text)


async def applied(
    root: Path, *changes: Callable[[Path], None]
) -> tuple[FakeVco, Path, Path]:
    fake, state = await u1_applied(root)
    files = copy_hub_and_spokes(root)
    for change in changes:
        change(files)
    assert (await run(fake, load(files), state)).ok
    return fake, state, files


def ui_add_edge_only(
    fake: FakeVco, state: Path, *, name: str = "edgeonly", vlan_id: int = 50
) -> None:
    last = json.loads(_UI_ROWS.read_text().splitlines()[-1])
    row = next(row for row in last["edge"] if row["name"] == "edgeonly")
    spoke_2_networks(fake, state).append(row | {"name": name, "vlanId": vlan_id})


def own_port(port: str) -> str:
    return f"overrides:\n  interfaces:\n    GE1: {port}\n"


def name_profile_vlan(folder: Path, vlan_id: int, name: str) -> None:
    if vlan_id == 50:
        edit(folder, SPOKE_FILE, "models:\n", f"{NEW_VLAN.format(name)}models:\n")
    else:
        edit(folder, SPOKE_FILE, "name: guest", f"name: {name}")


def take_over(folder: Path, port: str) -> None:
    edit(folder, SPOKE_2_FILE, "  GE1: {}\n", "")
    append(folder, own_port(port))


async def with_lab_on_no_port(tmp_path: Path) -> tuple[FakeVco, Path, Path]:
    fake, state = await u1_applied(tmp_path)
    folder = copy_hub_and_spokes(tmp_path)
    name_profile_vlan(folder, 50, "lab")
    assert (await run(fake, load(folder), state)).ok
    return fake, state, folder


def own(port: str) -> Callable[[Path], None]:
    return lambda files: take_over(files, port)


def guest_to(vlan_id: int) -> Callable[[Path], None]:
    return lambda files: renumber(files, corp=10, guest=vlan_id)


async def refused(fake: FakeVco, files: Path, state: Path) -> str:
    since = len(fake.calls)
    report = await run(fake, load(files), state)
    assert writes(fake, since) == []
    assert report.refused is not None
    return report.refused
