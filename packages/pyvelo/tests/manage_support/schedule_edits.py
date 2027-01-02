import re
from pathlib import Path
from typing import Final

from pyvelo.manage.load import Documents
from schedule_documents import retiring
from schedule_helpers import GROUP, HUB_AND_SPOKES, drop, edit, load, write

SPOKE_FILE: Final = "profiles/ut1-spoke.yaml"
SPOKE_EDGE_FILES: Final = ("edges/ut1-spoke-1.yaml", "edges/ut1-spoke-2.yaml")
GROUP_FILE: Final = "objects/address-groups/ut1-dc-servers.yaml"
GUEST_VLAN: Final = (
    "  20:\n    name: guest\n    segment: Global Segment\n"
    "    addressing: {mode: per_edge}\n    advertise: true\n"
    "    dhcp: {mode: server, lease: 4h}\n"
)
LAB_VLAN: Final = (
    GUEST_VLAN.replace("guest", "lab").replace("20", "40").replace("4h", "24h")
)
BLOCK_X: Final = (
    "    firewall:\n      - name: block-x\n        match:\n"
    "          destination: {address_group: ut1-dc-servers}\n"
    "        action: deny\n"
)


PER_EDGE: Final = (
    "{mode: per_edge}\n    advertise: true\n    dhcp: {mode: server, lease: 4h}"
)
SHARED: Final = PER_EDGE.replace("per_edge", "shared, address: 172.16.20.1/24")
FIXED_ROW: Final = {
    "macAddress": "00:00:5e:00:53:01",
    "lanIp": "10.2.20.9",
    "description": "",
}


def without_files(root: Path, *files: str) -> Documents:
    for file in files:
        drop(root, file)
    return load(root)


def add_lab_vlan(root: Path) -> None:
    edit(root, SPOKE_FILE, "models:\n", f"{LAB_VLAN}models:\n")
    edit(root, SPOKE_FILE, "30]", "30, 40]")
    for n, file in enumerate(SPOKE_EDGE_FILES, 1):
        old = f"  20: {{address: 10.{n}.20.1/24}}\n"
        edit(root, file, old, f"{old}  40: {{address: 10.{n}.40.1/24}}\n")


def remove_guest_vlan(root: Path, profile: str = SPOKE_FILE) -> None:
    edit(root, profile, GUEST_VLAN, "")
    edit(root, profile, "[10, 20, ", "[10, ")


def remove_guest_addresses(root: Path, *files: str) -> None:
    for n, file in enumerate(files, 1):
        edit(root, file, f"  20: {{address: 10.{n}.20.1/24}}\n", "")


def remove_guest_but_for_spoke_2(root: Path) -> None:
    remove_guest_vlan(root)
    remove_guest_addresses(root, SPOKE_EDGE_FILES[0])


def make_ge3_access(root: Path) -> None:
    routed = "GE3: {mode: wan, addressing: dhcp, advertise: false}"
    edit(root, SPOKE_FILE, routed, "GE3: {mode: access, vlan: 10}")


def change_corp_vlan_id(root: Path) -> None:
    edit(root, SPOKE_FILE, "  10:\n", "  11:\n")
    edit(root, SPOKE_FILE, "vlan: 10}", "vlan: 11}")
    edit(root, SPOKE_FILE, "vlans: [10, ", "vlans: [11, ")
    for file in SPOKE_EDGE_FILES:
        edit(root, file, "  10: {", "  11: {")


def add_spoke_b(root: Path) -> None:
    text = (root / SPOKE_FILE).read_text()
    write(root, "profiles/ut1-spoke-b.yaml", text.replace("ut1-spoke", "ut1-spoke-b"))


def move_spoke_1(root: Path) -> None:
    edit(root, SPOKE_EDGE_FILES[0], "profile: ut1-spoke\n", "profile: ut1-spoke-b\n")


def add_hub_2(root: Path) -> None:
    hub = (root / "edges/ut1-hub-1.yaml").read_text().replace("2.2/30", "2.6/30")
    write(root, "edges/ut1-hub-2.yaml", hub.replace("ut1-hub-1", "ut1-hub-2"))


def swap_spoke_hub(root: Path) -> None:
    edit(root, SPOKE_FILE, "hubs: [ut1-hub-1]", "hubs: [ut1-hub-2]")
    edit(root, SPOKE_FILE, "backhaul: [ut1-hub-1]", "backhaul: [ut1-hub-2]")


def turn_spoke_vpn_off(root: Path) -> None:
    edit(
        root,
        SPOKE_FILE,
        "    vpn:\n      hubs: [ut1-hub-1]\n      backhaul: [ut1-hub-1]\n"
        "      conditional_backhaul: true\n",
        "",
    )


def remove_block_x(root: Path) -> Documents:
    edit(root, SPOKE_FILE, BLOCK_X, "")
    return retiring(without_files(root, GROUP_FILE), GROUP)


def hub_files(root: Path, profile: str, hub: str, listed: str) -> None:
    text = (HUB_AND_SPOKES / "profiles/ut1-hub.yaml").read_text()
    text = text.replace("vpn: {}", f"vpn: {{hubs: [{listed}]}}")
    write(root, f"profiles/{profile}.yaml", text.replace("ut1-hub", profile))
    edge = (HUB_AND_SPOKES / "edges/ut1-hub-1.yaml").read_text()
    edge = edge.split("segments:")[0].replace("ut1-hub-1", hub)
    write(root, f"edges/{hub}.yaml", edge.replace("ut1-hub", profile))


def only_the_target(tmp_path: Path) -> Path:
    root = tmp_path / "files"
    write(root, "target.yaml", (HUB_AND_SPOKES / "target.yaml").read_text())
    return root


def two_hubs(tmp_path: Path) -> Documents:
    root = only_the_target(tmp_path)
    hub_files(root, "hub-a", "hub-a-1", "hub-b-1")
    hub_files(root, "hub-b", "hub-b-1", "hub-a-1")
    return load(root)


def renumber(folder: Path, *, corp: int, guest: int) -> None:
    ids = {"10": str(corp), "20": str(guest)}
    for file in (SPOKE_FILE, *SPOKE_EDGE_FILES):
        text = (folder / file).read_text()
        text = re.sub(r"(?<![\w./])(10|20)(?![\w./])", lambda m: ids[m[0]], text)
        _ = (folder / file).write_text(text)


def trade_vlans(folder: Path, one: int, two: int, *files: str) -> None:
    ids = {str(one): str(two), str(two): str(one)}
    for file in files:
        text = (folder / file).read_text()
        text = re.sub(r"(?m)^  (\d+):", lambda m: f"  {ids.get(m[1], m[1])}:", text)
        _ = (folder / file).write_text(text)


def fixed(address: str) -> str:
    return f"fixed: [{{mac: '00:00:5e:00:53:01', address: {address}}}]"


def give_fixed_ip(files: Path, octet: int) -> None:
    old = f"  {octet}: {{address: 10.2.{octet}.1/24"
    edit(files, SPOKE_EDGE_FILES[1], old, f"{old}, {fixed(f'10.2.{octet}.9')}")


def share_guest(files: Path) -> None:
    edit(files, SPOKE_FILE, PER_EDGE, SHARED)


def take_over_guest(files: Path) -> None:
    with (files / SPOKE_EDGE_FILES[1]).open("a") as file:
        _ = file.write(
            "overrides:\n  vlans:\n    20: {address: 10.2.20.1/24, advertise: true}\n"
        )


def trade_guest_and_voice(files: Path) -> None:
    trade_vlans(files, 20, 30, SPOKE_FILE, *SPOKE_EDGE_FILES)
