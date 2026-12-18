from typing import Final

from lab_pair_rows import LAN, MODELS, VLANS, Pair, check, lab, provisioned
from lab_stages import VLAN_UI
from pyvelo.config.model import ResourceKey
from schedule_helpers import HUB, SPOKE, SPOKE_1, SPOKE_2

VLAN_UI_PROFILE: Final = ResourceKey("Profile", "chk-vlan-p")
VLAN_UI_EDGE: Final = ResourceKey("Edge", "chk-vlan-e")


def _vlan_ui(before: str, after: str, key: ResourceKey = VLAN_UI_PROFILE) -> Pair:
    return Pair((VLAN_UI, before), (VLAN_UI, after), key, VLANS, clean=False)


LAN_PAIRS: Final = (
    lab("09-backhaul", "10-vlans", SPOKE, VLANS, clean=True),
    lab("13-ge1-off-vlan1", "14-delete-vlan1", SPOKE, VLANS, clean=True),
    lab("10-vlans", "11-spoke-prune-models", SPOKE, MODELS, clean=True),
    lab("11-spoke-prune-models", "12-ge2-trunk", SPOKE, MODELS, clean=True),
    lab("12-ge2-trunk", "13-ge1-off-vlan1", SPOKE, MODELS, clean=True),
    lab("32-baseline-s3a", "33-trunk-native-vlan", SPOKE, MODELS, clean=True),
    lab("34-cbh-off", "35-scratch-vlan", SPOKE, LAN, clean=False),
    lab("35-scratch-vlan", "36-scratch-removed", SPOKE, LAN, clean=False),
    lab("02-hub-profile-created", "03-hub-ge4-routed", HUB, LAN, clean=False),
    check(
        "01-vlan-remove-one-write",
        ("0-setup", "1-remove-vlan-and-ports"),
        "chk-1-p",
        LAN,
    ),
    check(
        "02-profile-vlan-edge-rows",
        ("0-setup", "1-add-vlan-and-change-lease"),
        "chk-2-p",
        LAN,
    ),
    check("10-vlan-pool-prefixes", ("0-setup", "1-profile-pools"), "chk-10-p", VLANS),
    _vlan_ui("01-ping-off", "02-dns-proxy-off"),
    _vlan_ui("02-dns-proxy-off", "03-dhcp-off"),
    _vlan_ui("03-dhcp-off", "04-relay"),
    _vlan_ui("04-relay", "05-relay-secondary"),
    _vlan_ui("05-relay-secondary", "06-options"),
    _vlan_ui("06-options", "07a-new-per-edge"),
    _vlan_ui("07a-new-per-edge", "07b-new-shared"),
    _vlan_ui("07b-new-shared", "08-shared-advertise"),
    _vlan_ui("08-shared-advertise", "09-edge-address", VLAN_UI_EDGE),
    _vlan_ui("09-edge-address", "10-fixed-ip", VLAN_UI_EDGE),
    provisioned("17-spoke-edges", SPOKE_1),
    provisioned("17-spoke-edges", SPOKE_2),
    check(
        "10-vlan-pool-prefixes",
        ("1-profile-pools", "2-edge-addresses"),
        ResourceKey("Edge", "chk-10-e"),
        VLANS,
    ),
)
