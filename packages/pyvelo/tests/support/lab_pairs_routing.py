from typing import Final

from lab_pair_rows import (
    BGP,
    CLOUD_SECURITY,
    HUB,
    HUB_EDGE,
    INTERFACES,
    SPOKE,
    VPN,
    Pair,
    check,
    lab,
)
from lab_stages import FIXTURES
from pyvelo.config.model import ResourceKey

ROUTING_PAIRS: Final = (
    lab(
        "04-hub-edge-provisioned",
        "05-hub-edge-ge4-bgp",
        HUB_EDGE,
        INTERFACES,
        clean=False,
    ),
    lab("04-hub-edge-provisioned", "05-hub-edge-ge4-bgp", HUB_EDGE, BGP, clean=False),
    check(
        "14-bgp-off",
        ("0-setup", "1-bgp-off-only"),
        ResourceKey("Edge", "chk-14-h"),
        BGP,
    ),
    lab("05-hub-edge-ge4-bgp", "06-hub-cloud-vpn", HUB, VPN, clean=True),
    Pair(
        (FIXTURES, "07-spoke-profile-created"),
        (FIXTURES, "08-hub-designated"),
        SPOKE,
        VPN,
        clean=False,
        ui=False,
        hubs_designated=True,
    ),
    lab("08-hub-designated", "09-backhaul", SPOKE, VPN, clean=True),
    lab("33-trunk-native-vlan", "34-cbh-off", SPOKE, VPN, clean=True),
    lab("14-delete-vlan1", "15-css-profile", SPOKE, CLOUD_SECURITY, clean=True),
    check("11-vpn-off", ("2-restore", "3-vpn-off-cleared"), "chk-11-sp", VPN),
    check(
        "12-css-off",
        ("2-restore", "3-css-off-first-save-shape"),
        "chk-12-p",
        CLOUD_SECURITY,
    ),
)
