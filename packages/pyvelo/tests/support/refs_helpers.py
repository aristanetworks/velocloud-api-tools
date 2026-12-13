"""Configuration IDs and Global Segment values shared by the module store tests."""

from typing import Any

CONFIG = 100
DS_ID = 10
QOS_ID = 11

SEG0 = "11111111-1111-4111-8111-111111111111"
SEG0_OBJECT = 501


def hubless_vpn(vpn: dict[str, Any]) -> None:
    """Empty every hub list of *vpn* and turn edge to edge off."""
    vpn["edgeToEdge"] = False
    vpn["edgeToEdgeHub"]["enabled"] = False
    vpn["edgeToEdgeHub"]["vpnHubs"] = []
    vpn["edgeToEdgeDetail"]["vpnHubs"] = []
    if "backHaulEdges" in vpn:
        vpn["backHaulEdges"] = []
