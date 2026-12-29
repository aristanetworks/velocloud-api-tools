"""The overlays of a VCO routed port row, and the keys the UI adds to one.

Take-over: the keys the UI adds to a profile's routed row, where the row lacks
them, when an edge overrides that port; the same on every device family.
"""

from collections.abc import Mapping
from typing import Final, Literal, NamedTuple, get_args

from pyvelo.core.json import Json

type PortRole = Literal["wan", "lan"]
type WanOverlay = Literal["auto_detected", "user_defined"]
type PortAddressing = Literal["dhcp", "static"]


class PortOverlay(NamedTuple):
    """A routed port's role and how its WAN links are found."""

    role: PortRole
    overlay: WanOverlay = "auto_detected"


MULTICAST_OFF: Final[Json] = {
    "igmp": {"enabled": False, "type": "IGMP_V2"},
    "igmpHostQueryIntervalSeconds": None,
    "igmpMaxQueryResponse": None,
    "pim": {"enabled": False, "type": "PIM_SM"},
    "pimHelloTimerSeconds": None,
    "pimKeepAliveTimerSeconds": None,
    "pimPruneIntervalSeconds": None,
}
RADIUS_OFF: Final[Json] = {"aclCheck": False, "enabled": False, "macBypass": []}
PORT_OVERLAYS: Final[Mapping[Json, PortOverlay]] = {
    "AUTO_DISCOVERED": PortOverlay("wan"),
    "USER_DEFINED": PortOverlay("wan", "user_defined"),
    "DISABLED": PortOverlay("lan"),
}
"""Each `wanOverlay` of a routed row as the port's role and overlay."""
WAN_OVERLAYS: Final[Mapping[PortOverlay, Json]] = {
    kind: wire for wire, kind in PORT_OVERLAYS.items()
}
ROLES: Final[Mapping[Json, PortRole]] = {
    wire: kind.role for wire, kind in PORT_OVERLAYS.items()
}
OVERLAYS: Final[Mapping[PortRole, Json]] = {
    role: WAN_OVERLAYS[PortOverlay(role)] for role in get_args(PortRole.__value__)
}
"""Each role's `wanOverlay` with auto-detected links; `v6Detail.wanOverlay` holds it."""
IGNORED: Final = frozenset({"vnfInsertion"})
"""Keys pyvelo neither reads nor sets on a routed row: a write keeps the row's own."""
EDGE_DHCP: Final = (("dhcpServer",), ("v6Detail", "dhcpServer"))
"""The edge's own DHCP server and relay settings on a routed row: a write keeps them."""
LAG_ONLY: Final = frozenset({"lacp", "slaveInterfaces"})
_UNSET_ADDRESSING: Final[Json] = {"interfaceAddress": None, "tagLogicalId": None}
ROUTED_COMMON: Final[Mapping[str, Json]] = {
    "multicast": MULTICAST_OFF,
    "trusted": False,
    "rpf": "SPECIFIC",
    "evdslModemAttached": False,
    "radiusAuthentication": RADIUS_OFF,
}
"""The keys a UI save adds to every routed row, of either role."""
TAKE_OVER: Final[Mapping[str, Json]] = {
    **ROUTED_COMMON,
    "dnsProxy": False,
    "addressing": _UNSET_ADDRESSING,
    "v6Detail": {
        "addressing": _UNSET_ADDRESSING,
        "advertise": False,
        "clientPrefixDelegation": {"enabled": False, "tagLogicalId": None},
        "dhcpServer": {
            "enabled": False,
            "leaseTimeSeconds": 3600,
            "baseDhcpAddr": 2,
            "staticReserved": 10,
            "numDhcpAddr": 10,
        },
    },
}
"""The keys the take-over adds where the profile's row lacks them."""
TAKE_OVER_DROPS: Final = ("v6Detail", "clientPrefixDelegation", "tag")
"""The key the take-over removes from the profile's row."""
SFP_TYPE: Final[Mapping[str, Json]] = {"sfpType": "standard"}
"""The key the take-over adds to an SFP port's row where it lacks it."""


def is_lag(row: Mapping[str, Json]) -> bool:
    """Whether *row* is a LAG port's: it holds LACP settings or member ports."""
    return "lacp" in row or bool(row.get("slaveInterfaces"))
