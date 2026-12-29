"""The roles and overlays of a VCO routed port row, and its blocks turned off."""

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
DEFAULT_LACP: Final[Json] = {
    "mode": "Active",
    "sysPriority": 65535,
    "lacpRate": 0,
}
"""The LACP settings of a LAG that nobody has changed, the only ones pyvelo reads."""
