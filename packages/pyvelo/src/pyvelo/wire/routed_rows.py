"""The keys a VCO routed port row holds when present, common and by role."""

from collections.abc import Mapping
from typing import Final, Literal

from pyvelo.core.json import Json

type PortRole = Literal["lan", "wan"]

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
IF_PRESENT_ROUTED: Final[Mapping[str, Json]] = {
    # The VCO UI shows a routed port's absent pingResponse as on, unlike a VLAN's.
    "pingResponse": True,
    "dnsProxy": False,
    "trusted": False,
    "rpf": "SPECIFIC",
    "slaveInterfaces": [],
    "evdslModemAttached": False,
    "vnfInsertion": False,
    "radiusAuthentication": RADIUS_OFF,
}
IF_PRESENT_WAN: Final[Mapping[str, Json]] = {
    "advertise": False,
    "underlayAccounting": True,
}
IF_PRESENT_LAN: Final[Mapping[str, Json]] = {
    "advertise": True,
    "underlayAccounting": False,
}
IF_PRESENT_BY_ROLE: Final[Mapping[PortRole, Mapping[str, Json]]] = {
    "wan": IF_PRESENT_WAN,
    "lan": IF_PRESENT_LAN,
}
ROLES: Final[Mapping[Json, PortRole]] = {
    "AUTO_DISCOVERED": "wan",
    "DISABLED": "lan",
}
LAG_ONLY: Final = frozenset({"lacp", "slaveInterfaces"})
