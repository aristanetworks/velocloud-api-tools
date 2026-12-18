"""The keys a VCO routed port row holds when present, common and by role."""

from collections.abc import Mapping
from typing import Final, Literal

from pyvelo.core.json import Json

type PortRole = Literal["lan", "wan"]

IF_PRESENT_ROUTED: Final[dict[str, Json]] = {
    # The VCO UI shows a routed port's absent pingResponse as on, unlike a VLAN's.
    "pingResponse": True,
    "dnsProxy": False,
    "trusted": False,
    "rpf": "SPECIFIC",
    "slaveInterfaces": [],
    "evdslModemAttached": False,
    "vnfInsertion": False,
    "radiusAuthentication": {"aclCheck": False, "enabled": False, "macBypass": []},
}
IF_PRESENT_WAN: Final[dict[str, Json]] = {
    "advertise": False,
    "underlayAccounting": True,
}
IF_PRESENT_LAN: Final[dict[str, Json]] = {
    "advertise": True,
    "underlayAccounting": False,
}
IF_PRESENT_BY_ROLE: Final[Mapping[PortRole, Mapping[str, Json]]] = {
    "wan": IF_PRESENT_WAN,
    "lan": IF_PRESENT_LAN,
}
ROLES: Final[dict[Json, PortRole]] = {
    "AUTO_DISCOVERED": "wan",
    "DISABLED": "lan",
}
LAG_ONLY: Final = frozenset({"lacp", "slaveInterfaces"})
