"""The keys the VCO UI adds to a routed port row.

Take-over: the keys the UI adds to a profile's routed row, where the row lacks
them, when an edge overrides that port; the same on every device family.
"""

from collections.abc import Mapping
from typing import Final

from pyvelo.core.json import Json
from pyvelo.wire.families import PortType
from pyvelo.wire.routed_rows import DEFAULT_LACP
from pyvelo.wire.row_tables import ROUTED_ROW, meanings

_UNSET_ADDRESSING: Final[Json] = {"interfaceAddress": None, "tagLogicalId": None}
ROUTED_ABSENT: Final[Mapping[str, Json]] = meanings({}, ROUTED_ROW)
"""What each key of a routed row means where the row lacks it."""
ROUTED_COMMON: Final[Mapping[str, Json]] = {
    key: ROUTED_ABSENT[key]
    for key in (
        "multicast",
        "trusted",
        "rpf",
        "evdslModemAttached",
        "radiusAuthentication",
    )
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
TAKE_OVER_OF: Final[Mapping[PortType, Mapping[str, Json]]] = {
    "sfp": {"sfpType": "standard"},
    "lag": {"lacp": DEFAULT_LACP},
}
"""The keys the take-over adds to a port of one type where the row lacks them."""
