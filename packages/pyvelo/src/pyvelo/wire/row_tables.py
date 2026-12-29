"""What a port or VLAN row means by an absent key, and which values pyvelo reads.

Legend:
- meaning: what a row says about a key once absent and null keys hold what the VCO
  UI shows for them, and keys without effect hold that too.
- idle: a stored value that has no effect while other keys have given meanings.
"""

from collections.abc import Mapping, Sequence
from enum import Enum, auto
from typing import Final, NamedTuple

from pyvelo.core.json import Json, copy_json, dig, is_dict, same_json
from pyvelo.wire.routed_rows import MULTICAST_OFF, RADIUS_OFF


class Required(Enum):
    """The marker for a key whose absence has no meaning: it stays as stored."""

    REQUIRED = auto()


class Modeled(Enum):
    """The marker for a key that a reader turns into a field or checks itself."""

    MODELED = auto()


class Unchecked(Enum):
    """The marker for a key no field holds, whose value on a profile is not checked."""

    UNCHECKED = auto()


REQUIRED: Final = Required.REQUIRED
MODELED: Final = Modeled.MODELED
UNCHECKED: Final = Unchecked.UNCHECKED


class Idle(NamedTuple):
    """A condition for a key to have no effect: *path* means *value*."""

    path: tuple[str, ...]
    value: Json


class Key(NamedTuple):
    """One key of a row; an idle object keeps those of its keys that a table lists."""

    path: tuple[str, ...]
    absent: Json | Required
    """What an absent or null key means."""
    reads: Json | Modeled | Unchecked
    """The one value pyvelo reads, any other making the row unreadable; or a marker."""
    idle: tuple[Idle, ...] = ()
    """The conditions that together leave the key without effect; none, never."""


BLOCK_OFF: Final[dict[str, Json]] = {"enabled": False}
"""A block of settings with a switch of its own, off."""
_OSPF: Final = (
    Key(
        ("ospf",),
        absent=BLOCK_OFF,
        reads=UNCHECKED,
        idle=(Idle(("ospf", "enabled"), value=False),),
    ),
    Key(("ospf", "enabled"), absent=False, reads=False),
)
_V6_DETAIL: Final = Key(
    ("v6Detail",),
    absent=REQUIRED,
    reads=UNCHECKED,
    idle=(Idle(("disableV6",), value=True),),
)
_AUTONEGOTIATED: Final = (Idle(("l2", "autonegotiation"), value=True),)
_MULTICAST_OFF: Final = (
    Idle(("multicast", "igmp", "enabled"), value=False),
    Idle(("multicast", "pim", "enabled"), value=False),
)

ROUTED_ROW: Final[tuple[Key, ...]] = (
    Key(("name",), absent=REQUIRED, reads=MODELED),
    Key(("disabled",), absent=REQUIRED, reads=MODELED),
    Key(("override",), absent=False, reads=MODELED),
    Key(("description",), absent="", reads=MODELED),
    Key(("wanOverlay",), absent=REQUIRED, reads=MODELED),
    Key(("segmentId",), absent=REQUIRED, reads=MODELED),
    Key(("addressing", "type"), absent=REQUIRED, reads=MODELED),
    Key(("addressing", "cidrIp"), absent=None, reads=MODELED),
    Key(("addressing", "cidrPrefix"), absent=None, reads=MODELED),
    Key(("addressing", "netmask"), absent=None, reads=MODELED),
    Key(("addressing", "gateway"), absent=None, reads=MODELED),
    Key(("addressing", "interfaceAddress"), absent=None, reads=None),
    Key(("addressing", "tagLogicalId"), absent=None, reads=None),
    Key(("addressing", "username"), absent=None, reads=UNCHECKED),
    Key(("addressing", "password"), absent=None, reads=UNCHECKED),
    Key(("advertise",), absent=False, reads=MODELED),
    Key(("natDirect",), absent=REQUIRED, reads=MODELED),
    Key(("dnsProxy",), absent=False, reads=MODELED),
    # The VCO UI shows a routed port's absent pingResponse as on, unlike a VLAN's.
    Key(("pingResponse",), absent=True, reads=MODELED),
    # The VCO checks an untrusted port as SPECIFIC too, so trust alone changes nothing.
    Key(
        ("trusted",),
        absent=False,
        reads=MODELED,
        idle=(Idle(("rpf",), value="SPECIFIC"),),
    ),
    Key(
        ("rpf",),
        absent="SPECIFIC",
        reads=MODELED,
        idle=(Idle(("trusted",), value=False),),
    ),
    Key(("underlayAccounting",), absent=True, reads=MODELED),
    Key(("edgeToEdgeEncryption",), absent=True, reads=MODELED),
    Key(("evdslModemAttached",), absent=False, reads=False),
    Key(("encryptOverlay",), absent=True, reads=True),
    Key(("overlayPreference",), absent=REQUIRED, reads="IPv4"),
    Key(("disableV4",), absent=REQUIRED, reads=False),
    Key(("disableV6",), absent=REQUIRED, reads=True),
    Key(("vlanId",), absent=None, reads=None),
    Key(("subinterfaces",), absent=[], reads=UNCHECKED),
    Key(("sfpType",), absent="standard", reads=UNCHECKED),
    Key(("l2", "autonegotiation"), absent=REQUIRED, reads=True),
    Key(("l2", "speed"), absent=REQUIRED, reads=UNCHECKED, idle=_AUTONEGOTIATED),
    Key(("l2", "duplex"), absent=REQUIRED, reads=UNCHECKED, idle=_AUTONEGOTIATED),
    Key(("l2", "MTU"), absent=REQUIRED, reads=1500),
    Key(("l2", "lldp"), absent=BLOCK_OFF, reads=MODELED),
    Key(("l2", "losDetection"), absent=False, reads=UNCHECKED),
    Key(
        ("l2", "probeInterval"),
        absent="3",
        reads=UNCHECKED,
        idle=(Idle(("l2", "losDetection"), value=False),),
    ),
    *_OSPF,
    Key(("ospf", "override"), absent=False, reads=UNCHECKED),
    Key(("multicast",), absent=MULTICAST_OFF, reads=UNCHECKED, idle=_MULTICAST_OFF),
    Key(("radiusAuthentication",), absent=RADIUS_OFF, reads=RADIUS_OFF),
    Key(
        ("dhcpServer",),
        absent=BLOCK_OFF,
        reads=UNCHECKED,
        idle=(Idle(("dhcpServer", "enabled"), value=False),),
    ),
    _V6_DETAIL,
    Key(("cellular",), absent=None, reads=UNCHECKED),
    Key(("slave",), absent=False, reads=False),
    # A row that holds lacp is a LAG port's, so an absent one is never filled.
    Key(("lacp",), absent=REQUIRED, reads=UNCHECKED),
    Key(("slaveInterfaces",), absent=[], reads=[]),
)
"""A routed port row's keys. `vnfInsertion` is ignored, so it is not one of them."""
VLAN_ROW: Final[tuple[Key, ...]] = (
    Key(("name",), absent=REQUIRED, reads=MODELED),
    Key(("vlanId",), absent=REQUIRED, reads=MODELED),
    Key(("segmentId",), absent=REQUIRED, reads=MODELED),
    Key(("override",), absent=False, reads=False),
    Key(("angularUpdate",), absent=None, reads=UNCHECKED),
    Key(("description",), absent="", reads=UNCHECKED),
    Key(("pingResponse",), absent=False, reads=MODELED),
    Key(("dnsProxy",), absent=True, reads=MODELED),
    Key(("advertise",), absent=False, reads=MODELED),
    Key(("bindEdgeAddress",), absent=REQUIRED, reads=MODELED),
    Key(("cidrIp",), absent=None, reads=MODELED),
    Key(("cidrPrefix",), absent=None, reads=MODELED),
    Key(("netmask",), absent=REQUIRED, reads=MODELED),
    Key(("baseDhcpAddr",), absent=REQUIRED, reads=MODELED),
    Key(("numDhcpAddr",), absent=REQUIRED, reads=MODELED),
    Key(("staticReserved",), absent=REQUIRED, reads=MODELED),
    Key(("fixedIp",), absent=[], reads=MODELED),
    Key(("interfaces",), absent=None, reads=UNCHECKED),
    Key(("dhcp",), absent=REQUIRED, reads=MODELED),
    Key(("interfaceAddress",), absent=None, reads=None),
    Key(("tagLogicalId",), absent=None, reads=None),
    Key(("cost",), absent=10, reads=10),
    Key(("disabled",), absent=False, reads=False),
    Key(("disableV4",), absent=False, reads=False),
    Key(("disableV6",), absent=False, reads=True),
    Key(("vnfInsertion",), absent=None, reads=None),
    Key(
        ("multicast",),
        absent=MULTICAST_OFF,
        reads=MULTICAST_OFF,
        idle=_MULTICAST_OFF,
    ),
    Key(("radiusAuthentication",), absent=RADIUS_OFF, reads=RADIUS_OFF),
    *_OSPF,
    Key(("ospf", "override"), absent=False, reads=False),
    _V6_DETAIL,
)
"""A VLAN row's keys. `angularUpdate` is listed, but never tells two rows apart."""


def made_at(row: dict[str, Json], path: Sequence[str]) -> dict[str, Json] | None:
    """The object at *path* in *row*, each absent or null one added; None for others."""
    holder = row
    for part in path:
        if holder.get(part) is None:
            holder[part] = {}
        inner = holder[part]
        if not is_dict(inner):
            return None
        holder = inner
    return holder


def _set_absent(row: dict[str, Json], key: Key) -> None:
    """Give *key* its absent value in *row*; without one, remove the key."""
    *parents, last = key.path
    if (holder := made_at(row, parents)) is None:
        return
    if isinstance(key.absent, Required):
        holder.pop(last, None)
    else:
        holder[last] = copy_json(key.absent)


def _is_idle(row: dict[str, Json], idle: Sequence[Idle]) -> bool:
    return bool(idle) and all(
        same_json(dig(row, *condition.path), condition.value) for condition in idle
    )


def _reset_idle(row: dict[str, Json], key: Key, table: Sequence[Key]) -> None:
    stored = dig(row, *key.path)
    _set_absent(row, key)
    block = dig(row, *key.path)
    if is_dict(stored) and is_dict(block):
        own = {other.path[-1] for other in table if other.path[:-1] == key.path}
        block |= {name: value for name, value in stored.items() if name in own}


def meanings(row: Mapping[str, Json], table: Sequence[Key]) -> dict[str, Json]:
    """A copy of *row* with each absent, null or idle key of *table* at its meaning.

    An idle key whose absence has no meaning is left out; one in no table is kept.
    """
    meant = copy_json(dict(row))
    for key in table:
        if not isinstance(key.absent, Required) and dig(meant, *key.path) is None:
            _set_absent(meant, key)
    for key in table:
        if _is_idle(meant, key.idle):
            _reset_idle(meant, key, table)
    return meant
