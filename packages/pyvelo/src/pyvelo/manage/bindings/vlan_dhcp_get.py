"""A VLAN row's DHCP: its pool, and its server with options, relay or off.

The stored forms the writes use (`option_row`, `NO_RELAY`, `DhcpPool.wire`) are
here because a read is clean only when the row holds what a write would store.
"""

import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import timedelta
from ipaddress import IPv4Address, IPv4Network
from typing import ClassVar, Final, NotRequired, TypedDict

from pyvelo.core.json import ABSENT, Json, copy_json, is_dict, is_list, whole
from pyvelo.manage.bindings.base import Read, Unrepresentable
from pyvelo.manage.bindings.helpers import built, expect, read_each
from pyvelo.manage.flatten import render_value
from pyvelo.manage.model.dhcp_option import (
    DHCP_OPTION_ADAPTER,
    DhcpAddressesOption,
    DhcpAddressOption,
    DhcpDomainOption,
    DhcpFlagOption,
    DhcpNamesOption,
    DhcpNumberOption,
    DhcpOption,
    DhcpTextOption,
)
from pyvelo.manage.model.edge_vlans import default_pool
from pyvelo.manage.model.vlan import Dhcp, DhcpOff, DhcpRelay, DhcpServer
from pyvelo.wire.dhcp_options import (
    OPTION_TAGS,
    CatalogOption,
    DhcpOptionTag,
    catalog_option,
    is_dhcp_option_type,
)

_WHOLE_NUMBER: Final = re.compile(r"-?[0-9]+")
_FLAGS: Final[Mapping[int, bool]] = {0: False, 1: True}
NO_RELAY: Final[Mapping[str, Json]] = {
    "enabled": False,
    "servers": [],
    "sourceFromSecondaryIp": False,
}
SERVER_KEYS: Final = ("leaseTimeSeconds", "options")
"""The keys of a `dhcp` table that only the DHCP server uses."""


@dataclass(frozen=True)
class DhcpPool:
    """The DHCP pool of a VLAN: its netmask, first host, size and reserved count."""

    netmask: str
    base: int
    count: int
    static_reserved: int
    WIRE_KEYS: ClassVar[tuple[str, ...]] = (
        "netmask",
        "baseDhcpAddr",
        "numDhcpAddr",
        "staticReserved",
    )
    """The keys a VLAN row stores the pool under, in the order of the fields."""

    def wire(self) -> dict[str, Json]:
        """The pool as a VLAN row stores it."""
        fields = (self.netmask, self.base, self.count, self.static_reserved)
        return dict[str, Json](zip(self.WIRE_KEYS, fields, strict=True))


def dhcp_pool(prefix_length: int) -> DhcpPool:
    """The DHCP pool every VLAN of *prefix_length* takes."""
    pool = default_pool(prefix_length)
    if pool is None:
        raise ValueError(f"a /{prefix_length} has no DHCP host range")
    netmask = str(IPv4Network((0, prefix_length)).netmask)
    return DhcpPool(netmask, pool.start, pool.size, pool.reserved)


def pool_problem(
    label: str, row: dict[str, Json], length: int
) -> Unrepresentable | None:
    """Why the row's DHCP pool is not the one a /length takes, if it is not."""
    try:
        pool = dhcp_pool(length)
    except ValueError as error:
        return Unrepresentable(f"{label}: {error}")
    base, count = row.get("baseDhcpAddr"), row.get("numDhcpAddr")
    if (base, count) != (pool.base, pool.count):
        return Unrepresentable(
            f"{label}: the DHCP pool is base {base}, {count} addresses,"
            f" not the {pool.base}, {pool.count} a /{length} takes"
        )
    return expect(label, row, {"staticReserved": pool.static_reserved})


class _RelayWire(TypedDict):
    """The `dhcp.dhcpRelay` table of a VLAN row."""

    enabled: NotRequired[bool]
    servers: list[str]
    sourceFromSecondaryIp: NotRequired[bool]


class DhcpWire(TypedDict):
    """The `dhcp` table of a VLAN row."""

    enabled: bool
    leaseTimeSeconds: NotRequired[Json]
    options: NotRequired[Json]
    dhcpRelay: NotRequired[_RelayWire]


def _wire_value(option: DhcpOption) -> Json:
    match option:
        case DhcpAddressesOption() | DhcpNamesOption():
            return [str(item) for item in option.value]
        case DhcpAddressOption() | DhcpDomainOption():
            return [str(option.value)]
        case DhcpNumberOption():
            return str(option.value)
        case DhcpFlagOption():
            return "1" if option.value else "0"
        case DhcpTextOption():
            return option.value


def option_row(option: DhcpOption) -> dict[str, Json]:
    """The stored form of *option*; a preset carries its definition as metaData."""
    known = catalog_option(option.code)
    row: dict[str, Json] = {
        "option": option.code,
        "type": option.type if known is None else known.wire_type,
        "value": _wire_value(option),
    }
    if known is not None and known.meta_data is not None:
        row["metaData"] = copy_json(dict(known.meta_data))
    return row


class _OptionFields(TypedDict):
    """A stored option's fields, as the user model takes them."""

    code: int
    type: Json
    value: Json


def _integer(value: Json) -> Json:
    if isinstance(value, str) and _WHOLE_NUMBER.fullmatch(value):
        return int(value)
    return value


def _flag(value: Json) -> Json:
    number = whole(_integer(value))
    return value if number is None or number not in _FLAGS else _FLAGS[number]


def _value(tag: DhcpOptionTag, value: Json) -> Json:
    rules = OPTION_TAGS[tag]
    if rules.integers is not None:
        return _integer(value)
    return _flag(value) if rules.flag else value


def _known_fields(
    label: str, code: int, wire_type: Json, value: Json, known: CatalogOption
) -> Read[_OptionFields]:
    if wire_type != known.wire_type:
        shown = wire_type if isinstance(wire_type, str) else render_value(wire_type)
        return Unrepresentable(
            f"{label}: option {code} is stored as {shown};"
            f" pyvelo writes {known.wire_type}"
        )
    if OPTION_TAGS[known.kind].one_item:
        if not is_list(value) or len(value) != 1:
            return Unrepresentable(
                f"{label}: option {code}: value is {render_value(value)},"
                " not a one-item list"
            )
        value = value[0]
    return {"code": code, "type": known.kind, "value": _value(known.kind, value)}


def _fields(label: str, stored: dict[str, Json]) -> Read[_OptionFields]:
    code, wire_type = stored.get("option"), stored.get("type")
    value = stored.get("value")
    number = whole(code)
    if number is None:
        return Unrepresentable(f"{label}: option is {render_value(code)}")
    known = catalog_option(number)
    if known is not None:
        return _known_fields(label, number, wire_type, value, known)
    if is_dhcp_option_type(wire_type):
        value = _value(wire_type, value)
    return {"code": number, "type": wire_type, "value": value}


def _option(label: str, stored: Json) -> Read[DhcpOption]:
    if not is_dict(stored):
        return Unrepresentable(f"{label}: {render_value(stored)} is not an option")
    fields = _fields(label, stored)
    if isinstance(fields, Unrepresentable):
        return fields
    option = built(label, lambda: DHCP_OPTION_ADAPTER.validate_python(fields))
    if isinstance(option, Unrepresentable):
        return option
    written = option_row(option)
    seen = stored
    numeric = isinstance(option, DhcpNumberOption | DhcpFlagOption)
    if numeric and whole(stored.get("value")) is not None:
        seen = stored | {"value": written["value"]}
    if problem := expect(label, seen, written):
        return problem
    if extra := sorted(stored.keys() - written.keys()):
        return Unrepresentable(
            f"{label}: {', '.join(extra)} is not written for option {option.code}"
        )
    return option


def _server(label: str, dhcp: DhcpWire) -> Read[DhcpServer]:
    lease = dhcp.get("leaseTimeSeconds", ABSENT)
    if type(lease) is not int or lease <= 0:
        return Unrepresentable(
            f"{label}: dhcp.leaseTimeSeconds is {render_value(lease)}"
        )
    stored = dhcp.get("options", ABSENT)
    if not is_list(stored):
        return Unrepresentable(f"{label}: dhcp.options is {render_value(stored)}")
    options = read_each(
        enumerate(stored),
        lambda item: _option(f"{label} dhcp.options[{item[0]}]", item[1]),
    )
    if isinstance(options, Unrepresentable):
        return options
    return built(
        label,
        lambda: DhcpServer(
            mode="server", lease=timedelta(seconds=lease), options=options
        ),
    )


def _relay(label: str, dhcp: DhcpWire, relay: _RelayWire) -> Read[DhcpRelay]:
    if not dhcp["enabled"] or relay.get("enabled") is False:
        why = (
            "DHCP is off" if not dhcp["enabled"] else "dhcp.dhcpRelay.enabled is false"
        )
        shown = ", ".join(relay["servers"])
        return Unrepresentable(f"{label}: {why} but dhcp.dhcpRelay.servers is {shown}")
    try:
        servers = tuple(IPv4Address(server) for server in relay["servers"])
    except ValueError as error:
        return Unrepresentable(f"{label}: dhcp.dhcpRelay.servers: {error}")
    secondary = relay.get("sourceFromSecondaryIp", False)
    return built(
        label,
        lambda: DhcpRelay(
            mode="relay", servers=servers, source_from_secondary=secondary
        ),
    )


def read_dhcp(label: str, dhcp: DhcpWire) -> Read[Dhcp]:
    """The DHCP a VLAN row's `dhcp` table states, or why not.

    Under relay or off the VCO keeps the lease and options the UI hides; they
    are not read.
    """
    relay = dhcp.get("dhcpRelay", _RelayWire(servers=[]))
    if relay["servers"]:
        return _relay(label, dhcp, relay)
    if problem := expect(f"{label}: dhcp.dhcpRelay", relay, {}, NO_RELAY):
        return problem
    return _server(label, dhcp) if dhcp["enabled"] else DhcpOff(mode="off")
