"""Reads shared by the firewall and business policy rules."""

from collections.abc import Callable, Mapping
from ipaddress import IPv4Network
from typing import Final, NamedTuple, TypedDict

from pyvelo.config.bindings.base import Names, Read, Unrepresentable
from pyvelo.config.bindings.helpers import built, ipv4_prefix, read_each
from pyvelo.config.flatten import render_value
from pyvelo.config.model.common import IpProtocol, PortRange, Ports, number_or_range
from pyvelo.config.model.rule_match import PROTOCOL_NUMBERS, Endpoint, GroupRef, Side
from pyvelo.core.base import is_int
from pyvelo.core.json import Absent, Json, is_dict

ANY_HOST: Final = "255.255.255.255"
_ANY_MASKS: Final = ("any", ANY_HOST)
TYPICAL_MATCH: Final[dict[str, Json]] = {
    "classid": -1,
    "dipV6": "any",
    "dport_high": -1,
    "dport_low": -1,
    "dscp": -1,
    "dvlan": -1,
    "hostname": "",
    "ipVersion": "IPv4v6",
    "os_version": -1,
    "proto": -1,
    "sip": "any",
    "sipV6": "any",
    "sport_high": -1,
    "sport_low": -1,
    "svlan": -1,
}
TYPICAL_MATCH_IF_PRESENT: Final[dict[str, Json]] = {
    "dInterface": "",
    "d_rule_type": "prefix",
    "sInterface": "",
    "s_rule_type": "prefix",
}
V6_KEYS: Final = frozenset({"sipV6", "dipV6"})
DESTINATION_KEYS: Final = frozenset({"dip", "dsm", "ssm", "dAddressGroup"})
RULE_KEYS: Final = frozenset({"name", "match", "action", "ruleLogicalId"})
ANY_NUMBER: Final = -1
PROTOCOL_KEY: Final = "proto"
_PROTOCOLS: Final[Mapping[int, IpProtocol]] = {
    number: protocol for protocol, number in PROTOCOL_NUMBERS.items()
}


class SideKeys(NamedTuple):
    """The match keys that state one side of a rule."""

    ip: str
    mask: str
    address_group: str
    service_group: str
    port_low: str
    port_high: str
    rule_type: str


SIDE_KEYS: Final[Mapping[Side, SideKeys]] = {
    "source": SideKeys(
        "sip",
        "ssm",
        "sAddressGroup",
        "sPortGroup",
        "sport_low",
        "sport_high",
        "s_rule_type",
    ),
    "destination": SideKeys(
        "dip",
        "dsm",
        "dAddressGroup",
        "dPortGroup",
        "dport_low",
        "dport_high",
        "d_rule_type",
    ),
}
TRAFFIC_KEYS: Final = frozenset(
    {PROTOCOL_KEY, *(key for keys in SIDE_KEYS.values() for key in keys)}
)


class Traffic(TypedDict):
    """A rule's sides, protocol and ports, as the match model's fields."""

    source: Endpoint | None
    destination: Endpoint | None
    protocol: IpProtocol | None
    source_ports: Ports | None
    destination_ports: Ports | None


def _any_mask(
    label: str, match: Mapping[str, Json], key: str
) -> Unrepresentable | None:
    mask = match.get(key)
    if mask in _ANY_MASKS:
        return None
    return Unrepresentable(f'{label} match: {key} is {render_value(mask)}, not "any"')


def rule_destination(
    label: str, match: Mapping[str, Json], names: Names
) -> Read[Endpoint | None]:
    """A rule's destination: groups, a prefix or None; its source is any."""
    return _any_mask(label, match, "ssm") or read_endpoint(
        label, match, names, "destination"
    )


def _group(
    label: str, noun: str, names: Mapping[str, str], logical_id: Json
) -> Read[str | None]:
    if logical_id is None:
        return None
    name = names.get(str(logical_id))
    if name is None:
        return Unrepresentable(f"{label}: no {noun} has logicalId {logical_id!r}")
    return name


def _prefix(label: str, side: Side, ip: Json, mask: Json) -> Read[IPv4Network]:
    at = f"{label}: {side} {render_value(ip)}/{render_value(mask)}"
    if not isinstance(ip, str) or not (isinstance(mask, str) or is_int(mask)):
        return Unrepresentable(f"{at} is no prefix")
    return ipv4_prefix(at, ip, mask)


def _groups(
    label: str, match: Mapping[str, Json], names: Names, keys: SideKeys
) -> Read[tuple[str | None, str | None]]:
    address = _group(
        label, "address group", names.address_groups, match.get(keys.address_group)
    )
    if isinstance(address, Unrepresentable):
        return address
    service = _group(
        label, "service group", names.service_groups, match.get(keys.service_group)
    )
    if isinstance(service, Unrepresentable):
        return service
    return address, service


def read_endpoint(
    label: str, match: Mapping[str, Json], names: Names, side: Side
) -> Read[Endpoint | None]:
    """One side of a rule: groups, an IPv4 prefix, or None for any address."""
    keys = SIDE_KEYS[side]
    groups = _groups(label, match, names, keys)
    if isinstance(groups, Unrepresentable):
        return groups
    address, service = groups
    ip = match.get(keys.ip)
    grouped = address is not None or service is not None
    if ip != "any":
        if grouped:
            return Unrepresentable(
                f"{label}: the {side} names a group and also {keys.ip}"
                f" {render_value(ip)}; the UI sets one or the other"
            )
        return _prefix(label, side, ip, match.get(keys.mask))
    if problem := _any_mask(label, match, keys.mask):
        return problem
    if not grouped:
        return None
    return built(label, lambda: GroupRef(address_group=address, service_group=service))


def _ports(label: str, match: Mapping[str, Json], side: Side) -> Read[Ports | None]:
    keys = SIDE_KEYS[side]
    low, high = match.get(keys.port_low), match.get(keys.port_high)
    if not is_int(low) or not is_int(high):
        return Unrepresentable(
            f"{label} match: {keys.port_low} and {keys.port_high} are"
            f" {render_value(low)} and {render_value(high)}, not port numbers"
        )
    if low == high == ANY_NUMBER:
        return None
    return number_or_range(
        low,
        high,
        lambda low, high: built(
            f"{label} {side} ports", lambda: PortRange(low=low, high=high)
        ),
    )


def _protocol(label: str, match: Mapping[str, Json]) -> Read[IpProtocol | None]:
    number = match.get(PROTOCOL_KEY)
    if number == ANY_NUMBER:
        return None
    if is_int(number) and (protocol := _PROTOCOLS.get(number)) is not None:
        return protocol
    return Unrepresentable(
        f"{label} match: {PROTOCOL_KEY} is {render_value(number)},"
        " not tcp, udp, gre, icmp or any"
    )


def read_traffic(label: str, match: Mapping[str, Json], names: Names) -> Read[Traffic]:
    """A rule's sides, protocol and ports, or why they are unrepresentable."""
    source = read_endpoint(label, match, names, "source")
    if isinstance(source, Unrepresentable):
        return source
    destination = read_endpoint(label, match, names, "destination")
    if isinstance(destination, Unrepresentable):
        return destination
    protocol = _protocol(label, match)
    if isinstance(protocol, Unrepresentable):
        return protocol
    source_ports = _ports(label, match, "source")
    if isinstance(source_ports, Unrepresentable):
        return source_ports
    destination_ports = _ports(label, match, "destination")
    if isinstance(destination_ports, Unrepresentable):
        return destination_ports
    return Traffic(
        source=source,
        destination=destination,
        protocol=protocol,
        source_ports=source_ports,
        destination_ports=destination_ports,
    )


def application_name(
    label: str, app_id: Json | Absent, names: Names
) -> Read[str | None]:
    """The application *app_id* names; None for -1, any application."""
    if not is_int(app_id):
        return Unrepresentable(
            f"{label} match: appid is {render_value(app_id)}, not an ID"
        )
    if app_id == ANY_NUMBER:
        return None
    application = names.applications.get(app_id)
    if application is None:
        return Unrepresentable(f"{label}: no application has ID {app_id}")
    return application


def read_rules[T](
    kind: str, rows: list[Json], read: Callable[[Json], Read[T]]
) -> Read[tuple[T, ...]]:
    """*read* of each rule in order, or why not; two rules of one name are held."""
    seen: set[str] = set()
    for row in rows:
        name = row.get("name") if is_dict(row) else None
        if isinstance(name, str):
            if name in seen:
                return Unrepresentable(f"{kind} rule {name!r}: named twice")
            seen.add(name)
    return read_each(rows, read)
