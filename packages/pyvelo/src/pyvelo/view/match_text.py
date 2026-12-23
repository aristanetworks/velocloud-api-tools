"""The traffic a stored firewall or business policy rule matches, in words."""

from collections.abc import Mapping
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv6Address, ip_address, ip_network
from typing import Final, Literal, get_args

from pyvelo.client.models.configuration.common import RuleMatchType
from pyvelo.core.json import ABSENT, Absent, Json
from pyvelo.core.narrowing import is_int
from pyvelo.manage.bindings.base import Names
from pyvelo.manage.bindings.rules_get import (
    ANY_HOST,
    GROUP_KINDS,
    PROTOCOL_KEY,
    SIDE_KEYS,
    SideKeys,
)
from pyvelo.manage.model.common import (
    ANY_NUMBER,
    IP_PROTOCOL_NUMBERS,
    protocols_by_number,
)
from pyvelo.manage.model.rule_match import Side
from pyvelo.manage.ownership import Kind
from pyvelo.view.answer import shown_name
from pyvelo.view.layers import Subject
from pyvelo.view.stored_rule import Say, StoredRule, number, one_of, text

type Cell = Literal["from", "to", "service", "app", "action", "route", "comment"]
"""A column of a rule table that a field of a rule can be in."""

MATCH: Final = "match"
_NSD_PREFIX: Final = "dc:"
_ANY: Final = "any"
_ANY_MASKS: Final = (_ANY, ANY_HOST, str(IPv6Address(2**128 - 1)))
_NO_MASKS: Final = (*_ANY_MASKS, None, ABSENT)
_USUAL_MASK_TYPE: Final[RuleMatchType] = "prefix"
_WILDCARD: Final[RuleMatchType] = "wildcard"
_PROTOCOLS: Final = protocols_by_number(IP_PROTOCOL_NUMBERS)
_VLAN_TYPES: Final = {"end-to-end": "", "local": "local VLAN only"}
_VERSIONS: Final[Mapping[str, tuple[int, ...]]] = {
    "IPv4": (4,),
    "IPv6": (6,),
    "IPv4v6": (4, 6),
}
_ONE_VERSION: Final[Mapping[str, int]] = {"icmp": 4, "icmpv6": 6}
FROM_AND_TO: Final[Mapping[Side, str]] = {"source": "from", "destination": "to"}
_PORTS: Final[Mapping[Side, str]] = {"source": "source ports", "destination": "ports"}
_GROUPS: Final[Mapping[Kind, str]] = {
    "AddressGroup": "group",
    "ServiceGroup": "service group",
}
_VLAN_KEYS: Final[Mapping[Side, str]] = {"source": "svlan", "destination": "dvlan"}
_ENDS: Final[Mapping[Side, Mapping[str, Say]]] = {
    "source": {
        _VLAN_KEYS["source"]: number("VLAN {}"),
        "sInterface": text("port {}", ""),
        "smac": text("MAC address {}", _ANY),
    },
    "destination": {
        _VLAN_KEYS["destination"]: number("VLAN {}"),
        "dInterface": text("port {}", ""),
        "hostname": text("domain {}", ""),
    },
}


@dataclass(frozen=True)
class MatchedSide:
    """What one side of a rule matches, in words and as a search needs it."""

    side: Side
    ends: str
    service_group: str
    notes: str
    ports: str
    vlan: Json | Absent
    networks: tuple[str, ...]
    group: str | None
    is_any: bool
    """Whether no address or group restricts this side."""
    any_in: frozenset[int]
    """The IP versions in which this side is any address."""
    is_comparable: bool
    """Whether an address can be compared with all that restricts this side."""

    @property
    def addresses(self) -> str:
        """The addresses, ports of the edge and VLANs; nothing for any."""
        if not self.notes:
            return self.ends
        otherwise = "any address" if self.is_any else "some address"
        return f"{self.ends or otherwise} {self.notes}"

    @property
    def text(self) -> str:
        """The side as a sentence has it."""
        ends = " and ".join(filter(None, (self.ends, self.service_group)))
        otherwise = "any address" if self.is_any else "some address"
        if ends or self.notes:
            named = f"{FROM_AND_TO[self.side]} {ends or otherwise}"
            return " ".join(filter(None, (named, self.notes, self.ports)))
        return self.ports


@dataclass(frozen=True)
class Matched:
    """What a rule matches, in words."""

    application: str
    category: str
    dscp: str
    client: str
    version: str
    is_version_shown: bool
    """Whether the addresses or the protocol already say the IP version."""
    protocol: str
    sides: Mapping[Side, MatchedSide]

    @property
    def text(self) -> str:
        """All of it on one line; no text where the rule states no condition."""
        application = f"application {self.application}" if self.application else ""
        version = "" if self.is_version_shown else self.version
        parts = [application, self.category, self.dscp, self.client, version]
        parts += [self.protocol, *(side.text for side in self.sides.values())]
        return " ".join(filter(None, parts))

    @property
    def networks(self) -> str:
        """The networks a search finds the rule by."""
        return " ".join(net for side in self.sides.values() for net in side.networks)

    @property
    def service(self) -> str:
        """The protocol, ports and marks, the IP version aside."""
        source, destination = self.sides["source"], self.sides["destination"]
        ports = destination.ports
        parts = [
            self.protocol,
            ports.removeprefix("ports ") if self.protocol else ports,
            source.ports,
            destination.service_group,
            f"source {source.service_group}" if source.service_group else "",
            self.dscp,
        ]
        return " ".join(filter(None, parts))


@dataclass(frozen=True)
class _End:
    """An address of one side, and the network that covers it."""

    text: str
    network: str = ""


def _mask_bits(mask: Json | Absent, address: IPv4Address | IPv6Address) -> int | None:
    """*mask*, a prefix length or an address, as a number; None for anything else."""
    ones, longest = 2**address.max_prefixlen - 1, address.max_prefixlen
    if mask in _ANY_MASKS:
        return ones
    if is_int(mask) or (isinstance(mask, str) and mask.isdecimal()):
        length = int(mask)
        return ones ^ (ones >> length) if 0 <= length <= longest else None
    try:
        found = ip_address(str(mask))
    except ValueError:
        return None
    return int(found) if found.version == address.version else None


def _masked(ip: str, mask: Json | Absent, kind: Json | Absent) -> _End | None:
    """The address *ip* with its mask, which a wildcard gives inverted."""
    try:
        address = ip_address(ip)
    except ValueError:
        return None
    bits = _mask_bits(mask, address)
    if bits is None:
        return None
    longest = address.max_prefixlen
    hosts = bits if kind == _WILDCARD else bits ^ (2**longest - 1)
    length = longest - hosts.bit_length()
    network = str(ip_network(f"{address}/{length}", strict=False))
    if kind == _WILDCARD:
        return _End(f"{address} wildcard mask {mask}", network)
    if hosts & (hosts + 1) or not (kind is ABSENT or kind == _USUAL_MASK_TYPE):
        return _End(f"{address} mask {mask}", network)
    return _End(network, network)


def _address(
    rule: StoredRule, key: str, keys: SideKeys, services: Mapping[str, str]
) -> _End | None:
    """The address at *key*; nothing for any address or one that is not understood."""
    ip = rule.value(MATCH, key)
    if ip == _ANY:
        rule.done(MATCH, key)
    if ip == _ANY or not isinstance(ip, str):
        return None
    if ip.startswith(_NSD_PREFIX):
        rule.done(MATCH, key)
        return _End(service_text("NSD", ip.removeprefix(_NSD_PREFIX), services))
    rule.need(MATCH, keys.mask)
    end = _masked(ip, rule.value(MATCH, keys.mask), rule.value(MATCH, keys.rule_type))
    if end is not None:
        rule.done(MATCH, key)
        rule.done(MATCH, keys.mask)
    return end


def service_text(noun: str, logical_id: str, services: Mapping[str, str]) -> str:
    """A service by its name, or by its ID when no list names it."""
    name = services.get(logical_id)
    if name is None:
        return f"{noun} with ID {shown_name(logical_id)}"
    return f"{noun} {shown_name(name)}"


def _addresses(rule: StoredRule, side: Side, services: Mapping[str, str]) -> list[_End]:
    """The addresses of one side; a mask without an address to go with is done."""
    keys = SIDE_KEYS[side]
    ips = (keys.ip, f"{keys.ip}V6")
    found = [_address(rule, key, keys, services) for key in ips]
    left = any(rule.is_left(MATCH, key) for key in ips)
    if not left and rule.value(MATCH, keys.mask) in _NO_MASKS:
        rule.done(MATCH, keys.mask)
    return [end for end in found if end is not None]


def _mask_type(rule: StoredRule, side: Side, addresses: list[_End]) -> str:
    """How the mask is read, where that is not the usual or said with the address."""
    words = {kind: f"(mask type {kind})" for kind in get_args(RuleMatchType)}
    words[_USUAL_MASK_TYPE] = ""
    if any(end.network for end in addresses):
        words[_WILDCARD] = ""
    return rule.take(MATCH, SIDE_KEYS[side].rule_type, say=one_of(words))


def _any_in(rule: StoredRule, side: Side) -> frozenset[int]:
    """The IP versions in which one side is stored as any address, in no group."""
    keys = SIDE_KEYS[side]
    if rule.value(MATCH, keys.address_group):
        return frozenset()
    ips = {4: keys.ip, 6: f"{keys.ip}V6"}
    return frozenset(v for v, key in ips.items() if rule.value(MATCH, key) == _ANY)


def _is_any(rule: StoredRule, side: Side) -> bool:
    """Whether nothing one side stores restricts it to an address or a group."""
    keys = SIDE_KEYS[side]
    ips = [rule.value(MATCH, key) for key in (keys.ip, f"{keys.ip}V6")]
    group = rule.value(MATCH, keys.address_group)
    return not group and all(ip == _ANY or ip is ABSENT for ip in ips)


def _named(known: Mapping[str, str], noun: str) -> Say:
    """The group a logical ID stands for; an unknown ID is not understood."""

    def say(value: Json) -> str | None:
        if value is None:
            return ""
        name = known.get(value) if isinstance(value, str) else None
        return None if name is None else f"{noun} {shown_name(name)}"

    return say


def _ports_text(rule: StoredRule, side: Side) -> str:
    keys = SIDE_KEYS[side]
    low, high = rule.value(MATCH, keys.port_low), rule.value(MATCH, keys.port_high)
    if not is_int(low) or not is_int(high):
        return ""
    if low == high == ANY_NUMBER:
        words = ""
    elif 0 <= low <= high:
        span = str(low) if low == high else f"{low}-{high}"
        words = f"{_PORTS[side]} {span}"
    else:
        return ""
    rule.done(MATCH, keys.port_low)
    rule.done(MATCH, keys.port_high)
    return words


def _before_nat(rule: StoredRule, side: Side) -> list[str]:
    key = f"{SIDE_KEYS[side].ip}_prenat_enabled"
    words = {key: "as before NAT", f"{key}V6": "as before NAT for IPv6"}
    found = (
        rule.take(MATCH, at, say=number(note, none=0, most=1))
        for at, note in words.items()
    )
    return [note for note in found if note]


def _side(rule: StoredRule, side: Side, subject: Subject) -> MatchedSide:
    """One side of a rule, with its ports."""
    keys = SIDE_KEYS[side]
    ends = [rule.take(MATCH, key, say=say) for key, say in _ENDS[side].items()]
    addresses = _addresses(rule, side, subject.services)
    groups = {
        group.kind: rule.take(
            MATCH,
            group.key(keys),
            say=_named(group.names(subject.names), _GROUPS[group.kind]),
        )
        for group in GROUP_KINDS
    }
    group = rule.value(MATCH, keys.address_group)
    mask_type = _mask_type(rule, side, addresses)
    restricting = (keys.ip, f"{keys.ip}V6", keys.mask, keys.address_group)
    words = [*ends, *(end.text for end in addresses), groups["AddressGroup"]]
    return MatchedSide(
        side=side,
        ends=" and ".join(filter(None, words)),
        service_group=groups["ServiceGroup"],
        notes=" ".join(filter(None, [mask_type, *_before_nat(rule, side)])),
        ports=_ports_text(rule, side),
        vlan=rule.value(MATCH, _VLAN_KEYS[side]),
        networks=tuple(end.network for end in addresses if end.network),
        group=subject.names.address_groups.get(str(group)),
        is_any=_is_any(rule, side),
        any_in=_any_in(rule, side),
        is_comparable=not any(rule.is_left(MATCH, key) for key in restricting)
        and not str(rule.value(MATCH, keys.ip)).startswith(_NSD_PREFIX),
    )


def _applications(rule: StoredRule, names: Names) -> tuple[str, str]:
    """The application, and its category where that is not the application's own."""
    app_id = rule.value(MATCH, "appid")
    own = names.application_categories.get(app_id) if is_int(app_id) else None

    def application(value: Json) -> str | None:
        if not is_int(value):
            return None
        if value == ANY_NUMBER:
            return ""
        name = names.applications.get(value)
        return None if name is None else shown_name(name)

    def category(value: Json) -> str | None:
        if not is_int(value):
            return None
        if value in (ANY_NUMBER, own):
            return ""
        name = names.categories.get(value)
        return None if name is None else f"category {shown_name(name)}"

    return (
        rule.take(MATCH, "appid", say=application),
        rule.take(MATCH, "classid", say=category),
    )


def _version(rule: StoredRule) -> str:
    """The IP versions matched, whose addresses the rule then has to state."""
    stated = rule.value(MATCH, "ipVersion")
    for side in SIDE_KEYS.values():
        rule.need(MATCH, f"{side.ip}V6" if stated == "IPv6" else side.ip)
    words = {
        stored: " and ".join(f"IPv{v}" for v in versions)
        + (" only" if len(versions) == 1 else "")
        for stored, versions in _VERSIONS.items()
    }
    return rule.take(MATCH, "ipVersion", say=one_of(words))


def match_words(rule: StoredRule, subject: Subject) -> Matched:
    """The traffic *rule* matches."""
    protocol = rule.take(
        MATCH,
        PROTOCOL_KEY,
        say=lambda value: (
            _PROTOCOLS.get(value) or number("protocol {}")(value)
            if is_int(value)
            else None
        ),
    )
    sides: dict[Side, MatchedSide] = {
        side: _side(rule, side, subject) for side in SIDE_KEYS
    }
    shown = {
        ip_network(net).version for side in sides.values() for net in side.networks
    }
    if protocol in _ONE_VERSION:
        shown.add(_ONE_VERSION[protocol])
    versions = _VERSIONS.get(str(rule.value(MATCH, "ipVersion")), ())
    application, category = _applications(rule, subject.names)
    client = [
        rule.take(MATCH, "os_version", say=number("client OS number {}")),
        rule.take(MATCH, "vlan_type", say=one_of(_VLAN_TYPES)),
    ]
    return Matched(
        application=application,
        category=category,
        dscp=rule.take(MATCH, "dscp", say=number("DSCP {}")),
        client=" ".join(filter(None, client)),
        version=_version(rule),
        is_version_shown=shown == set(versions) or (len(versions) > 1 and not shown),
        protocol=protocol,
        sides=sides,
    )


def _side_cells(side: Side, cell: Cell) -> dict[str, Cell]:
    keys = SIDE_KEYS[side]
    before_nat = f"{keys.ip}_prenat_enabled"
    own = (keys.ip, f"{keys.ip}V6", keys.mask, keys.rule_type, keys.address_group)
    service = (keys.port_low, keys.port_high, keys.service_group)
    return {
        **dict.fromkeys((*own, before_nat, f"{before_nat}V6", *_ENDS[side]), cell),
        **dict.fromkeys(service, "service"),
    }


MATCH_CELLS: Final[Mapping[str, Cell]] = {
    **_side_cells("source", "from"),
    **_side_cells("destination", "to"),
    **dict.fromkeys((PROTOCOL_KEY, "dscp", "ipVersion"), "service"),
    **dict.fromkeys(("appid", "classid"), "app"),
    **dict.fromkeys(("os_version", "vlan_type"), "from"),
}
