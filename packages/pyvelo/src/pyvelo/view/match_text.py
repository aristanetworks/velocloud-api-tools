"""The traffic a stored firewall or business policy rule matches, in words."""

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from ipaddress import ip_network
from typing import Final, Literal

from pyvelo.client.models.configuration.common import RuleMatchType
from pyvelo.core.json import ABSENT, Absent, Json
from pyvelo.core.narrowing import is_int
from pyvelo.manage.bindings.base import Names
from pyvelo.manage.bindings.rules_get import (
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
from pyvelo.view.reach import (
    ANY_MASKS,
    MASK_TYPES,
    NOT_UNDERSTOOD,
    WILDCARD,
    Reach,
    Span,
    span_of,
)
from pyvelo.view.stored_rule import Say, StoredRule, number, one_of, text

type Cell = Literal["from", "to", "service", "app", "action", "route", "comment"]
"""A column of a rule table that a field of a rule can be in."""

MATCH: Final = "match"
_NSD_PREFIX: Final = "dc:"
_ANY: Final = "any"
_NO_MASKS: Final = (*ANY_MASKS, None, ABSENT)
_USUAL_MASK_TYPE: Final[RuleMatchType] = "prefix"
_PROTOCOLS: Final = protocols_by_number(IP_PROTOCOL_NUMBERS)
VLAN_TYPE_KEY: Final = "vlan_type"
_LOCAL: Final = "local"
_VLAN_TYPES: Final = {"end-to-end": "", _LOCAL: "local VLAN only"}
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
    vlan: int | None
    networks: tuple[str, ...]
    group_id: str | None
    reaches: Mapping[int, Reach]
    """The addresses of each IP version that is limited, and only of those."""
    is_limited: bool
    """Whether something no VLAN or address can be compared with limits this side."""
    is_before_nat: bool
    """Whether its addresses are those before NAT, which others may become."""
    is_any: bool
    """Whether no address or group restricts this side."""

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
    versions: frozenset[int]
    """The IP versions it is for; none where that is not stated or not understood."""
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
    """An address of one side; no span for a site, whose addresses are not known."""

    text: str
    span: Span | None = None


def _masked(ip: str, mask: Json | Absent, kind: Json | Absent) -> _End | None:
    """The address *ip* with its mask."""
    span = span_of(ip, mask, kind)
    if span is None:
        return None
    network = str(span.cover)
    if kind == WILDCARD:
        return _End(f"{span.address} wildcard mask {mask}", span)
    if not span.is_network or not (kind is ABSENT or kind == _USUAL_MASK_TYPE):
        return _End(f"{span.address} mask {mask}", span)
    return _End(network, span)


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


def _addresses(
    rule: StoredRule, side: Side, services: Mapping[str, str]
) -> dict[int, _End]:
    """One side's address in each IP version; a mask that goes with none is done."""
    keys = SIDE_KEYS[side]
    ips = _ip_keys(side)
    found = {v: _address(rule, key, keys, services) for v, key in ips.items()}
    left = any(rule.is_left(MATCH, key) for key in ips.values())
    if not left and rule.value(MATCH, keys.mask) in _NO_MASKS:
        rule.done(MATCH, keys.mask)
    return {version: end for version, end in found.items() if end is not None}


def _reaches(
    rule: StoredRule, side: Side, addresses: Mapping[int, _End]
) -> dict[int, Reach]:
    """What each IP version is limited to; a version open to any has no entry.

    How a rule stores a wildcard mask is not known, so what it holds is not either.
    """
    kind = rule.value(MATCH, SIDE_KEYS[side].rule_type)
    is_certain = kind is ABSENT or (kind in MASK_TYPES and kind != WILDCARD)
    stored = {version: rule.value(MATCH, k) for version, k in _ip_keys(side).items()}
    is_open = all(ip == _ANY or ip is ABSENT for ip in stored.values())
    found: dict[int, Reach] = {}
    for version, ip in stored.items():
        end = addresses.get(version)
        if ip == _ANY or is_open or (end is not None and end.span is None):
            continue
        span = None if end is None else end.span
        found[version] = (
            Reach((span,), is_closed=True, is_understood=True)
            if span and span.address.version == version and is_certain
            else NOT_UNDERSTOOD
        )
    return found


def _mask_type(rule: StoredRule, side: Side, addresses: Iterable[_End]) -> str:
    """How the mask is read, where that is not the usual or said with the address."""
    words = {kind: f"(mask type {kind})" for kind in MASK_TYPES}
    words[_USUAL_MASK_TYPE] = ""
    if any(end.span for end in addresses):
        words[WILDCARD] = ""
    return rule.take(MATCH, SIDE_KEYS[side].rule_type, say=one_of(words))


def _is_any(rule: StoredRule, side: Side) -> bool:
    """Whether nothing one side stores restricts it to an address or a group."""
    ips = [rule.value(MATCH, key) for key in _ip_keys(side).values()]
    group = rule.value(MATCH, SIDE_KEYS[side].address_group)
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


def _ip_keys(side: Side) -> dict[int, str]:
    """The key of one side's address in each IP version."""
    ip = SIDE_KEYS[side].ip
    return {4: ip, 6: f"{ip}V6"}


def _before_nat_key(ip_key: str) -> str:
    return f"{ip_key.removesuffix('V6')}_prenat_enabled{ip_key[3:]}"


def _before_nat(rule: StoredRule, side: Side) -> list[str]:
    v4, v6 = map(_before_nat_key, _ip_keys(side).values())
    words = {v4: "as before NAT", v6: "as before NAT for IPv6"}
    found = (
        rule.take(MATCH, at, say=number(note, none=0, most=1))
        for at, note in words.items()
    )
    return [note for note in found if note]


def _side(rule: StoredRule, side: Side, subject: Subject) -> MatchedSide:
    """One side of a rule, with its ports."""
    keys = SIDE_KEYS[side]
    ends = {k: rule.take(MATCH, k, say=say) for k, say in _ENDS[side].items()}
    addresses = _addresses(rule, side, subject.services)
    groups = {
        group.kind: rule.take(
            MATCH,
            group.key(keys),
            say=_named(group.names(subject.names), _GROUPS[group.kind]),
        )
        for group in GROUP_KINDS
    }
    vlan, *others = ends.values()
    vlan_number = rule.value(MATCH, _VLAN_KEYS[side])
    group = rule.value(MATCH, keys.address_group)
    mask_type = _mask_type(rule, side, addresses.values())
    before_nat = _before_nat(rule, side)
    is_before_nat = any(
        rule.value(MATCH, _before_nat_key(key)) not in (0, ABSENT)
        for key in _ip_keys(side).values()
    )
    is_a_site = any(end.span is None for end in addresses.values())
    is_local = rule.value(MATCH, VLAN_TYPE_KEY) == _LOCAL
    words = [
        *ends.values(),
        *(end.text for end in addresses.values()),
        groups["AddressGroup"],
    ]
    return MatchedSide(
        side=side,
        ends=" and ".join(filter(None, words)),
        service_group=groups["ServiceGroup"],
        notes=" ".join(filter(None, [mask_type, *before_nat])),
        ports=_ports_text(rule, side),
        vlan=vlan_number if vlan and is_int(vlan_number) else None,
        networks=tuple(str(end.span.cover) for end in addresses.values() if end.span),
        group_id=None if group is None or group is ABSENT else str(group),
        reaches=_reaches(rule, side, addresses),
        is_limited=any(others) or is_before_nat or is_a_site or is_local,
        is_before_nat=is_before_nat,
        is_any=_is_any(rule, side),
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
        rule.take(MATCH, VLAN_TYPE_KEY, say=one_of(_VLAN_TYPES)),
    ]
    return Matched(
        application=application,
        category=category,
        dscp=rule.take(MATCH, "dscp", say=number("DSCP {}")),
        client=" ".join(filter(None, client)),
        version=_version(rule),
        versions=frozenset(versions),
        is_version_shown=shown == set(versions) or (len(versions) > 1 and not shown),
        protocol=protocol,
        sides=sides,
    )


def _side_cells(side: Side, cell: Cell) -> dict[str, Cell]:
    keys = SIDE_KEYS[side]
    ips = _ip_keys(side).values()
    own = (*ips, *map(_before_nat_key, ips))
    others = (keys.mask, keys.rule_type, keys.address_group, *_ENDS[side])
    service = (keys.port_low, keys.port_high, keys.service_group)
    return {
        **dict.fromkeys((*own, *others), cell),
        **dict.fromkeys(service, "service"),
    }


MATCH_CELLS: Final[Mapping[str, Cell]] = {
    **_side_cells("source", "from"),
    **_side_cells("destination", "to"),
    **dict.fromkeys((PROTOCOL_KEY, "dscp", "ipVersion"), "service"),
    **dict.fromkeys(("appid", "classid"), "app"),
    **dict.fromkeys(("os_version", VLAN_TYPE_KEY), "from"),
}
