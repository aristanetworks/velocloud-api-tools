"""Settings the engine's documents do not hold, read straight from the modules.

Each fact is given for every layer that stores it: which one wins is not decided here.
"""

from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
from ipaddress import ip_address
from typing import Final

from pyvelo.core import Origin
from pyvelo.core.json import Json, is_list
from pyvelo.manage.bindings.helpers import as_list, as_object, is_enabled, rows_at
from pyvelo.view.answer import counted, shown_name
from pyvelo.view.layers import Subject, label

_LAYERS: Final = (Origin.EDGE, Origin.PROFILE)
_NOT_STATED: Final[tuple[Json, ...]] = (None, "", -1, [])


@dataclass(frozen=True)
class Fact:
    """One setting as one layer stores it; no segment for one outside them."""

    name: str
    origin: Origin
    text: str
    segment: str | None = None
    on: bool = False

    @property
    def line(self) -> str:
        """The fact on one line with its layer."""
        return f"{self.name}: {self.text} {label(self.origin)}"


type _Block = tuple[Origin, str | None, dict[str, Json]]


def _blocks(subject: Subject, key: str) -> Iterator[_Block]:
    """Each stored, non-empty *key* of the device settings, then of each segment."""
    for origin in _LAYERS:
        data = subject.data(origin, "deviceSettings")
        if block := as_object(data.get(key)):
            yield origin, None, block
    for segment in subject.segments("deviceSettings"):
        for origin in _LAYERS:
            entry = segment.entries.get(origin, {})
            if block := as_object(entry.get(key)):
                yield origin, segment.name, block


def _names(rows: list[dict[str, Json]], *keys: str) -> list[str]:
    return [
        shown_name(value)
        for row in rows
        for key in keys
        if isinstance(value := row.get(key), str) and value
    ]


def _targets(block: dict[str, Json], key: str, noun: str, *names: str) -> str:
    """The servers or collectors of *block*, by address, or how many there are."""
    rows = rows_at(block, key)
    if not rows:
        return ""
    found = _names(rows, *names)
    if len(found) == len(rows):
        return f", {noun}s {', '.join(found)}"
    return f", {counted(len(rows), noun)}"


def _address(value: Json) -> str:
    """*value* as it is when it is an address, else as a name is shown."""
    text = str(value)
    try:
        return str(ip_address(text))
    except ValueError:
        return shown_name(text)


def _where_to(row: Mapping[str, Json]) -> str:
    return f"{row.get('destination')}/{row.get('cidrPrefix')}"


def _stated(row: Mapping[str, Json], names: Mapping[str, str]) -> Iterator[str]:
    """The values *row* states for the keys of *names*, each after its name."""
    for key, name in names.items():
        value = row.get(key)
        if value not in _NOT_STATED:
            values = value if is_list(value) else [value]
            yield f"{name} {' '.join(map(_address, values))}"


def _uses(row: Mapping[str, Json]) -> Iterator[str]:
    """Whether a route is preferred and advertised, where it says."""
    for key, name in (("preferred", "preferred"), ("advertise", "advertised")):
        if isinstance(value := row.get(key), bool):
            yield name if value else f"not {name}"


_STATIC_NAMES: Final[Mapping[str, str]] = {
    "gateway": "via",
    "wanInterface": "on",
    "subinterfaceId": "subinterface",
    "vlanId": "vlan",
    "sourceIp": "source",
    "cost": "cost",
}
_NSD_NAMES: Final[Mapping[str, str]] = {
    "gateway": "gateway",
    "gatewayName": "gateway",
    "nextHop": "next hops",
    "cost": "cost",
}

NSD_ROUTE_LEFT_OUT: Final[Mapping[str, str]] = {
    "nsdType": "type",
    "tunnelProtocol": "tunnel protocol",
    "isStatic": "static flag",
    "metric": "metric beside the cost",
}
"""What a route through an NSD stores that no answer shows, by wire key."""


def _route_text(row: dict[str, Json]) -> str:
    parts = [" ".join([_where_to(row), *_stated(row, _STATIC_NAMES)]), *_uses(row)]
    if row.get("icmpProbeLogicalId") not in _NOT_STATED:
        parts.append("only while its ICMP probe answers")
    if description := row.get("description"):
        parts.append(shown_name(str(description)))
    return ", ".join(parts)


def _nsd_route_text(row: dict[str, Json]) -> str:
    nsd, name = row.get("nsd"), row.get("name")
    through = f"through NSD {shown_name(str(nsd or name or 'without a name'))}"
    if nsd and name and name != nsd:
        through += f" name {shown_name(str(name))}"
    if row.get("gatewayLogicalId") and not row.get("gatewayName"):
        through += " gateway without a name"
    stated = " ".join([_where_to(row), through, *_stated(row, _NSD_NAMES)])
    return ", ".join([stated, *_uses(row)])


_ROUTES: Final[Mapping[str, Callable[[dict[str, Json]], str]]] = {
    "static": _route_text,
    "staticV6": _route_text,
    "nsd": _nsd_route_text,
    "nsdV6": _nsd_route_text,
}


def static_routes(subject: Subject) -> tuple[Fact, ...]:
    """The static routes, and those through a Non SD-WAN Destination."""
    return tuple(
        Fact("static route", origin, text(row), segment)
        for origin, segment, routes in _blocks(subject, "routes")
        for key, text in _ROUTES.items()
        for row in rows_at(routes, key)
    )


type _State = tuple[bool, str]
type _Of[T] = Callable[[dict[str, Json]], T]


def _on_or_off(block: dict[str, Json]) -> _State:
    return (True, "ON") if is_enabled(block) else (False, "off")


def _ospf(block: dict[str, Json]) -> _State:
    if not is_enabled(block) and is_enabled(as_object(block.get("v6Detail"))):
        return True, "ON for IPv6 only"
    return _on_or_off(block)


_SNMP_VERSIONS: Final = {"v2c": "snmpv2c", "v3": "snmpv3"}


def _snmp(block: dict[str, Json]) -> _State:
    """The SNMP versions that are on; never the community or a passphrase."""
    parts: list[str] = []
    any_on = False
    for version, key in _SNMP_VERSIONS.items():
        one = as_object(block.get(key))
        on, text = _on_or_off(one)
        any_on = any_on or on
        allowed = [a for a in as_list(one.get("allowedIp")) if isinstance(a, str)]
        to = f" for {', '.join(map(_address, allowed))}" if on and allowed else ""
        parts.append(f"{version} {text}{to}")
    if any_on and "port" in block:
        parts.append(f"port {block['port']}")
    return any_on, ", ".join(parts)


def _with(detail: _Of[str]) -> _Of[_State]:
    """On or off, and when on also the *detail*."""

    def state(block: dict[str, Json]) -> _State:
        on, text = _on_or_off(block)
        return on, f"{text}{detail(block)}" if on else text

    return state


def _port(block: dict[str, Json]) -> str:
    ports = _names([block], "interface")
    return f", interface {ports[0]}" if ports else ""


@dataclass(frozen=True)
class _Switch:
    """A service that is on or off, stored under *key* of the settings or a segment."""

    name: str
    key: str
    state: _Of[_State] = _on_or_off

    def read(self, subject: Subject) -> tuple[Fact, ...]:
        """Whether it is on, and how, in each layer that stores it."""
        return tuple(
            Fact(self.name, origin, text, segment, on=on)
            for origin, segment, block in _blocks(subject, self.key)
            for on, text in (self.state(block),)
        )


BGP: Final = _Switch("BGP", "bgp")
ROUTING: Final = (BGP, _Switch("OSPF", "ospf", _ospf))
SERVICES: Final = (
    _Switch("HA", "ha", _with(_port)),
    _Switch("SNMP", "snmp", _snmp),
    _Switch("NTP", "ntp", _with(lambda b: _targets(b, "servers", "server", "server"))),
    _Switch(
        "syslog",
        "syslog",
        _with(lambda b: _targets(b, "collectors", "collector", "host")),
    ),
    _Switch(
        "NetFlow",
        "netflow",
        _with(lambda b: _targets(b, "collectors", "collector", "name")),
    ),
)
