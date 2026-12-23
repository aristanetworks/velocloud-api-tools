"""Settings the engine's documents do not hold, read straight from the modules.

Each fact is given for every layer that stores it: which one wins is not decided here.
"""

from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass
from ipaddress import ip_address
from typing import Final

from pyvelo.core import Origin
from pyvelo.core.json import Json
from pyvelo.manage.bindings.helpers import as_list, as_object, rows_at
from pyvelo.view.answer import shown_name
from pyvelo.view.layers import Subject, label

_LAYERS: Final = (Origin.EDGE, Origin.PROFILE)
_NOT_STATED: Final = (None, "", -1)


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


def _is_on(block: Mapping[str, Json]) -> bool:
    return block.get("enabled") is True


def _switch(
    subject: Subject,
    key: str,
    name: str,
    detail: Callable[[dict[str, Json]], str] = lambda _: "",
) -> tuple[Fact, ...]:
    return tuple(
        Fact(
            name,
            origin,
            f"ON{detail(block)}" if _is_on(block) else "off",
            segment,
            on=_is_on(block),
        )
        for origin, segment, block in _blocks(subject, key)
    )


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
    return f", {len(rows)} {noun}{'' if len(rows) == 1 else 's'}"


def _address(value: Json) -> str:
    """*value* as it is when it is an address, else as a name is shown."""
    text = str(value)
    try:
        return str(ip_address(text))
    except ValueError:
        return shown_name(text)


def _route_text(row: dict[str, Json]) -> str:
    to = f"{row.get('destination')}/{row.get('cidrPrefix')}"
    parts = [to]
    for key, word in (
        ("gateway", "via"),
        ("wanInterface", "on"),
        ("vlanId", "vlan"),
        ("cost", "cost"),
    ):
        value = row.get(key)
        if value not in _NOT_STATED and (key, value) != ("cost", 0):
            parts.append(f"{word} {_address(value)}")
    notes = [
        note
        for stated, note in (
            (row.get("preferred") is False, "not preferred"),
            (row.get("advertise") is False, "not advertised"),
            (
                row.get("icmpProbeLogicalId") not in _NOT_STATED,
                "only while its ICMP probe answers",
            ),
        )
        if stated
    ]
    if description := row.get("description"):
        notes.append(shown_name(str(description)))
    return ", ".join([" ".join(parts), *notes])


def _nsd_route_text(row: dict[str, Json]) -> str:
    to = f"{row.get('destination')}/{row.get('cidrPrefix')}"
    through = row.get("nsd") or row.get("name") or "without a name"
    return f"{to} through NSD {shown_name(str(through))}"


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


def bgp(subject: Subject) -> tuple[Fact, ...]:
    """Whether BGP is on."""
    return _switch(subject, "bgp", "BGP")


def ospf(subject: Subject) -> tuple[Fact, ...]:
    """Whether OSPF is on, for either IP version."""
    found: list[Fact] = []
    for origin, segment, block in _blocks(subject, "ospf"):
        v4, v6 = _is_on(block), _is_on(as_object(block.get("v6Detail")))
        text = "ON" if v4 else "ON for IPv6 only" if v6 else "off"
        found.append(Fact("OSPF", origin, text, segment, on=v4 or v6))
    return tuple(found)


def high_availability(subject: Subject) -> tuple[Fact, ...]:
    """Whether the edge is one of a high availability pair, and on which port."""

    def detail(block: dict[str, Json]) -> str:
        ports = _names([block], "interface")
        return f", interface {ports[0]}" if ports else ""

    return _switch(subject, "ha", "HA", detail)


_SNMP_VERSIONS: Final = {"v2c": "snmpv2c", "v3": "snmpv3"}


def snmp(subject: Subject) -> tuple[Fact, ...]:
    """The SNMP versions that are on; never the community or a passphrase."""
    found: list[Fact] = []
    for origin, segment, block in _blocks(subject, "snmp"):
        parts: list[str] = []
        blocks = {v: as_object(block.get(key)) for v, key in _SNMP_VERSIONS.items()}
        for version, one in blocks.items():
            allowed = [a for a in as_list(one.get("allowedIp")) if isinstance(a, str)]
            to = f" for {', '.join(map(_address, allowed))}" if allowed else ""
            parts.append(f"{version} ON{to}" if _is_on(one) else f"{version} off")
        on = any(map(_is_on, blocks.values()))
        if on and "port" in block:
            parts.append(f"port {block['port']}")
        found.append(Fact("SNMP", origin, ", ".join(parts), segment, on=on))
    return tuple(found)


def ntp(subject: Subject) -> tuple[Fact, ...]:
    """Whether the edge takes its time from set servers, and from which."""
    return _switch(
        subject, "ntp", "NTP", lambda b: _targets(b, "servers", "server", "server")
    )


def syslog(subject: Subject) -> tuple[Fact, ...]:
    """Whether the edge sends syslog, and to where."""
    return _switch(
        subject,
        "syslog",
        "syslog",
        lambda b: _targets(b, "collectors", "collector", "host"),
    )


def netflow(subject: Subject) -> tuple[Fact, ...]:
    """Whether the edge sends NetFlow, and to which collectors."""
    return _switch(
        subject,
        "netflow",
        "NetFlow",
        lambda b: _targets(b, "collectors", "collector", "name"),
    )
