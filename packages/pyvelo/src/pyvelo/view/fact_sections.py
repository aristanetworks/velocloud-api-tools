"""The routing and services sections: BGP, and the facts by segment."""

from collections.abc import Callable, Iterable, Mapping
from typing import Final

from pyvelo.core import Origin
from pyvelo.manage.flatten import render_path
from pyvelo.manage.model import Edge
from pyvelo.manage.model.edge import Bgp
from pyvelo.view.answer import Item, Unseen, shown_name
from pyvelo.view.facts import (
    Fact,
    bgp,
    high_availability,
    netflow,
    ntp,
    ospf,
    snmp,
    static_routes,
    syslog,
)
from pyvelo.view.layers import Reading, Subject, label
from pyvelo.view.section import Shown
from pyvelo.view.words import words

type _Read = Callable[[Subject], tuple[Fact, ...]]

_ROUTING: Final[Mapping[str, _Read]] = {"BGP": bgp, "OSPF": ospf}
_SERVICES: Final[Mapping[str, _Read]] = {
    "HA": high_availability,
    "SNMP": snmp,
    "NTP": ntp,
    "syslog": syslog,
    "NetFlow": netflow,
}
_EVERYWHERE: Final = "all segments"


def _heading(segment: str | None) -> str:
    return f"[{_EVERYWHERE if segment is None else shown_name(segment)}]"


def _switch(name: str, found: Iterable[Fact]) -> str:
    """Whether *name* is on in any segment; by layer where one has it on."""
    by_layer: dict[Origin, bool] = {}
    for fact in found:
        by_layer[fact.origin] = by_layer.get(fact.origin, False) or fact.on
    if not any(by_layer.values()):
        return f"{name} off"
    states = [f"{'ON' if on else 'off'} {label(o)}" for o, on in by_layer.items()]
    return f"{name} {' '.join(states)}"


def _missing(found: Mapping[str, tuple[Fact, ...]]) -> list[Item]:
    """A line for each fact no layer stores."""
    return [
        Item(_heading(None), f"  {name}: not set")
        for name, one in found.items()
        if not one
    ]


def _by_segment(items: Iterable[Item]) -> tuple[Item, ...]:
    """*items* with those of one heading together, in the order headings first come."""
    grouped: dict[str, list[Item]] = {}
    for item in items:
        grouped.setdefault(item.heading, []).append(item)
    return tuple(item for group in grouped.values() for item in group)


def _bgp_lines(stated: Bgp) -> Iterable[str]:
    own = label(Origin.EDGE)
    yield f"  BGP local_as {stated.local_as} {own}"
    for address, neighbor in stated.neighbors.items():
        yield f"  BGP neighbor {address}: {words(neighbor)} {own}"
    for name, rules in stated.filters.items():
        actions = "; ".join(words(rule) for rule in rules) or "no rules"
        yield f"  BGP filter {shown_name(name)}: {actions} {own}"


def _bgp_items(reading: Reading[Edge]) -> Iterable[Item]:
    for name, segment in reading.value.segments.items():
        if segment.bgp is not None:
            for line in _bgp_lines(segment.bgp):
                yield Item(_heading(name), line)


def _unread_profile_bgp(subject: Subject, found: Iterable[Fact]) -> list[Unseen]:
    """The profile's neighbors and filters, which no document holds.

    An edge that takes its BGP from the profile has a reason of its own for this.
    """
    found = tuple(found)
    own = {fact.segment for fact in found if fact.origin is Origin.EDGE}
    return [
        Unseen(
            f"{_heading(fact.segment)} the profile's BGP neighbors and filters",
            "only whether BGP is on is read from a profile",
            "held",
        )
        for fact in found
        if fact.origin is Origin.PROFILE
        and fact.on
        and (subject.edge is None or fact.segment in own)
    ]


def routing(subject: Subject) -> Shown:
    """The static routes, BGP with its neighbors and filters, and OSPF."""
    switches = {name: read(subject) for name, read in _ROUTING.items()}
    routes = static_routes(subject)
    items = [
        Item(_heading(fact.segment), f"  {fact.line}")
        for found in switches.values()
        for fact in found
    ]
    unseen = _unread_profile_bgp(subject, switches["BGP"])
    if (reading := subject.edge_reading) is not None:
        items += _bgp_items(reading)
        unseen += [
            Unseen(f"BGP at {render_path(at)}", why, "held")
            for at, why in reading.under(("segments",)).items()
        ]
    items += [Item(_heading(fact.segment), f"  {fact.line}") for fact in routes]
    items += _missing(switches)
    if not routes:
        items.append(Item(_heading(None), "  static routes: none"))
    summary = [_switch(name, found) for name, found in switches.items()]
    return Shown(
        items=_by_segment(items),
        unseen=tuple(unseen),
        summary=" | ".join([f"static routes {len(routes)}", *summary]),
        noun="lines",
    )


def services(subject: Subject) -> Shown:
    """High availability, SNMP, NTP, syslog and NetFlow."""
    found = {name: read(subject) for name, read in _SERVICES.items()}
    items = [
        Item(_heading(fact.segment), f"  {fact.line}")
        for facts_found in found.values()
        for fact in facts_found
    ]
    return Shown(
        items=_by_segment([*items, *_missing(found)]),
        summary=" | ".join(_switch(name, one) for name, one in found.items()),
        noun="lines",
    )
