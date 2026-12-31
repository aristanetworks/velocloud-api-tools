"""The ports of an edge or a profile, each read on its own.

The engine's document gives no port at all when one of them cannot be read, so the
profile's rows are read one by one here with the engine's own row readers.
"""

from collections.abc import Iterator, Mapping
from typing import Final

from pyvelo.core import Origin
from pyvelo.core.json import Json, is_dict
from pyvelo.manage.bindings.base import Read, Unrepresentable
from pyvelo.manage.bindings.helpers import as_list, as_object, rows_at
from pyvelo.manage.bindings.interface_rows import is_not_listed
from pyvelo.manage.bindings.interfaces_get import read_ports, row_context
from pyvelo.manage.bindings.switched_rows import edge_switched_rows
from pyvelo.manage.model.edge_overrides import OWN_PORTS, PORTS_TAKEN_OVER
from pyvelo.manage.model.profile import (
    Interface,
    Routed,
    RoutedLan,
    RoutedWan,
    takes_edge_address,
)
from pyvelo.manage.snapshot import edge_record_family
from pyvelo.view.answer import CANNOT_SHOW, Item, Unseen, shown_name
from pyvelo.view.layers import Subject
from pyvelo.view.lines import (
    EDGE,
    PROFILE,
    REST_NOT_SHOWN,
    Line,
    held_under,
    items,
    line_texts,
    lines_size,
    size,
    stored_address,
    without_profile,
)
from pyvelo.view.section import Shown
from pyvelo.view.words import usual, words

_DEVICE_SETTINGS: Final = "deviceSettings"
_DHCP: Final = "DHCP"

_USUAL_PORT: Final = usual(Routed, {"lan": RoutedLan, "wan": RoutedWan})


def _models(subject: Subject) -> dict[str, Json]:
    return as_object(subject.data(Origin.PROFILE, _DEVICE_SETTINGS).get("models"))


def _profile_ports(subject: Subject, family: str) -> dict[str, Read[Interface]]:
    """Each port the profile sets for *family*, or why it cannot be read."""
    block = _models(subject).get(family)
    if subject.profile is None or not is_dict(block):
        return {}
    return dict(read_ports(family, block, row_context(subject.profile)))


def _unread_ports(ports: Mapping[str, Read[Interface]]) -> list[Unseen]:
    return [
        Unseen(f"profile port {shown_name(port)}", found.reason, "held")
        for port, found in ports.items()
        if isinstance(found, Unrepresentable)
    ]


def _profile_words(found: Read[Interface]) -> str:
    text = CANNOT_SHOW if isinstance(found, Unrepresentable) else words(found)
    return f"{text} {PROFILE}"


def _address(row: Mapping[str, Json]) -> str:
    """The static address a port row stores, with its gateway; else nothing."""
    addressing = as_object(row.get("addressing"))
    address = stored_address(addressing)
    if address is None or addressing.get("type") == _DHCP:
        return ""
    gateway = addressing.get("gateway")
    via = f", gateway {gateway}" if gateway else ""
    return f"address {address}{via}"


def _stored_take_over(row: Mapping[str, Json]) -> str:
    """What the row of a port the edge took over says, when it is not read whole."""
    kind = as_object(row.get("addressing")).get("type")
    if row.get("disabled") is True:
        stated = ["disabled"]
    elif "portMode" in row:
        noun = "vlan" if row["portMode"] == "access" else "vlans"
        vlan_ids = " ".join(map(str, as_list(row.get("vlanIds"))))
        stated = [str(row["portMode"]), f"{noun} {vlan_ids}"]
    else:
        stated = ["routed", f"addressing {kind}", _address(row)]
    return ", ".join([*filter(None, stated), REST_NOT_SHOWN])


def _edge_rows(subject: Subject) -> dict[str, dict[str, Json]]:
    """The edge's port rows by port, less inherited ones `interfaces` leave out."""
    data = subject.data(Origin.EDGE, _DEVICE_SETTINGS)
    rows = [*rows_at(data, "routedInterfaces"), *edge_switched_rows(data)]
    return {
        str(row.get("name")): row
        for row in rows
        if row.get("override") is True or not is_not_listed(row)
    }


def _edge_lines(
    subject: Subject, inherited: Mapping[str, Read[Interface]]
) -> Iterator[Line]:
    reading = subject.edge_reading
    maps = () if reading is None else reading.value.port_maps
    lag_of = {} if reading is None else reading.value.lag_of
    taken = {port: mode for _, ports in maps for port, mode in ports.items()}
    rows = _edge_rows(subject)
    switched = {
        str(row.get("name"))
        for row in edge_switched_rows(subject.data(Origin.EDGE, _DEVICE_SETTINGS))
    }
    for port in dict.fromkeys((*inherited, *taken, *rows)):
        row, shown = rows.get(port, {}), shown_name(port)
        if port in taken:
            yield Line(shown, f"{words(taken[port])} {EDGE}", overridden=True)
        elif port in lag_of:
            yield Line(shown, f"member of {lag_of[port]} {EDGE}", overridden=True)
        elif row.get("override") is True or port in switched:
            text = f"{_stored_take_over(row)} {EDGE}"
            yield Line(shown, text, whole=False, overridden=True)
        elif port in inherited:
            found = inherited[port]
            unread = isinstance(found, Unrepresentable)
            own = _address(row) if unread or takes_edge_address(found) else ""
            text = "; ".join(
                [_profile_words(found), *([f"{own} {EDGE}"] if own else [])]
            )
            yield Line(shown, text, whole=not unread)
        else:
            stated = ", ".join(filter(None, (_address(row), REST_NOT_SHOWN)))
            yield Line(shown, f"{stated} {EDGE}", whole=False)


def interfaces(subject: Subject) -> Shown:
    """The ports: the profile's settings with the edge's own values."""
    if subject.edge is None:
        return _profile_interfaces(subject)
    family = edge_record_family(subject.edge.record)
    inherited = _profile_ports(subject, family)
    held = [
        *without_profile(subject, "ports"),
        *_unread_ports(inherited),
        *held_under(
            Origin.EDGE,
            subject.edge_reading,
            OWN_PORTS,
            *PORTS_TAKEN_OVER,
        ),
    ]
    if not inherited and subject.profile is not None:
        held += held_under(Origin.PROFILE, subject.profile_reading, ("models", family))
        if family not in _models(subject):
            why = f"the profile has no ports for model {family}"
            held.append(Unseen("the profile's ports", why, "held"))
    lines = list(_edge_lines(subject, inherited))
    return Shown(
        head=(_USUAL_PORT,),
        items=items("", line_texts(lines), held),
        unseen=tuple(held),
        summary=f"interfaces {lines_size(lines, held)}",
        noun="ports",
    )


def _profile_interfaces(subject: Subject) -> Shown:
    """A profile's ports for each model the tenant has edges of, or for every one."""
    models = list(_models(subject))
    in_use = set(subject.names.edge_families.values())
    shown = [family for family in models if family in in_use] or models
    ports = {family: _profile_ports(subject, family) for family in shown}
    held = [
        Unseen(f"{family} {one.where}", one.reason, one.kind)
        for family, found in ports.items()
        for one in _unread_ports(found)
    ]
    head = [_USUAL_PORT]
    if others := [family for family in models if family not in shown]:
        head.append(f"other models it has ports for: {', '.join(others)}")
    listed = [
        Item(f"[{family}]", f"  {shown_name(port)}: {_profile_words(one)}")
        for family, found in ports.items()
        for port, one in found.items()
    ]
    gaps = f"{len(held)} {CANNOT_SHOW}" if held else ""
    return Shown(
        head=tuple(head),
        items=tuple(listed) or items("", (), held),
        unseen=tuple(held),
        summary=f"interfaces {size(len(listed), held, gaps)} on {', '.join(shown)}",
        noun="ports",
    )
