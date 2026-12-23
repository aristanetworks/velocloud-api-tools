"""The VLANs of an edge or a profile, each read on its own.

The engine's document gives no VLAN at all when one of them cannot be read, so the
profile's rows are read one by one here with the engine's own row reader.
"""

from collections import Counter
from collections.abc import Iterator, Mapping
from ipaddress import IPv4Network
from typing import Final

from pyvelo.core import Origin
from pyvelo.core.json import Json
from pyvelo.manage.bindings.base import Read, Unrepresentable
from pyvelo.manage.bindings.helpers import as_object, rows_at, segment_ids
from pyvelo.manage.bindings.vlans_get import networks, read_vlan, vlan_id_of
from pyvelo.manage.model.vlan import Shared, Vlan, VlanSettings
from pyvelo.view.answer import CANNOT_SHOW, Unseen, shown_name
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
    stored_address,
    without_profile,
)
from pyvelo.view.section import Shown
from pyvelo.view.words import usual, words

_NO_ROW: Final = "no row on the edge"


def _name(row: Mapping[str, Json]) -> str:
    return str(row.get("name", ""))


def _profile_vlan(row: dict[str, Json], segments: Mapping[int, str]) -> Read[Vlan]:
    found = read_vlan(row, segments)
    return found if isinstance(found, Unrepresentable) else found[1]


def _own_address(row: Mapping[str, Json] | None, vlan: Read[Vlan]) -> str:
    """What the edge's *row* adds to a VLAN it takes from its profile."""
    if row is None:
        return _NO_ROW
    if isinstance(vlan, Vlan) and isinstance(vlan.addressing, Shared):
        return ""
    address = stored_address(row)
    return "no address" if address is None else f"address {address}"


def _stored_whole(row: Mapping[str, Json]) -> str:
    """What the row of a VLAN the edge took over says, when it is not read whole."""
    address = stored_address(row)
    stated = [
        f"vlan_id {row.get('vlanId')}",
        f"address {address}" if address else "no address",
        REST_NOT_SHOWN,
    ]
    return ", ".join(stated)


def _profile_line(name: str, vlan: Read[Vlan], own: str) -> Line:
    text = CANNOT_SHOW if isinstance(vlan, Unrepresentable) else words(vlan)
    parts = [f"{text} {PROFILE}", *([f"{own} {EDGE}"] if own else [])]
    return Line(name, "; ".join(parts), whole=isinstance(vlan, Vlan))


def _lines(
    subject: Subject, inherited: list[tuple[dict[str, Json], Read[Vlan]]]
) -> Iterator[Line]:
    """The profile's VLANs with the edge's part of each, then the edge's own."""
    if subject.edge is None:
        for row, vlan in inherited:
            yield _profile_line(_name(row), vlan, "")
        return
    reading = subject.edge_reading
    taken = {} if reading is None else reading.value.vlan_overrides
    edge_rows = {vlan_id_of(row): row for row in networks(subject.edge)}
    for made, vlan in inherited:
        name = _name(made)
        row = edge_rows.pop(vlan_id_of(made), None)
        if name in taken:
            text = f"vlan_id {vlan_id_of(made)}, {words(taken[name])} {EDGE}"
            yield Line(name, text, overridden=True)
        elif row is not None and row.get("override") is True:
            text = f"{_stored_whole(row)} {EDGE}"
            yield Line(name, text, whole=False, overridden=True)
        else:
            document = {} if reading is None else reading.value.vlans
            own = words(document[name]) if name in document else _own_address(row, vlan)
            yield _profile_line(name, vlan, own)
    local = {} if reading is None else reading.value.local_vlans
    for row in edge_rows.values():
        name = _name(row)
        whole = name in local
        text = words(local[name]) if whole else _stored_whole(row)
        yield Line(name, f"only on this edge, {text} {EDGE}", whole=whole)


def _subnets(row: dict[str, Json]) -> tuple[IPv4Network, ...] | None:
    """All IPv4 subnets of a VLAN's *row*; None unless each of them can be read."""
    seconds = [as_object(one.get("addressing")) for one in rows_at(row, "secondaryIp")]
    try:
        return tuple(
            IPv4Network(stored_address(one) or "", strict=False)
            for one in (row, *seconds)
        )
    except ValueError:
        return None


def vlan_subnets(subject: Subject) -> dict[int, tuple[IPv4Network, ...]]:
    """The subnets of each VLAN an edge has; none for a profile, whose edges differ."""
    if subject.edge is None:
        return {}
    rows = networks(subject.edge)
    counts = Counter(map(vlan_id_of, rows))
    found = {vlan_id_of(row): _subnets(row) for row in rows}
    return {
        vlan: subnets
        for vlan, subnets in found.items()
        if vlan is not None and subnets is not None and counts[vlan] == 1
    }


def vlans(subject: Subject) -> Shown:
    """The VLANs: the profile's with the edge's addresses, and the edge's own."""
    inherited: list[tuple[dict[str, Json], Read[Vlan]]] = []
    if subject.profile is not None:
        segments = segment_ids(subject.profile)
        rows = networks(subject.profile)
        inherited = [(row, _profile_vlan(row, segments)) for row in rows]
    held = [
        *without_profile(subject, "VLANs"),
        *(
            Unseen(f"profile VLAN {shown_name(_name(row))}", vlan.reason, "held")
            for row, vlan in inherited
            if isinstance(vlan, Unrepresentable)
        ),
        *held_under(
            Origin.EDGE,
            subject.edge_reading,
            ("vlans",),
            ("local_vlans",),
            ("overrides", "vlans"),
        ),
    ]
    lines = list(_lines(subject, inherited))
    return Shown(
        head=(usual(VlanSettings),),
        items=items("", line_texts(lines), held),
        unseen=tuple(held),
        summary=f"vlans {lines_size(lines, held)}",
        noun="VLANs",
    )
