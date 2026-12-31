"""The VLANs of an edge or a profile, each read on its own.

The engine's document gives no VLAN at all when one of them cannot be read, so the
profile's rows are read one by one here with the engine's own row reader.
"""

from collections import Counter
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from ipaddress import IPv4Network
from typing import Final

from pyvelo.core import Origin
from pyvelo.core.json import Json, is_list
from pyvelo.manage.bindings.base import Read, Unrepresentable
from pyvelo.manage.bindings.helpers import as_object, segment_ids
from pyvelo.manage.bindings.vlans_get import (
    networks,
    read_vlan,
    row_label,
    row_name,
    vlan_id_of,
)
from pyvelo.manage.flatten import render_value
from pyvelo.manage.model.edge_overrides import (
    LOCAL_VLANS,
    VLAN_OVERRIDES,
)
from pyvelo.manage.model.vlan import (
    VLANS_FIELD,
    Shared,
    Vlan,
    VlanSettings,
    numbered_vlan,
)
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


def _heading(row: Mapping[str, Json]) -> str:
    """What an answer calls the VLAN of *row*: `10 (corp)`, or what is stored."""
    name = row_name(row)
    shown = None if name is None else shown_name(name)
    if (vlan_id := vlan_id_of(row)) is not None:
        return numbered_vlan(vlan_id, shown)
    stored = f" (vlanId {render_value(row['vlanId'])})" if "vlanId" in row else ""
    return f"{shown or row_label(row)}{stored}"


def _in_profile(row: Mapping[str, Json]) -> str:
    """The profile's VLAN *row*, as an answer names what it could not read."""
    if vlan_id_of(row) is None and row_name(row) is None:
        return f"{_heading(row)} of the profile"
    return f"profile VLAN {_heading(row)}"


def _id_order(vlan_id: int | None) -> tuple[bool, int]:
    """A sort key: the VLANs by ID, then the rows that have none."""
    return vlan_id is None, vlan_id or 0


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
        f"address {address}" if address else "no address",
        REST_NOT_SHOWN,
    ]
    return ", ".join(stated)


def _settings(vlan: VlanSettings) -> str:
    return words(vlan, without=("name",))


def _profile_line(row: Mapping[str, Json], vlan: Read[Vlan], own: str) -> Line:
    text = CANNOT_SHOW if isinstance(vlan, Unrepresentable) else _settings(vlan)
    parts = [f"{text} {PROFILE}", *([f"{own} {EDGE}"] if own else [])]
    return Line(
        _heading(row),
        "; ".join(parts),
        whole=isinstance(vlan, Vlan),
        vlan_id=vlan_id_of(row),
    )


def _lines(
    subject: Subject, inherited: list[tuple[dict[str, Json], Read[Vlan]]]
) -> Iterator[Line]:
    """The profile's VLANs with the edge's part of each, then the edge's own."""
    if subject.edge is None:
        for row, vlan in inherited:
            yield _profile_line(row, vlan, "")
        return
    reading = subject.edge_reading
    taken = {} if reading is None else reading.value.vlan_overrides
    edge_rows = {vlan_id_of(row): row for row in networks(subject.edge)}
    for made, vlan in inherited:
        shown = _heading(made)
        vlan_id = vlan_id_of(made)
        row = edge_rows.pop(vlan_id, None)
        if vlan_id is not None and vlan_id in taken:
            text = f"{_settings(taken[vlan_id])} {EDGE}"
            yield Line(shown, text, overridden=True, vlan_id=vlan_id)
        elif row is not None and row.get("override") is True:
            text = f"{_stored_whole(row)} {EDGE}"
            yield Line(shown, text, whole=False, overridden=True, vlan_id=vlan_id)
        else:
            document = {} if reading is None else reading.value.vlans
            own = (
                words(document[vlan_id])
                if vlan_id is not None and vlan_id in document
                else _own_address(row, vlan)
            )
            yield _profile_line(made, vlan, own)
    local = {} if reading is None else reading.value.local_vlans
    for vlan_id, row in edge_rows.items():
        vlan = None if vlan_id is None else local.get(vlan_id)
        whole = vlan is not None
        text = _stored_whole(row) if vlan is None else _settings(vlan)
        said = f"only on this edge, {text} {EDGE}"
        yield Line(_heading(row), said, whole=whole, vlan_id=vlan_id)


@dataclass(frozen=True)
class EdgeVlan:
    """Where a VLAN of an edge is."""

    segment_id: Json
    subnets: tuple[IPv4Network, ...] | None
    """All of its IPv4 subnets; None unless they are certain."""


def _subnets(row: Mapping[str, Json]) -> tuple[IPv4Network, ...] | None:
    seconds = row.get("secondaryIp") or []
    if not is_list(seconds) or row.get("disableV4"):
        return None
    addressing = [as_object(as_object(one).get("addressing")) for one in seconds]
    try:
        return tuple(
            IPv4Network(stored_address(one) or "", strict=False)
            for one in (row, *addressing)
        )
    except ValueError:
        return None


def edge_vlans(subject: Subject) -> dict[int, EdgeVlan]:
    """The VLANs of an edge by number; none for a profile, whose edges differ."""
    rows = [] if subject.edge is None else networks(subject.edge)
    counts = Counter(map(vlan_id_of, rows))
    return {
        vlan: EdgeVlan(row.get("segmentId"), _subnets(row))
        for row in rows
        if (vlan := vlan_id_of(row)) is not None and counts[vlan] == 1
    }


def vlans(subject: Subject) -> Shown:
    """The VLANs: the profile's with the edge's addresses, and the edge's own."""
    inherited: list[tuple[dict[str, Json], Read[Vlan]]] = []
    if subject.profile is not None:
        segments = segment_ids(subject.profile)
        rows = sorted(
            networks(subject.profile), key=lambda row: _id_order(vlan_id_of(row))
        )
        inherited = [(row, _profile_vlan(row, segments)) for row in rows]
    held = [
        *without_profile(subject, "VLANs"),
        *(
            Unseen(
                _in_profile(row),
                vlan.reason,
                "held",
            )
            for row, vlan in inherited
            if isinstance(vlan, Unrepresentable)
        ),
        *held_under(
            Origin.EDGE,
            subject.edge_reading,
            VLANS_FIELD,
            LOCAL_VLANS,
            VLAN_OVERRIDES,
        ),
    ]
    lines = sorted(_lines(subject, inherited), key=lambda line: _id_order(line.vlan_id))
    return Shown(
        head=(usual(VlanSettings),),
        items=items("", line_texts(lines), held),
        unseen=tuple(held),
        summary=f"vlans {lines_size(lines, held)}",
        noun="VLANs",
    )
