"""The WAN links of an edge, and the VPN and cloud security of each segment."""

from collections.abc import Iterator, Mapping
from typing import Final

from pyvelo.core import Origin
from pyvelo.core.json import Json
from pyvelo.manage.bindings.helpers import as_list, as_object, is_enabled, rows_at
from pyvelo.manage.model import Profile
from pyvelo.manage.model.profile import CloudSecurity, Segment, Vpn
from pyvelo.manage.model.wan_link import WanLink
from pyvelo.view.answer import CANNOT_SHOW, Item, Unseen, bracketed, shown_name
from pyvelo.view.layers import Reading, Subject
from pyvelo.view.lines import (
    EDGE,
    PROFILE,
    SOME_NOT_SHOWN,
    held_under,
    items,
    size,
    without_profile,
)
from pyvelo.view.section import Shown
from pyvelo.view.words import usual, words

_DISCOVERED: Final = "AUTO_DISCOVERED"


def _stored_link(row: dict[str, Json]) -> str:
    """A link the document does not hold, by what its row says."""
    ports = [shown_name(str(port)) for port in as_list(row.get("interfaces"))]
    kind = "auto-discovered" if row.get("discovery") == _DISCOVERED else CANNOT_SHOW
    return f"{kind}, on {' '.join(ports) or 'no port'} {EDGE}"


def wan_links(subject: Subject) -> Shown:
    """The edge's WAN links: those a user defined in full, the discovered by name."""
    if subject.edge is None:
        return Shown(
            head=("each edge has links of its own; a profile has none",),
            summary="wan_links on each edge",
            noun="links",
        )
    reading = subject.edge_reading
    held = held_under(Origin.EDGE, reading, ("wan_links",))
    known = {} if reading is None else reading.value.wan_links or {}
    lines = [f"  {shown_name(n)}: {words(link)} {EDGE}" for n, link in known.items()]
    rows = rows_at(subject.data(Origin.EDGE, "WAN"), "links")
    lines += [
        f"  {shown_name(str(row.get('name', '')))}: {_stored_link(row)}"
        for row in rows
        if row.get("name") not in known
    ]
    return Shown(
        head=(usual(WanLink),) if known else (),
        items=items("", lines, held),
        unseen=tuple(held),
        summary=f"wan_links {size(len(lines), held)}",
        noun="links",
    )


_VPN_KEYS: Final[Mapping[str, str]] = {"vpn": "VPN", "css": "cloud security"}
_CSS_PER_EDGE: Final = frozenset({"sites"})


def _is_own(key: str, block: Mapping[str, Json]) -> bool:
    """Whether an edge's *block* replaces the profile's.

    A stored block does, except cloud security, where its `override` decides.
    """
    if key == "css" and block.get("override") is False:
        return False
    return bool(block.keys() - _CSS_PER_EDGE)


def _own_vpn(subject: Subject) -> list[Unseen]:
    """The VPN and cloud security settings an edge stores itself."""
    return [
        Unseen(
            f"{bracketed(segment.name)} the edge's own {what}",
            "only the profile's is read",
            "held",
        )
        for segment in subject.segments("deviceSettings")
        for key, what in _VPN_KEYS.items()
        if _is_own(key, as_object(segment.entries.get(Origin.EDGE, {}).get(key)))
    ]


def _segment_vpn(
    entry: Mapping[str, Json], name: str, reading: Reading[Profile]
) -> Iterator[tuple[bool, str]]:
    """Whether a segment's VPN and cloud security are each on, and their line."""
    stated = reading.value.segments.get(name, Segment())
    values: Mapping[str, tuple[str, Vpn | CloudSecurity | None]] = {
        "vpn": ("vpn", stated.vpn),
        "cloud_security": ("css", stated.cloud_security),
    }
    for field, (key, value) in values.items():
        is_on = is_enabled(as_object(entry.get(key)))
        parts = ["ON" if is_on else "off"]
        if value is not None and (detail := words(value)):
            parts.append(detail)
        if reading.under(("segments", name, field)):
            parts.append(f"its settings {CANNOT_SHOW}")
        yield is_on, f"  {_VPN_KEYS[key]}: {', '.join(parts)} {PROFILE}"


def vpn(subject: Subject) -> Shown:
    """The VPN and cloud security of each segment, which the profile sets."""
    reading = subject.profile_reading
    lines: list[Item] = []
    unread: dict[Unseen, None] = dict.fromkeys(without_profile(subject, "VPN"))
    vpn_on = False
    for one in subject.segments("deviceSettings"):
        entry = one.entries.get(Origin.PROFILE)
        if reading is None or entry is None:
            continue
        found = list(_segment_vpn(entry, one.name, reading))
        lines += [Item(bracketed(one.name), text) for _, text in found]
        vpn_on = vpn_on or found[0][0]
        fields = [("segments", one.name, f) for f in ("vpn", "cloud_security")]
        unread |= dict.fromkeys(held_under(Origin.PROFILE, reading, *fields))
    own = _own_vpn(subject)
    if own or reading is None:
        state = "UNKNOWN"
    else:
        state = f"{'ON' if vpn_on else 'off'} {PROFILE}"
        state += f" ({SOME_NOT_SHOWN})" if unread else ""
    held = [*unread, *own]
    return Shown(
        items=tuple(lines) or items("", (), held),
        unseen=tuple(held),
        summary=f"vpn {state}",
        noun="lines",
    )
