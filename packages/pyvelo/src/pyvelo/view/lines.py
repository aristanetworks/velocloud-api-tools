"""What the sections share: their lines, and what they could not read."""

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Final

from pyvelo.core import Origin
from pyvelo.core.json import Json
from pyvelo.manage.flatten import FieldPath, render_path
from pyvelo.manage.model import Edge, Profile
from pyvelo.manage.model.vlan import numbered_vlan
from pyvelo.view.answer import CANNOT_SHOW, Item, Unseen, shown_name
from pyvelo.view.layers import Reading, Subject, label

EDGE: Final = label(Origin.EDGE)
PROFILE: Final = label(Origin.PROFILE)
REST_NOT_SHOWN: Final = f"the rest {CANNOT_SHOW}"
SOME_NOT_SHOWN: Final = f"some settings {CANNOT_SHOW}"
NO_PROFILE: Final = "no profile came with the edge"
_NONE: Final = "  none"


@dataclass(frozen=True)
class Line:
    """A port or VLAN in words; *whole* is false when some of it cannot be shown."""

    name: str
    text: str
    whole: bool = True
    overridden: bool = False
    vlan_id: int | None = None


def held_under(
    layer: Origin, reading: Reading[Edge] | Reading[Profile] | None, *paths: FieldPath
) -> list[Unseen]:
    """What of *paths* the *layer*'s document does not hold, and why."""
    if reading is None:
        return []
    return [
        Unseen(f"{layer} {render_path(at)}", why, "held")
        for at, why in reading.under(*paths).items()
    ]


def without_profile(subject: Subject, what: str) -> list[Unseen]:
    """That the profile's *what* is missing, for an edge read without its profile."""
    if subject.profile is not None:
        return []
    return [Unseen(f"the profile's {what}", NO_PROFILE, "held")]


def stored_address(row: Mapping[str, Json]) -> str | None:
    """The address *row* stores, with its prefix length."""
    ip = row.get("cidrIp")
    return f"{ip}/{row.get('cidrPrefix')}" if ip else None


def items(
    heading: str, texts: Iterable[str], held: Sequence[Unseen]
) -> tuple[Item, ...]:
    """An item per line; `none` for no lines, unless something could not be read."""
    found = tuple(Item(heading, text) for text in texts)
    return found or (() if held else (Item(heading, _NONE),))


def size(count: int, held: Sequence[Unseen], *notes: str) -> str:
    """How many there are, with *notes*; UNKNOWN when none of them could be read."""
    if held and not count:
        return "UNKNOWN"
    stated = [note for note in notes if note]
    return f"{count} ({', '.join(stated)})" if stated else str(count)


def heading(name: str, vlan_id: int | None = None) -> str:
    """What a port or VLAN is called: its name, or for a VLAN `10 (corp)`."""
    shown = shown_name(name) if name else ""
    return shown if vlan_id is None else numbered_vlan(vlan_id, shown)


def line_texts(lines: Iterable[Line]) -> list[str]:
    """*lines* as an answer prints them."""
    return [f"  {heading(line.name, line.vlan_id)}: {line.text}" for line in lines]


def lines_size(lines: Sequence[Line], held: Sequence[Unseen]) -> str:
    """How many *lines* there are, how many the edge overrides, how many have gaps."""
    overridden = sum(line.overridden for line in lines)
    partial = sum(not line.whole for line in lines)
    gaps = f"{partial} {CANNOT_SHOW} whole" if partial else ""
    if held and not partial:
        gaps = SOME_NOT_SHOWN
    return size(
        len(lines), held, f"{overridden} overridden" if overridden else "", gaps
    )
