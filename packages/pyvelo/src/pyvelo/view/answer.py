"""An answer: text small enough to read whole that says what it leaves out.

unseen = what an answer does not show: held (stored, but not expressible here), failed
(the read failed), not covered (this package never reads it) or not understood (a field
of a rule, which the rule's own line names).
item = one line of an answer's body, under its heading; cut = items left for later.
"""

import re
from bisect import bisect_left
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Final, Literal

from pyvelo.manage.state_text import json_text

type UnseenKind = Literal["held", "failed", "not_covered", "not_understood"]

_LONGEST_ANSWER: Final = 5400
CANNOT_SHOW: Final = "cannot be shown"
_LONGEST_LINE: Final = 600
_LONGEST_REASON: Final = 300
_LONGEST_UNSEEN: Final = 2000
_MOST_PLACES: Final = 8
_CUT: Final = " … (line cut: {} characters left out) … "
_PLAIN_NAME: Final = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/-]*(?: [A-Za-z0-9._/-]+)*")
_LABELS: Final[Mapping[UnseenKind, str]] = {
    "held": CANNOT_SHOW,
    "failed": "read failed",
    "not_covered": "not covered",
    "not_understood": "not understood",
}


@dataclass(frozen=True)
class Unseen:
    """Something an answer does not show, and why."""

    where: str
    reason: str
    kind: UnseenKind


@dataclass(frozen=True)
class Answer:
    """What a question gets: text for a reader, and what it could not show."""

    text: str
    truncated: bool
    unseen: tuple[Unseen, ...]


@dataclass(frozen=True)
class Item:
    """One line of an answer, under *heading*; no text for a heading alone."""

    heading: str
    text: str = ""
    groups: frozenset[str] = frozenset()
    """The address and service groups a rule matches by, by name."""
    also: str = ""
    """What a search looks through besides the text, such as a comment in full."""
    unseen: tuple[Unseen, ...] = ()
    """The fields of a rule that are not understood; the text names each of them."""


def shown_name(name: str) -> str:
    """*name* on one line, quoted when it holds anything unusual."""
    return name if _PLAIN_NAME.fullmatch(name) else json_text(name)


def bracketed(name: str) -> str:
    """The heading of what is in segment *name*."""
    return f"[{shown_name(name)}]"


def counted(number: int, noun: str) -> str:
    """*number* with *noun*, in the plural unless it is one."""
    return f"{number} {noun}{'' if number == 1 else 's'}"


def clipped(text: str, longest: int = _LONGEST_LINE) -> str:
    """*text* in *longest* characters, its middle cut: a line ends with its labels."""
    if len(text) <= longest:
        return text
    room = longest - len(_CUT.format(len(text)))
    end = room // 2
    note = _CUT.format(len(text) - room)
    return f"{text[: room - end]}{note}{text[len(text) - end :]}"


def _unseen_lines(unseen: Iterable[Unseen], room: int) -> list[str]:
    places: dict[tuple[UnseenKind, str], list[str]] = {}
    for one in unseen:
        if one.kind == "not_understood":
            continue
        places.setdefault((one.kind, one.reason), []).append(one.where)
    lines: list[str] = []
    covered: list[str] = []
    for (kind, reason), wheres in places.items():
        why = f": {clipped(reason, _LONGEST_REASON)}" if reason else ""
        if kind == "not_covered":
            covered.append(f"{_LABELS[kind]}: {', '.join(wheres)}{why}")
            continue
        more = len(wheres) - _MOST_PLACES
        named = ", ".join(wheres[:_MOST_PLACES])
        rest = f" and {more} more" if more > 0 else ""
        lines.append(f"{_LABELS[kind]}: {clipped(named)}{rest}{why}")
    kept: list[str] = []
    for line in lines:
        room -= len(line) + 1
        if room < 0:
            left = len(lines) - len(kept)
            kept.append(f"{left} more reasons not shown; ask for one section")
            break
        kept.append(line)
    return kept + covered


def _partly_understood(count: int) -> str:
    are = "is" if count == 1 else "are"
    return f"{counted(count, 'rule')} above {are} only partly understood"


def item_lines(items: Sequence[Item]) -> list[str]:
    """*items* under their headings, then how many are only partly understood."""
    lines: list[str] = []
    heading = ""
    for item in items:
        lines += [item.heading] if item.heading != heading else []
        lines += [item.text] if item.text else []
        heading = item.heading
    partly = sum(bool(item.unseen) for item in items)
    counts = [_partly_understood(partly)] if partly else []
    return [*map(clipped, lines), *counts]


def compose(  # noqa: PLR0913 (what an answer is made of, each by keyword)
    head: Sequence[str],
    items: Sequence[Item] = (),
    *,
    unseen: Sequence[Unseen] = (),
    offset: int = 0,
    noun: str = "entries",
    call: str = "",
    longest_unseen: int = _LONGEST_UNSEEN,
    render: Callable[[Sequence[Item]], list[str]] = item_lines,
) -> Answer:
    """The answer with *head*, the *items* from *offset* that fit, and *unseen*.

    *render* makes the lines of the items on one page. *head* and the unseen lines are
    never cut. A cut answer ends with how much is left and *call*, the arguments that
    ask for this answer, with the next offset. Reasons past *longest_unseen*
    characters are counted instead of given.
    """
    if offset < 0:
        raise ValueError(f"offset is {offset}; give 0 or more")
    top = [clipped(line) for line in head]
    bottom = _unseen_lines(unseen, longest_unseen)
    if offset and offset >= len(items):
        top.append(f"offset {offset} is past the last of {len(items)} {noun}")

    def left(shown: int) -> str:
        arguments = f"{call} offset={shown}".strip()
        return f"{shown} of {len(items)} {noun}. Next: {arguments}"

    fixed = sum(len(line) + 1 for line in (*top, *bottom))
    room = _LONGEST_ANSWER - fixed - len(left(len(items))) - 1

    def is_too_long(end: int) -> bool:
        return sum(len(line) + 1 for line in render(items[offset:end])) > room

    ends = range(offset + 1, len(items) + 1)
    fitting = bisect_left(ends, x=True, key=is_too_long)
    shown = min(offset + max(fitting, 1), max(offset, len(items)))
    truncated = shown < len(items)
    cut = [left(shown)] if truncated else []
    text = "\n".join([*top, *render(items[offset:shown]), *bottom, *cut])
    fields = (one for item in items for one in item.unseen)
    return Answer(text, truncated, tuple(dict.fromkeys((*unseen, *fields))))
