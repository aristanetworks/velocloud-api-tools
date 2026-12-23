"""What changed in a long list, in as few lines as say it.

Moved: an item outside the longest run of items that kept their order. Items that only
shift because another one moved, came or went are not moved.
"""

from bisect import bisect_left
from collections.abc import Callable, Iterator, Sequence
from difflib import SequenceMatcher
from itertools import pairwise
from typing import Final

from pyvelo.core.json import Json

_MOST_LINES: Final = 10


def _in_order(before: Sequence[str], after: Sequence[str]) -> frozenset[str]:
    """The most items of both lists whose order is the same in both."""
    at = {name: index for index, name in enumerate(before)}
    lowest: list[int] = []
    last: list[str] = []
    earlier: dict[str, str | None] = {}
    for name in (n for n in after if n in at):
        length = bisect_left(lowest, at[name])
        earlier[name] = last[length - 1] if length else None
        lowest[length:length] = [at[name]]
        last[length:length] = [name]
        del lowest[length + 1 : length + 2], last[length + 1 : length + 2]
    kept: set[str] = set()
    name = last[-1] if last else None
    while name is not None:
        kept.add(name)
        name = earlier[name]
    return frozenset(kept)


def moved(before: Sequence[str], after: Sequence[str]) -> tuple[str, ...]:
    """The fewest items of both lists that moved, in the order of *after*."""
    kept, had = _in_order(before, after), set(before)
    return tuple(name for name in after if name in had and name not in kept)


def place(names: Sequence[str], position: int) -> str:
    """Where the item at *position*, from 1, lies: first, or after another."""
    return "first" if position == 1 else f'after "{names[position - 2]}"'


def _blocks(
    names: Sequence[str], was: dict[str, int], now: dict[str, int]
) -> Iterator[list[str]]:
    """*names* split where two of them did not move side by side."""
    block = [*names[:1]]
    for one, two in pairwise(names):
        if (was[two] - was[one], now[two] - now[one]) != (1, 1):
            yield block
            block = []
        block.append(two)
    if block:
        yield block


def move_lines(setting: str, before: Sequence[str], after: Sequence[str]) -> list[str]:
    """A line per item, or block of them, that moved; one line for very many."""
    was = {name: position for position, name in enumerate(before, 1)}
    now = {name: position for position, name in enumerate(after, 1)}
    names = moved(before, after)
    blocks = list(_blocks(names, was, now))
    if len(blocks) > _MOST_LINES:
        count = f"{len(names)} of {len(after)} rules change place"
        return [f"~ {setting}: {count}, too many to list; plan.changes has both orders"]
    lines: list[str] = []
    for block in blocks:
        first, last = block[0], block[-1]
        if first == last:
            what, old, new = f'{setting}["{first}"]', f"{was[first]}", f"{now[first]}"
        else:
            what = f'{setting}: {len(block)} rules, "{first}" to "{last}",'
            old, new = f"{was[first]}-{was[last]}", f"{now[first]}-{now[last]}"
        numbers = "" if old == new else f" from {old} to {new}"
        lines.append(f"> {what} moved{numbers}, now {place(after, now[first])}")
    return lines


def entry_lines(
    setting: str,
    before: Sequence[Json],
    after: Sequence[Json],
    shown: Callable[[Json], str],
) -> list[str]:
    """A line per entry without a name removed or added; one line for very many."""
    old, new = [shown(entry) for entry in before], [shown(entry) for entry in after]
    removed: list[str] = []
    added: list[str] = []
    for kind, a, b, c, d in SequenceMatcher(
        None, old, new, autojunk=False
    ).get_opcodes():
        if kind != "equal":
            removed += [f"- {setting} entry {n + 1}: {old[n]}" for n in range(a, b)]
            added += [f"+ {setting} entry {n + 1}: {new[n]}" for n in range(c, d)]
    if len(removed) + len(added) > _MOST_LINES:
        count = f"{len(removed)} entries removed and {len(added)} added"
        return [f"~ {setting}: {count}, too many to list; plan.changes has both lists"]
    return [*removed, *added]
