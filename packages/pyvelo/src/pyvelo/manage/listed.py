"""What changed in a long list, in as few lines as say it.

Moved: an item outside the longest run of items that kept their order. Items that only
shift because another one moved, came or went are not moved.
"""

from collections.abc import Callable, Iterator, Sequence
from difflib import SequenceMatcher
from itertools import pairwise
from typing import Final, NamedTuple

from pyvelo.core.json import Json
from pyvelo.core.order import staying

MOST_LINES: Final = 10
"""How many lines a list gets before one line counts them."""


def moved(before: Sequence[str], after: Sequence[str]) -> tuple[str, ...]:
    """The fewest items of both lists that moved, in the order of *after*."""
    at = {name: index for index, name in enumerate(before)}
    shared = [name for name in after if name in at]
    kept = staying([at[name] for name in shared])
    return tuple(name for n, name in enumerate(shared) if n not in kept)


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


class Move(NamedTuple):
    """An item, or a block of them side by side, that moved."""

    names: Sequence[str]
    how: str
    """Where from and where to: moved from 3 to 1, now first."""

    def text(self, item: Callable[[str], str], block: str = "") -> str:
        """The move: one item as *item* writes it, or a block of them after *block*."""
        first, last = self.names[0], self.names[-1]
        if first == last:
            return f"{item(first)} {self.how}"
        return f'{block}{len(self.names)} rules, "{first}" to "{last}", {self.how}'


def moves(before: Sequence[str], after: Sequence[str]) -> list[Move] | None:
    """Each item, or block of them, that moved; None when they are too many to list."""
    was = {name: position for position, name in enumerate(before, 1)}
    now = {name: position for position, name in enumerate(after, 1)}
    blocks = list(_blocks(moved(before, after), was, now))
    if len(blocks) > MOST_LINES:
        return None
    found: list[Move] = []
    for block in blocks:
        first, last = block[0], block[-1]
        old, new = f"{was[first]}", f"{now[first]}"
        if first != last:
            old, new = f"{old}-{was[last]}", f"{new}-{now[last]}"
        numbers = "" if old == new else f" from {old} to {new}"
        found.append(Move(block, f"moved{numbers}, now {place(after, now[first])}"))
    return found


def too_many_moves(before: Sequence[str], after: Sequence[str]) -> str:
    """How many items moved, in place of a line for each."""
    count = len(moved(before, after))
    return f"{count} of {len(after)} rules changed place, too many to list"


def move_lines(
    setting: str,
    before: Sequence[str],
    after: Sequence[str],
    *,
    item: Callable[[str], str],
    whole: str,
) -> list[str]:
    """A line per item, or block of them, that moved; one line for very many.

    *item* writes the setting of one item; *whole* says where the whole order is.
    """
    found = moves(before, after)
    if found is None:
        return [f"~ {setting}: {too_many_moves(before, after)}; {whole}"]
    return [f"> {move.text(item, f'{setting}: ')}" for move in found]


def entry_lines(
    setting: str,
    before: Sequence[Json],
    after: Sequence[Json],
    shown: Callable[[Json], str],
    *,
    whole: str,
) -> list[str]:
    """A line per entry without a name removed or added; one line for very many.

    *whole* says where the whole list is.
    """
    old, new = [shown(entry) for entry in before], [shown(entry) for entry in after]
    removed: list[str] = []
    added: list[str] = []
    for kind, a, b, c, d in SequenceMatcher(
        None, old, new, autojunk=False
    ).get_opcodes():
        if kind != "equal":
            removed += [f"- {setting} entry {n + 1}: {old[n]}" for n in range(a, b)]
            added += [f"+ {setting} entry {n + 1}: {new[n]}" for n in range(c, d)]
    if len(removed) + len(added) > MOST_LINES:
        count = f"{len(removed)} entries removed and {len(added)} added"
        return [f"~ {setting}: {count}, too many to list; {whole}"]
    return [*removed, *added]
