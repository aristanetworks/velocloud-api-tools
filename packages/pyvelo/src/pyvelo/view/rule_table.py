"""Rules as a table: a row each, with what most of them share said once above.

usual = what the rules of a section most often have in a cell; a row leaves it blank.
mark = `?` in a cell, or `!1` after a name, for a field that is not understood; the
lines under the table explain each mark.
"""

from collections import Counter
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from functools import cached_property
from itertools import groupby
from typing import Final, get_args

from pyvelo.core import Origin
from pyvelo.core.json import Json
from pyvelo.manage.model.rule_match import Side
from pyvelo.view.answer import Item, bracketed, clipped
from pyvelo.view.layers import label
from pyvelo.view.match_text import Cell, MatchedSide
from pyvelo.view.not_covered import RuleSection
from pyvelo.view.policy_text import USUAL_ROUTE

DEFAULT_MARK: Final = "d"
"""What the number of a default rule begins with."""
_UNKNOWN: Final = "?"
_UNSURE: Final = "~"
_UNSURE_MEANS: Final = (
    f"{_UNSURE}: only might match what was asked; it covers part of it, or has a"
    " condition that cannot be compared with it"
)
_USUAL: Final = "usual"
_LONGEST_CELL: Final = 240
_LONGEST_NOTES: Final = 2000
_LONGEST_USUAL: Final = 160
IP_NOT_STATED: Final = "IP version not stated"

_ALWAYS: Final[Mapping[RuleSection, frozenset[Cell]]] = {
    "firewall": frozenset({"from", "to", "service", "action"}),
    "business_policy": frozenset({"from", "to", "service", "app", "action", "route"}),
}
_WHERE_USED: Final = frozenset[Cell]({"app", "comment"})


@dataclass(frozen=True, kw_only=True)
class RuleItem(Item):
    """A rule, as a sentence for a search and as the cells of a table."""

    segment: str
    segment_id: Json
    number: str
    name: str
    origin: Origin
    verdict: str
    version: str
    sides: Mapping[Side, MatchedSide]
    cells: Mapping[Cell, str]
    versions: frozenset[int]
    """The IP versions it is for; none where that is not stated or not understood."""
    unclear: frozenset[Side]
    """The sides that a field which is not understood may limit."""
    limited: frozenset[Side]
    """The sides limited by something no VLAN or address can be compared with."""
    problems: tuple[tuple[Cell | None, str], ...]
    """Each field that is not understood, and the cell it belongs in, if any."""
    is_unsure: bool = False
    """Whether it only might match what was asked."""

    @property
    def shown(self) -> str:
        """All its row shows, blank cells and comment in full, and its groups."""
        service = f"{self.version} {self.cells['service']}"
        return "\n".join(
            (self.name, service, *self.cells.values(), *self.groups, self.also)
        )

    @property
    def unknown_cells(self) -> frozenset[Cell | None]:
        """The cells with a field that is not understood."""
        return frozenset(cell for cell, _ in self.problems)


def most_common(found: Iterable[str]) -> str:
    """The text there is most of; none for no texts."""
    return next((text for text, _ in Counter(found).most_common(1)), "")


def _escaped(cell: str) -> str:
    return cell.replace("|", "\\|")


def _numbers(rules: Iterable[RuleItem]) -> str:
    """The numbers of *rules* of one segment, neighbors as a range."""
    found: list[str] = []
    for mark, marked in groupby(
        rules, key=lambda rule: rule.number[: -len(rule.number.lstrip(DEFAULT_MARK))]
    ):
        numbers = [int(rule.number.removeprefix(mark)) for rule in marked]
        for _, run in groupby(enumerate(numbers), key=lambda pair: pair[1] - pair[0]):
            first, *others = [f"{mark}{number}" for _, number in run]
            found.append(f"{first}-{others[-1]}" if others else first)
    return ", ".join(found)


@dataclass(frozen=True)
class RuleTable:
    """How the rules of one section are laid out, the same on each of its pages."""

    section: RuleSection
    rules: Sequence[RuleItem]

    @cached_property
    def columns(self) -> tuple[Cell, ...]:
        """The columns after the name: always there, or used by some rule."""
        always = _ALWAYS[self.section]
        return tuple(
            cell
            for cell in get_args(Cell.__value__)
            if cell in always or (cell in _WHERE_USED and self._is_used(cell))
        )

    def _is_used(self, cell: Cell) -> bool:
        return any(
            rule.cells[cell] or cell in rule.unknown_cells for rule in self.rules
        )

    @cached_property
    def usual(self) -> Mapping[Cell, str]:
        """The action and route a blank cell stands for; none where none is common."""
        cells: tuple[Cell, ...] = ("action", "route")
        return {cell: self._usual(cell) for cell in cells if cell in self.columns}

    def _usual(self, cell: Cell) -> str:
        understood = [r for r in self.rules if cell not in r.unknown_cells]
        found = most_common(rule.cells[cell] for rule in understood)
        is_shared = sum(rule.cells[cell] == found for rule in understood) > 1
        return found if is_shared and len(found) <= _LONGEST_USUAL else ""

    @cached_property
    def version(self) -> str:
        """The IP version of most rules."""
        return most_common(rule.version for rule in self.rules if rule.version)

    @cached_property
    def has_origins(self) -> bool:
        """Whether the rules come from more than one layer."""
        return len({rule.origin for rule in self.rules}) > 1

    @cached_property
    def has_segments(self) -> bool:
        """Whether the rules are in more than one segment."""
        return len({rule.segment for rule in self.rules}) > 1

    @property
    def head(self) -> list[str]:
        """What is said once: what the rules share, and the columns."""
        if not self.rules:
            return []
        shared = [] if self.has_origins else [f"all {label(self.rules[0].origin)}"]
        shared.append("blank: any")
        if self.version:
            shared.append(f"{self.version} unless service says")
        if action := self.usual["action"]:
            shared.append(f"blank action: {action}")
        if "route" in self.usual:
            shared.append(f"blank route: {self.usual['route'] or _USUAL}")
            shared.append(USUAL_ROUTE)
        origin = ["origin"] if self.has_origins else []
        return ["; ".join(shared), "|".join(["#", "name", *origin, *self.columns])]

    def _cell(self, rule: RuleItem, cell: Cell) -> str:
        said = rule.cells[cell]
        if cell == "service" and rule.version != self.version:
            said = " ".join(filter(None, (rule.version, said)))
        shown = clipped(said, _LONGEST_CELL)
        if cell in rule.unknown_cells:
            return f"{shown} {_UNKNOWN}".strip()
        if cell in self.usual:
            return "" if said == self.usual[cell] else shown or _USUAL
        return shown

    def _row(self, rule: RuleItem, marks: Mapping[str, str]) -> str:
        own = [marks[text] for cell, text in rule.problems if self._is_apart(cell)]
        origin = [str(rule.origin)] if self.has_origins else []
        name = " ".join((clipped(rule.name, _LONGEST_CELL), *dict.fromkeys(own)))
        number = f"{rule.number}{_UNSURE * rule.is_unsure}"
        cells = [number, name, *origin]
        cells += [self._cell(rule, cell) for cell in self.columns]
        while not cells[-1]:
            cells.pop()
        return "|".join(map(_escaped, cells))

    def _is_apart(self, cell: Cell | None) -> bool:
        """Whether a problem in *cell* has no column, and so is marked at the name."""
        return cell is None or cell not in self.columns

    def _notes(
        self, rules: Sequence[RuleItem], marks: Mapping[str, str]
    ) -> Iterator[str]:
        """Each problem of *rules* once, with the numbers of the rules it is in."""
        found: dict[tuple[str, str], list[RuleItem]] = {}
        for rule in rules:
            for cell, text in rule.problems:
                mark = marks[text] if self._is_apart(cell) else f"{_UNKNOWN} {cell}"
                found.setdefault((mark, text), []).append(rule)
        for (mark, text), holders in found.items():
            numbers = "; ".join(
                f"{bracketed(segment)} {_numbers(own)}"
                if self.has_segments
                else _numbers(own)
                for segment, own in groupby(holders, key=lambda rule: rule.segment)
            )
            yield f"{mark}: {text}: {numbers}"

    def lines(self, items: Sequence[Item]) -> list[str]:
        """The rows of one page under their segments, and what its marks mean."""
        rules = [item for item in items if isinstance(item, RuleItem)]
        apart = dict.fromkeys(
            text
            for rule in rules
            for cell, text in rule.problems
            if self._is_apart(cell)
        )
        marks = {text: f"!{count}" for count, text in enumerate(apart, start=1)}
        notes = list(self._notes(rules, marks))
        if len(items) == 1 and sum(map(len, notes)) > _LONGEST_NOTES:
            marks = dict.fromkeys(apart, "!")
            fields = (
                text.partition(" is ")[0] for rule in rules for _, text in rule.problems
            )
            notes = [clipped(", ".join(dict.fromkeys(fields)), _LONGEST_NOTES)]
        lines: list[str] = []
        heading = ""
        for item in items:
            lines += [item.heading] if item.heading != heading else []
            heading = item.heading
            lines.append(
                self._row(item, marks) if isinstance(item, RuleItem) else item.text
            )
        if any(rule.is_unsure for rule in rules):
            lines.append(_UNSURE_MEANS)
        return [*lines, *(["not understood:", *notes] if notes else [])]
