"""The answer for a rule section: all of its rules, those asked for, or the unusual."""

import dataclasses
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Final

from pyvelo.view.answer import (
    Answer,
    Item,
    Unseen,
    bracketed,
    compose,
    counted,
    shown_name,
)
from pyvelo.view.not_covered import RuleSection
from pyvelo.view.rule_side import AskedSides, Could, Known, Names
from pyvelo.view.rule_table import RuleItem, RuleTable, most_common
from pyvelo.view.search import has_text
from pyvelo.view.sections import Sections, not_covered

_MOST_IN_FULL: Final = 60
_SAME_CALL: Final = "the same arguments with"


@dataclass(frozen=True)
class RuleFilter:
    """Which rules are asked for; a rule has to pass all of it."""

    sides: AskedSides
    text: str | None
    strict: bool

    def __post_init__(self) -> None:
        """Refuse a filter that asks for nothing."""
        if self.strict and not self.sides:
            raise ValueError(
                "strict needs source, destination or either_side; give one of them,"
                " or leave strict out"
            )
        if self.text is not None and not self.text.strip():
            raise ValueError("text is empty; give the text to find, or leave it out")

    def __bool__(self) -> bool:
        """Whether anything is asked for."""
        return bool(self.sides) or self.text is not None


@dataclass(frozen=True)
class _Chosen:
    """The rules an answer lists, and what it says of the others."""

    items: Sequence[Item]
    note: str = ""
    left_out: Sequence[RuleItem] = ()


def _more(count: int, one: str, many: str) -> list[str]:
    return [f"{count} more {one if count == 1 else many}"] if count else []


def _matching(rules: Sequence[RuleItem], asked: RuleFilter, known: Known) -> _Chosen:
    """The rules that pass *asked*, those that may not match marked as unsure."""
    text = asked.text
    holding: list[RuleItem] = []
    others: list[RuleItem] = []
    for rule in rules:
        passes = text is None or has_text(rule.shown, text)
        (holding if passes else others).append(rule)
    held = "" if text is None else f"hold {shown_name(text)}"
    of_all = f"of {len(rules)}"
    if not asked.sides:
        return _Chosen(holding, f"{len(holding)} {of_all} {held}", others)
    judged = [(rule, asked.sides.judged(rule, known)) for rule in holding]
    also = f" and {held}" if held else ""
    if not asked.strict:
        kept = [
            dataclasses.replace(rule, is_unsure=one.could is Could.MIGHT)
            for rule, one in judged
            if one.could
        ]
        return _Chosen(
            kept,
            f"{len(kept)} {of_all} could apply {asked.sides.path}{also};"
            " rules open to any are included",
            others,
        )
    names = Counter(one.names for _, one in judged)
    naming = [rule for rule, one in judged if one.names is Names.YES]
    verb = "names" if len(naming) == 1 else "name"
    note = "; ".join(
        [
            f"{len(naming)} {of_all} {verb} {asked.sides.roles}{also}",
            "rules open to any are left out",
            *_more(names[Names.PART], "covers part of it", "cover part of it"),
            *_more(
                names[Names.UNDECIDED],
                "has a condition not understood",
                "have a condition not understood",
            ),
        ]
    )
    return _Chosen(naming, note, others)


def _counts(rules: Sequence[RuleItem]) -> str:
    """How many rules have each action."""
    found = Counter(rule.verdict or "not understood" for rule in rules)
    return ", ".join(f"{verdict} {count}" for verdict, count in found.items())


def _counts_by_segment(rules: Sequence[RuleItem]) -> str:
    """How many rules there are and have each action, segment by segment."""
    segments: dict[str, list[RuleItem]] = {}
    for rule in rules:
        segments.setdefault(rule.segment, []).append(rule)
    if len(segments) == 1:
        return f"{len(rules)} rules: {_counts(rules)}"
    each = (
        f"{bracketed(name)} {len(own)}: {_counts(own)}"
        for name, own in segments.items()
    )
    return "; ".join([f"{len(rules)} rules", *each])


def _unusual(rules: Sequence[RuleItem]) -> _Chosen:
    """The rules not known to have the most common action, and how many have each."""
    usual = most_common(r.verdict for r in rules if "action" not in r.unknown_cells)
    chosen = [r for r in rules if r.verdict != usual or "action" in r.unknown_cells]
    note = (
        f"{_counts_by_segment(rules)}. Listed: only those that are not"
        f" {usual or 'understood'} or whose action is not understood;"
        " an earlier rule wins, listed or not. full=True lists all; source,"
        " destination, either_side or text lists those that match"
    )
    listed = {id(rule) for rule in chosen}
    return _Chosen(chosen, note, [rule for rule in rules if id(rule) not in listed])


def rule_answer(  # noqa: PLR0913 (what was asked, each by keyword)
    head: str,
    sections: Sections,
    section: RuleSection,
    *,
    offset: int,
    asked: RuleFilter,
    known: Known,
    full: bool,
) -> Answer:
    """The answer for a rule *section*, from its rule *offset*."""
    shown = sections.shown(section)
    rules = [item for item in shown.items if isinstance(item, RuleItem)]
    if asked:
        chosen = _matching(rules, asked, known)
    elif section == "firewall" and len(rules) > _MOST_IN_FULL and not full:
        chosen = _unusual(rules)
    else:
        chosen = _Chosen(shown.items)
    unclear = sum(bool(rule.unseen) for rule in chosen.left_out)
    are = "is" if unclear == 1 else "are"
    left_out = f"{counted(unclear, 'rule')} not listed {are} only partly understood"
    table = RuleTable(section, rules)
    unseen: list[Unseen] = [*shown.unseen, *not_covered(section)]
    return compose(
        [
            head,
            *shown.head,
            *filter(None, [chosen.note]),
            *([left_out] if unclear else []),
            *(table.head if chosen.items else []),
        ],
        chosen.items,
        unseen=[*unseen, *(one for rule in rules for one in rule.unseen)],
        offset=offset,
        noun=shown.noun,
        call=_SAME_CALL,
        render=table.lines,
    )
