"""The answer for a rule section: all of its rules, those asked for, or the unusual."""

import re
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Final, Self, get_args

from pyvelo.manage.bindings.rules_get import SIDE_KEYS
from pyvelo.manage.model.rule_match import Side
from pyvelo.view.answer import Answer, Item, Unseen, compose, counted, shown_name
from pyvelo.view.match_text import FROM_AND_TO, MatchedSide
from pyvelo.view.rule_table import RuleItem, RuleSection, RuleTable, most_common
from pyvelo.view.search import ListedGroup, Wanted
from pyvelo.view.sections import Sections, not_covered

RULE_SECTIONS: Final[tuple[RuleSection, ...]] = get_args(RuleSection.__value__)
_MOST_IN_FULL: Final = 60
_SIDES: Final[Mapping[str, Side]] = {word: side for side, word in FROM_AND_TO.items()}
_ONE_SIDE: Final = re.compile(r"(?:(from|to)\s+)?(.+)", re.IGNORECASE)
_VLAN: Final = re.compile(r"vlan\s+(\d+)", re.IGNORECASE)


def rule_section(section: str | None) -> RuleSection | None:
    """*section* as a section of rules; none for any other."""
    return next((one for one in RULE_SECTIONS if one == section), None)


@dataclass(frozen=True)
class RuleMatch:
    """Which rules are asked for: by a VLAN, an address or prefix, or any text.

    A VLAN or an address can begin with `from` or `to`, for one side only; without,
    it is looked for in names too.
    """

    text: str
    sides: tuple[Side, ...]
    vlan: int | None
    wanted: Wanted
    named: re.Pattern[str] | None
    groups: frozenset[str]

    @classmethod
    def of(cls, text: str, listed: Sequence[ListedGroup]) -> Self:
        """What *text* asks for; ValueError when it is empty."""
        text = text.strip()
        one_side = _ONE_SIDE.fullmatch(text)
        if one_side is None:
            raise ValueError("match is empty; give a text, group, VLAN or address")
        side, rest = one_side.groups()
        vlan, address = _VLAN.fullmatch(rest), Wanted(rest)
        is_placed = vlan is not None or address.network is not None
        wanted = address if is_placed else Wanted(text)
        whole = re.compile(rf"(?<![\w.]){re.escape(rest)}(?![\w.])", re.IGNORECASE)
        return cls(
            text=text,
            sides=(_SIDES[side.lower()],) if side and is_placed else tuple(SIDE_KEYS),
            vlan=None if vlan is None else int(vlan[1]),
            wanted=wanted,
            named=whole if is_placed and not side else None,
            groups=frozenset(g.name for g in listed if g.may_hold(wanted)),
        )

    @property
    def is_address(self) -> bool:
        """Whether an address or prefix is asked for."""
        return self.wanted.network is not None

    def keeps(self, rule: RuleItem) -> bool:
        """Whether *rule* has what is asked for, or could match the address."""
        names = (rule.name, *rule.groups)
        if self.named is not None and any(map(self.named.search, names)):
            return True
        sides = [rule.sides[side] for side in self.sides]
        if self.vlan is not None:
            return any(
                side.vlan == self.vlan or isinstance(side.vlan, str) for side in sides
            )
        if self.is_address:
            return any(self._could_match(rule, side) for side in sides)
        shown = "\n".join((rule.text, rule.also, rule.version, *rule.cells.values()))
        return self.wanted.is_in(shown) or bool(rule.groups & self.groups)

    def _could_match(self, rule: RuleItem, side: MatchedSide) -> bool:
        network = self.wanted.network
        is_any = side.is_any or (
            network is not None and network.version in side.any_in & rule.ip_versions
        )
        return (
            is_any
            or not side.is_comparable
            or side.group in self.groups
            or self.wanted.is_in(" ".join(side.networks))
        )


@dataclass(frozen=True)
class _Chosen:
    """The rules an answer lists, what it says of the others, and the call for it."""

    items: Sequence[Item]
    notes: tuple[str, ...] = ()
    call: str = ""


def _matching(rules: Sequence[RuleItem], match: RuleMatch) -> _Chosen:
    kept = [rule for rule in rules if match.keeps(rule)]
    asked = shown_name(match.text)
    with_any = ", those that could match it included" if match.is_address else ""
    note = f"{len(kept)} of {len(rules)} match {asked}{with_any}"
    return _Chosen(kept, (note,), f" match={asked}")


def _unusual(rules: Sequence[RuleItem]) -> _Chosen:
    """The rules not known to have the most common action, and how many have each."""
    verdicts = Counter(rule.verdict or "not understood" for rule in rules)
    counts = ", ".join(f"{verdict} {count}" for verdict, count in verdicts.items())
    usual = most_common(r.verdict for r in rules if "action" not in r.unknown_cells)
    chosen = [r for r in rules if r.verdict != usual or "action" in r.unknown_cells]
    note = (
        f"{len(rules)} rules: {counts}. Listed: only those that are not"
        f" {usual or 'understood'} or whose action is not understood;"
        " an earlier rule wins, listed or not. full=True lists all,"
        " match=... those with a text, group, VLAN or address"
    )
    return _Chosen(chosen, (note,))


def rule_answer(  # noqa: PLR0913 (what was asked, each by keyword)
    head: str,
    sections: Sections,
    section: RuleSection,
    *,
    offset: int,
    match: RuleMatch | None,
    full: bool,
) -> Answer:
    """The answer for a rule *section*, from its rule *offset*."""
    shown = sections.shown(section)
    rules = [item for item in shown.items if isinstance(item, RuleItem)]
    if match is not None:
        chosen = _matching(rules, match)
    elif section == "firewall" and len(rules) > _MOST_IN_FULL and not full:
        chosen = _unusual(rules)
    else:
        chosen = _Chosen(shown.items, call=" full=True" if full else "")
    listed = {id(item) for item in chosen.items}
    unclear = sum(bool(rule.unseen) and id(rule) not in listed for rule in rules)
    are = "is" if unclear == 1 else "are"
    left_out = f"{counted(unclear, 'rule')} not listed {are} only partly understood"
    table = RuleTable(section, rules)
    unseen: list[Unseen] = [*shown.unseen, *not_covered(section)]
    return compose(
        [
            head,
            *shown.head,
            *chosen.notes,
            *([left_out] if unclear else []),
            *(table.head if chosen.items else []),
        ],
        chosen.items,
        unseen=[*unseen, *(one for rule in rules for one in rule.unseen)],
        offset=offset,
        noun=shown.noun,
        call=f"section={section}{chosen.call}",
        render=table.lines,
    )
