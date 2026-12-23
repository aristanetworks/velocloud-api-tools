"""The answer for a rule section: all of its rules, those asked for, or the unusual."""

import re
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Final

from pyvelo.manage.bindings.rules_get import SIDE_KEYS
from pyvelo.manage.model.rule_match import Side
from pyvelo.view.answer import Answer, Item, Unseen, compose, counted, shown_name
from pyvelo.view.rule_table import RuleItem, RuleSection, RuleTable
from pyvelo.view.search import ListedGroup, Wanted
from pyvelo.view.sections import Sections, not_covered

RULE_SECTIONS: Final[Mapping[str, RuleSection]] = {
    "firewall": "firewall",
    "business_policy": "business_policy",
}
_MOST_IN_FULL: Final = 60
_SIDES: Final[Mapping[str, Side]] = {"from": "source", "to": "destination"}
_ONE_SIDE: Final = re.compile(r"(?:(from|to)\s+)?(.+)", re.IGNORECASE)
_VLAN: Final = re.compile(r"vlan\s+(\d+)", re.IGNORECASE)


@dataclass(frozen=True)
class RuleMatch:
    """Which rules are asked for: by a VLAN, an address or prefix, or any text.

    A VLAN or an address can begin with `from` or `to`, for one side only.
    """

    text: str
    listed: Sequence[ListedGroup]
    _sides: tuple[Side, ...] = field(init=False)
    _vlan: int | None = field(init=False)
    _wanted: Wanted = field(init=False)
    _groups: frozenset[str] = field(init=False)

    def __post_init__(self) -> None:
        """Tell a VLAN, an address and a text apart."""
        text = self.text.strip()
        one_side = _ONE_SIDE.fullmatch(text)
        if one_side is None:
            raise ValueError("match is empty; give a text, group, VLAN or address")
        side, rest = one_side.groups()
        vlan, address = _VLAN.fullmatch(rest), Wanted(rest)
        is_sided = vlan is not None or address.network is not None
        wanted = address if is_sided else Wanted(text)
        sides = (_SIDES[side.lower()],) if side and is_sided else tuple(SIDE_KEYS)
        for name, value in {
            "_sides": sides,
            "_vlan": None if vlan is None else int(vlan[1]),
            "_wanted": wanted,
            "_groups": frozenset(g.name for g in self.listed if g.may_hold(wanted)),
        }.items():
            object.__setattr__(self, name, value)

    @property
    def is_address(self) -> bool:
        """Whether an address or prefix is asked for."""
        return self._wanted.network is not None

    def keeps(self, rule: RuleItem) -> bool:
        """Whether *rule* has what is asked for, or could match the address."""
        sides = [rule.sides[side] for side in self._sides]
        if self._vlan is not None:
            return any(
                side.vlan == self._vlan or isinstance(side.vlan, str) for side in sides
            )
        if self.is_address:
            return any(
                side.is_any
                or not side.is_understood
                or side.group in self._groups
                or self._wanted.is_in(" ".join(side.networks))
                for side in sides
            )
        return (
            self._wanted.is_in(rule.text)
            or self._wanted.is_in(rule.also)
            or bool(rule.groups & self._groups)
        )


@dataclass(frozen=True)
class _Chosen:
    """The rules an answer lists, what it says of the others, and the call for it."""

    items: Sequence[Item]
    notes: tuple[str, ...] = ()
    call: str = ""


def _matching(rules: Sequence[RuleItem], match: RuleMatch) -> _Chosen:
    kept = [rule for rule in rules if match.keeps(rule)]
    asked = shown_name(match.text.strip())
    with_any = ", those that match any address included" if match.is_address else ""
    note = f"{len(kept)} of {len(rules)} match {asked}{with_any}"
    return _Chosen(kept, (note,), f" match={asked}")


def _unusual(rules: Sequence[RuleItem]) -> _Chosen:
    """The rules not known to have the most common action, and how many have each."""
    verdicts = Counter(rule.verdict or "not understood" for rule in rules)
    [(usual, _), *_] = verdicts.most_common(1)
    counts = ", ".join(f"{verdict} {count}" for verdict, count in verdicts.items())
    note = (
        f"{len(rules)} rules: {counts}. Listed: only those that are not {usual}"
        " or whose action is not understood;"
        " an earlier rule wins, listed or not. full=True lists all,"
        " match=... those with a text, group, VLAN or address"
    )
    listed = [r for r in rules if r.verdict != usual or "action" in r.unknown_cells]
    return _Chosen(listed, (note,))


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
