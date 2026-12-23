"""The sections of an edge or a profile, and the answers made from them."""

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Final, get_args

from pyvelo.view.answer import Answer, Unseen, compose
from pyvelo.view.fact_sections import routing, services
from pyvelo.view.layers import Subject
from pyvelo.view.not_covered import (
    NOT_COVERED,
    ConfigSection,
    RuleSection,
    Section,
)
from pyvelo.view.overlay import vpn, wan_links
from pyvelo.view.ports import interfaces
from pyvelo.view.rules import business_policy, firewall
from pyvelo.view.section import Shown
from pyvelo.view.vlans import vlans

_SHOW: Final[Mapping[Section, Callable[[Subject], Shown]]] = {
    "interfaces": interfaces,
    "vlans": vlans,
    "wan_links": wan_links,
    "vpn": vpn,
    "firewall": firewall,
    "business_policy": business_policy,
    "routing": routing,
    "services": services,
}
_LONGEST_SUMMARY_UNSEEN: Final = 700
SECTIONS: Final = tuple(_SHOW)
_CONFIG_SECTIONS: Final[tuple[ConfigSection, ...]] = get_args(ConfigSection.__value__)
_RULE_SECTIONS: Final[tuple[RuleSection, ...]] = get_args(RuleSection.__value__)
_FACT_SECTIONS: Final[frozenset[Section]] = frozenset({"routing", "services"})


@dataclass(frozen=True)
class Sections:
    """The sections of *subject*, each made when first asked for and then kept."""

    subject: Subject
    _made: dict[Section, Shown] = field(
        default_factory=dict[Section, Shown], init=False, repr=False
    )

    def shown(self, section: Section) -> Shown:
        """The one *section*."""
        if section not in self._made:
            self._made[section] = _SHOW[section](self.subject)
        return self._made[section]

    def every(self) -> dict[Section, Shown]:
        """All of them, in order."""
        return {section: self.shown(section) for section in SECTIONS}


def config_section(section: str) -> ConfigSection:
    """*section* as one that is not of rules; ValueError saying what to give."""
    for one in _CONFIG_SECTIONS:
        if one == section:
            return one
    if section in _RULE_SECTIONS:
        raise ValueError(f"section {section!r} is of rules; ask rules() for it")
    known = ", ".join(_CONFIG_SECTIONS)
    raise ValueError(f"no section {section!r}; give one of {known}")


def rule_section(section: str) -> RuleSection:
    """*section* as one of rules; ValueError naming them for any other."""
    for one in _RULE_SECTIONS:
        if one == section:
            return one
    known = ", ".join(_RULE_SECTIONS)
    raise ValueError(f"section {section!r} is not of rules; give one of {known}")


def not_covered(section: Section | None = None) -> list[Unseen]:
    """What is not covered in *section*, or anywhere."""
    return [
        Unseen(gap.what, "", "not_covered")
        for gap in NOT_COVERED
        if section is None or gap.section == section
    ]


def section_answer(
    head: str, sections: Sections, section: ConfigSection, offset: int
) -> Answer:
    """The answer for one *section*, from its item *offset*."""
    shown = sections.shown(section)
    return compose(
        [head, *shown.head],
        shown.items,
        unseen=[*shown.unseen, *not_covered(section)],
        offset=offset,
        noun=shown.noun,
        call=f"section={section}",
    )


def summary_answer(head: str, sections: Sections) -> Answer:
    """The size and the switches of every one of *sections*."""
    shown = sections.every()
    lines = (
        " | ".join(
            one.summary
            for section, one in shown.items()
            if (section in _FACT_SECTIONS) is of_facts
        )
        for of_facts in (False, True)
    )
    held = [unseen for one in shown.values() for unseen in one.unseen]
    held += [
        unseen for one in shown.values() for item in one.items for unseen in item.unseen
    ]
    return compose(
        [head, *lines, f"rules() lists the rules of {' and '.join(_RULE_SECTIONS)}"],
        unseen=[*held, *not_covered()],
        longest_unseen=_LONGEST_SUMMARY_UNSEEN,
    )
