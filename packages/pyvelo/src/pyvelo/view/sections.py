"""The sections of an edge or a profile, and the answers made from them."""

from collections.abc import Callable, Mapping
from typing import Final, get_args

from pyvelo.view.answer import Answer, Unseen, compose
from pyvelo.view.fact_sections import routing, services
from pyvelo.view.layers import Subject
from pyvelo.view.not_covered import NOT_COVERED, Section
from pyvelo.view.overlay import vpn, wan_links
from pyvelo.view.ports import interfaces
from pyvelo.view.rules import business_policy, firewall
from pyvelo.view.section import Shown
from pyvelo.view.vlans import vlans

SECTIONS: Final[tuple[Section, ...]] = get_args(Section.__value__)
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
_FACT_SECTIONS: Final[frozenset[Section]] = frozenset({"routing", "services"})


def checked_section(section: str) -> Section:
    """*section* as one there is; ValueError naming them all if there is none."""
    for one in SECTIONS:
        if one == section:
            return one
    raise ValueError(f"no section {section!r}; give one of {', '.join(SECTIONS)}")


def _not_covered(section: Section | None = None) -> list[Unseen]:
    """What is not covered in *section*, or anywhere."""
    return [
        Unseen(gap.what, "", "not_covered")
        for gap in NOT_COVERED
        if section is None or gap.section == section
    ]


def section_answer(
    head: str, subject: Subject, section: Section, offset: int
) -> Answer:
    """The answer for one *section* of *subject*, from its item *offset*."""
    shown = _SHOW[section](subject)
    return compose(
        [head, *shown.head],
        shown.items,
        unseen=[*shown.unseen, *_not_covered(section)],
        offset=offset,
        noun=shown.noun,
        call=f"section={section}",
    )


def shown_sections(subject: Subject) -> dict[Section, Shown]:
    """Every section of *subject*."""
    return {section: _SHOW[section](subject) for section in SECTIONS}


def summary_answer(head: str, subject: Subject) -> Answer:
    """The size and the switches of every section of *subject*."""
    shown = shown_sections(subject)
    lines = (
        " | ".join(
            one.summary
            for section, one in shown.items()
            if (section in _FACT_SECTIONS) is of_facts
        )
        for of_facts in (False, True)
    )
    held = [unseen for one in shown.values() for unseen in one.unseen]
    return compose(
        [head, *lines],
        unseen=[*held, *_not_covered()],
        longest_unseen=_LONGEST_SUMMARY_UNSEEN,
    )
