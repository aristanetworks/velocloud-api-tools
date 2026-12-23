"""The sections of an edge or a profile, and the answers made from them."""

from collections.abc import Callable, Mapping
from typing import Final, Literal, get_args

from pyvelo.view.answer import Answer, Unseen, compose
from pyvelo.view.layers import Subject
from pyvelo.view.rules import business_policy, firewall
from pyvelo.view.section import Shown

type Section = Literal["firewall", "business_policy"]

SECTIONS: Final[tuple[Section, ...]] = get_args(Section.__value__)
_SHOW: Final[Mapping[Section, Callable[[Subject], Shown]]] = {
    "firewall": firewall,
    "business_policy": business_policy,
}
_NOT_COVERED: Final[Mapping[Section, tuple[str, ...]]] = {
    "firewall": (
        "the inbound rules themselves",
        "firewall logging and syslog",
        "threat protection",
        "network protection",
        "stateful timeouts",
        "services on the edge such as SSH",
    ),
    "business_policy": ("rate limits", "class of service mapping", "web proxy"),
}


def checked_section(section: str) -> Section:
    """*section* as one there is; ValueError naming them all if there is none."""
    for one in SECTIONS:
        if one == section:
            return one
    raise ValueError(f"no section {section!r}; give one of {', '.join(SECTIONS)}")


def _not_covered(section: Section) -> list[Unseen]:
    return [Unseen(what, "", "not_covered") for what in _NOT_COVERED[section]]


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


def summary_answer(head: str, subject: Subject) -> Answer:
    """The size and the switches of every section of *subject*."""
    shown = [_SHOW[section](subject) for section in SECTIONS]
    return compose(
        [head, " | ".join(one.summary for one in shown)],
        unseen=[
            *(held for one in shown for held in one.unseen),
            *(gap for section in SECTIONS for gap in _not_covered(section)),
        ],
    )
