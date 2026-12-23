"""Searching what the answers show: lists of names, and each line of every section."""

import dataclasses
import re
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from ipaddress import IPv4Network, IPv6Network, ip_interface, ip_network
from typing import Final

from pyvelo.core import Origin
from pyvelo.core.json import Json
from pyvelo.manage.bindings.base import Names, Read, Unrepresentable
from pyvelo.manage.model import AddressGroup, ServiceGroup
from pyvelo.manage.observe import Listing
from pyvelo.manage.ownership import ObjectGroupKind
from pyvelo.manage.read import read_object_group
from pyvelo.manage.snapshot import edge_record_family, vco_name
from pyvelo.manage.state_text import json_text
from pyvelo.view.answer import CANNOT_SHOW, Item, Unseen, shown_name
from pyvelo.view.layers import label
from pyvelo.view.lines import EDGE, SOME_NOT_SHOWN
from pyvelo.view.outline import profile_of
from pyvelo.view.sections import Sections
from pyvelo.view.words import words

type _Network = IPv4Network | IPv6Network

_LABELS: Final = re.compile(
    "|".join(re.escape(f" {label(origin)}") for origin in Origin)
)
_ADDRESS: Final = re.compile(r"[0-9A-Fa-f]*[.:][0-9A-Fa-f.:]*(?:/\d+)?")
_BRACKETED: Final = re.compile(r"\[(.*?)\]")
_KIND_AND_NAME: Final = frozenset({"kind", "name"})
_GROUPS: Final[Mapping[ObjectGroupKind, str]] = {
    "AddressGroup": "[address groups]",
    "ServiceGroup": "[service groups]",
}


def _network(text: str) -> _Network | None:
    try:
        return ip_network(text, strict=False)
    except ValueError:
        return None


@dataclass(frozen=True)
class Wanted:
    """What a search looks for: text in any case, or an address and what overlaps it."""

    text: str
    network: _Network | None = field(init=False)

    def __post_init__(self) -> None:
        """Take the text as an address or prefix when it is one."""
        object.__setattr__(self, "network", _network(self.text))

    def is_in(self, text: str) -> bool:
        """Whether *text* holds the text, or an address that overlaps the address."""
        if self.network is None:
            folded = _LABELS.sub("", text).casefold()
            quoted = json_text(self.text)[1:-1]
            return any(form.casefold() in folded for form in (self.text, quoted))
        return any(self._overlaps(found) for found in _ADDRESS.findall(text))

    def is_segment_of(self, heading: str) -> bool:
        """Whether *heading* begins with a bracketed name that holds the text."""
        name = _BRACKETED.match(heading)
        return self.network is None and name is not None and self.is_in(name[1])

    def _overlaps(self, text: str) -> bool:
        if not text.endswith("::"):
            text = text.removesuffix(":")
        try:
            found = ip_interface(text).network
        except ValueError:
            return False
        match self.network, found:
            case (IPv4Network() as wanted, IPv4Network()) | (
                IPv6Network() as wanted,
                IPv6Network(),
            ):
                return wanted.overlaps(found)
            case _:
                return False


@dataclass(frozen=True)
class Found:
    """The lines a search gives, and what it could not look through."""

    items: tuple[Item, ...] = ()
    unseen: tuple[Unseen, ...] = ()
    groups: frozenset[str] = frozenset()


def _name_items(listing: Listing, wanted: Wanted) -> Iterator[Item]:
    for row in listing.profiles:
        if wanted.is_in(vco_name(row)):
            yield Item("[profiles]", f"  {shown_name(vco_name(row))}")
    for row in listing.edges:
        if wanted.is_in(vco_name(row)):
            profile = profile_of(row)
            on = "" if profile is None else f"profile {shown_name(profile)}, "
            model = f"model {edge_record_family(row)}"
            yield Item("[edges]", f"  {shown_name(vco_name(row))}: {on}{model}")
    for row in listing.services:
        if wanted.is_in(vco_name(row)):
            text = f"  {shown_name(vco_name(row))}: {row.get('type')}"
            yield Item("[network services]", text)


@dataclass(frozen=True)
class ListedGroup:
    """An address or service group in words, or why it cannot be shown."""

    heading: str
    name: str
    words: Read[str]
    has_domains: bool = False

    @property
    def line(self) -> str:
        """The group on one line."""
        text = self.words
        if isinstance(text, Unrepresentable):
            text = f"{CANNOT_SHOW}: {text.reason}"
        return f"  {shown_name(self.name)}: {text}"

    def has(self, wanted: Wanted) -> bool:
        """Whether the group's name or what it holds has what is *wanted*."""
        return wanted.is_in(self.line) or wanted.is_in(self.name)

    def may_hold(self, wanted: Wanted) -> bool:
        """As `has`, and for an address any group of domains or one not shown."""
        is_unclear = self.has_domains or isinstance(self.words, Unrepresentable)
        return self.has(wanted) or (wanted.network is not None and is_unclear)


def _listed_group(
    heading: str, kind: ObjectGroupKind, row: dict[str, Json], names: Names
) -> ListedGroup:
    seen = read_object_group(kind, row, names)
    match seen.value:
        case AddressGroup() | ServiceGroup() as group if not seen.held:
            text = words(group, without=_KIND_AND_NAME)
            has_domains = isinstance(group, AddressGroup) and bool(group.domains)
            return ListedGroup(heading, vco_name(row), text, has_domains)
        case _:
            why = Unrepresentable("; ".join(seen.held.values()))
            return ListedGroup(heading, vco_name(row), why)


def listed_groups(listing: Listing, names: Names) -> tuple[ListedGroup, ...]:
    """The groups of *listing*, address groups first."""
    return tuple(
        _listed_group(heading, kind, row, names)
        for kind, heading in _GROUPS.items()
        for row in listing.groups[kind]
    )


def search_lists(
    listing: Listing, listed: Sequence[ListedGroup], names: Names, wanted: Wanted
) -> Found:
    """The listed names, groups and applications that hold what is *wanted*."""
    items = list(_name_items(listing, wanted))
    found = [g for g in listed if g.has(wanted)]
    items += [Item(group.heading, group.line) for group in found]
    unread = sum(isinstance(group.words, Unrepresentable) for group in listed)
    for number, name in names.applications.items():
        if name.casefold() == wanted.text.casefold():
            category = names.categories.get(names.application_categories[number])
            text = "" if category is None else f": category {shown_name(category)}"
            items.append(Item("[applications]", f"  {shown_name(name)}{text}"))
    return Found(
        tuple(items), _not_searched(unread, "groups"), frozenset(g.name for g in found)
    )


def search_sections(
    where: str, sections: Sections, wanted: Wanted, groups: frozenset[str]
) -> Found:
    """The lines of *sections* that hold what is *wanted* or use one of *groups*.

    Of an edge, only the lines with something of its own: its profile has the others.
    """
    items: list[Item] = []
    held = 0
    for section, shown in sections.every().items():
        held += len(shown.unseen)
        for item in shown.items:
            if sections.subject.edge is not None and EDGE not in item.text:
                continue
            heading = f"{where}  section={section}  {item.heading}".rstrip()
            if wanted.is_segment_of(item.heading) and Item(heading) not in items:
                items.append(Item(heading))
            if (
                wanted.is_in(item.text)
                or wanted.is_in(item.also)
                or item.groups & groups
            ):
                items.append(dataclasses.replace(item, heading=heading))
    return Found(tuple(items), _not_searched(held, where))


NEVER_SEARCHED: Final = Unseen(
    "NAT, DNS, inbound rules, loopbacks and all else that a summary lists as such",
    "not searched",
    "not_covered",
)


def _not_searched(count: int, where: str) -> tuple[Unseen, ...]:
    if not count:
        return ()
    reason = f"{SOME_NOT_SHOWN}, and so were not searched"
    return (Unseen(where, reason, "held"),)


def joined(found: Sequence[Found]) -> Found:
    """*found*, as one."""
    return Found(
        tuple(item for one in found for item in one.items),
        tuple(unseen for one in found for unseen in one.unseen),
    )
