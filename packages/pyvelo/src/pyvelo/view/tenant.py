"""A tenant opened for reading: its lists, and each edge or profile once asked for."""

import asyncio
import difflib
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from functools import cached_property
from typing import Final, NamedTuple, final

from pydantic import MISSING

from pyvelo.client.enums.edge import GetEnterpriseEdgeListWith
from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.client.schemas.enterprise import GetEnterprise
from pyvelo.core.json import Json
from pyvelo.manage.bindings.base import Names
from pyvelo.manage.observe import (
    Listing,
    catalogue_of,
    checked_read,
    list_objects,
    read_edge,
    read_profile,
)
from pyvelo.manage.snapshot import (
    edge_record_family,
)
from pyvelo.view.answer import Answer, Unseen, compose, counted, shown_name
from pyvelo.view.layers import Subject, service_names
from pyvelo.view.masking import masked_edge, masked_profile
from pyvelo.view.not_covered import ConfigSection, RuleSection
from pyvelo.view.outline import outline_items
from pyvelo.view.reach import Reach, group_reach
from pyvelo.view.reads import ReadKind, Reads
from pyvelo.view.rule_answer import RuleFilter, rule_answer
from pyvelo.view.rule_side import AskedSides, Known, RuleSide
from pyvelo.view.search import (
    NEVER_SEARCHED,
    Found,
    ListedGroup,
    Wanted,
    joined,
    listed_groups,
    search_lists,
    search_sections,
)
from pyvelo.view.sections import (
    Sections,
    config_section,
    rule_section,
    section_answer,
    summary_answer,
)
from pyvelo.view.vlans import edge_vlans

_EDGES_WITH: Final = (
    GetEnterpriseEdgeListWith.LICENSES,
    GetEnterpriseEdgeListWith.CONFIGURATION,
)
_MOST_LISTED: Final = 30
_MOST_CLOSE: Final = 5
_MOST_SEARCHED: Final = 50
_READ_AT_ONCE: Final = 8


def _now() -> datetime:
    return datetime.now(UTC)


class _Opened(NamedTuple):
    """An edge or a profile that was read, and the line its answers begin with."""

    head: str
    sections: Sections


@final
class TenantView:
    """What a tenant is configured to do, read when first asked for and then kept."""

    def __init__(
        self,
        client: VcoClientProtocol,
        listing: Listing,
        tenant: str,
        names: Names,
        clock: Callable[[], datetime],
    ) -> None:
        """Start from the lists in *listing*, with no edge or profile read yet."""
        self._client = client
        self._listing = listing
        self._names = names
        self._services = service_names(listing.services)
        self._edges = Reads("edge", listing.edges, self._read_edge, clock)
        self._profiles = Reads("profile", listing.profiles, self._read_profile, clock)
        self._head = f"tenant {shown_name(tenant)}  {self._source(clock())}"

    @property
    def edge_count(self) -> int:
        """How many edges the tenant has, read or not."""
        return len(self._listing.edges)

    def _source(self, read_at: datetime) -> str:
        return f"release {self._listing.release}  read {read_at:%H:%M:%S} UTC"

    @cached_property
    def _groups(self) -> tuple[ListedGroup, ...]:
        return listed_groups(self._listing, self._names)

    @cached_property
    def _reaches(self) -> dict[str, Reach]:
        """The addresses of each address group, by its logical ID."""
        return {
            str(row.get("logicalId")): group_reach(row)
            for row in self._listing.groups["AddressGroup"]
        }

    async def _read_edge(self, row: Mapping[str, Json]) -> Subject:
        enterprise_id = self._listing.enterprise_id
        wire = masked_edge(await read_edge(self._client, row, enterprise_id, {}))
        return Subject(wire, wire.profile, self._names, self._services)

    async def _read_profile(self, row: Mapping[str, Json]) -> Subject:
        wire = await read_profile(self._client, row, self._listing.enterprise_id)
        return Subject(None, masked_profile(wire), self._names, self._services)

    def _unknown(self, name: str, asked: Reads, other: Reads) -> Answer:
        """The answer for a *name* none of *asked* has: the names closest to it."""
        head = [self._head]
        if name in other.names:
            head.append(f"{shown_name(name)} is a {other.kind}, not a {asked.kind}")
            return compose(head)
        listed = {known.casefold(): known for known in asked.names}
        wanted = name.casefold()
        holding = [known for folded, known in listed.items() if wanted in folded]
        close = difflib.get_close_matches(wanted, listed, _MOST_CLOSE)
        closest = dict.fromkeys([*holding[:_MOST_CLOSE], *(listed[c] for c in close)])
        near = ", ".join(map(shown_name, closest)) or "none; ask for the outline"
        head.append(f"no {asked.kind} is named {shown_name(name)}; closest: {near}")
        return compose(head)

    async def _opened(self, name: str, asked: Reads, other: Reads) -> Answer | _Opened:
        """The one of *asked* named *name* and its headline, or why there is none."""
        if name not in asked.names:
            return self._unknown(name, asked, other)
        found = await asked.get(name)
        head = asked.label(name)
        if isinstance(found, Unseen):
            return compose([f"{head}  release {self._listing.release}"], unseen=[found])
        if (edge := found.sections.subject.edge) is not None:
            profile = "none" if edge.profile is None else edge.profile.record["name"]
            head += (
                f"  profile={shown_name(str(profile))}"
                f"  model={edge_record_family(edge.record)}"
            )
        return _Opened(f"{head}  {self._source(found.read_at)}", found.sections)

    async def _about(
        self,
        name: str,
        asked: Reads,
        other: Reads,
        section: ConfigSection | None,
        offset: int,
    ) -> Answer:
        wanted = None if section is None else config_section(section)
        opened = await self._opened(name, asked, other)
        if isinstance(opened, Answer):
            return opened
        if wanted is None:
            return summary_answer(opened.head, opened.sections)
        return section_answer(opened.head, opened.sections, wanted, offset)

    async def edge(
        self, name: str, section: ConfigSection | None = None, offset: int = 0
    ) -> Answer:
        """What edge *name* does with its profile's settings and its own.

        With no *section*, only sizes and switches, to choose a section by; `rules`
        lists the firewall and business policy rules.
        """
        return await self._about(name, self._edges, self._profiles, section, offset)

    async def profile(
        self, name: str, section: ConfigSection | None = None, offset: int = 0
    ) -> Answer:
        """What profile *name* sets; an edge on it may override that."""
        return await self._about(name, self._profiles, self._edges, section, offset)

    async def rules(  # noqa: PLR0913 (each filter by keyword)
        self,
        kind: ReadKind,
        name: str,
        section: RuleSection,
        offset: int = 0,
        *,
        source: RuleSide | None = None,
        destination: RuleSide | None = None,
        either_side: RuleSide | None = None,
        text: str | None = None,
        strict: bool = False,
        full: bool = False,
    ) -> Answer:
        """The rules of an edge or a profile that pass every filter given.

        By *source*, *destination* or *either_side*: each rule that could apply, those
        open to any included, or with *strict* only those that name it. *text* is what
        a row shows, in any case. With no filter a long firewall lists only its unusual
        rules, unless *full* is given.
        """
        wanted = rule_section(section)
        asked = RuleFilter(AskedSides(source, destination, either_side), text, strict)
        reads = {one.kind: one for one in (self._edges, self._profiles)}
        if kind not in reads:
            raise ValueError(f"no kind {kind!r}; give one of {', '.join(reads)}")
        found = reads.pop(kind)
        opened = await self._opened(name, found, *reads.values())
        if isinstance(opened, Answer):
            return opened
        return rule_answer(
            opened.head,
            opened.sections,
            wanted,
            offset=offset,
            asked=asked,
            known=Known(self._reaches, edge_vlans(opened.sections.subject)),
            full=full,
        )

    async def find(
        self, text: str, *, all_edges: bool = False, offset: int = 0
    ) -> Answer:
        """Where *text* is: in names, groups, applications, rules and other settings.

        An address or prefix is found in every prefix it overlaps, and a group in the
        rules that use it. With many edges not read yet, only those read are searched
        unless *all_edges* is given.
        """
        if not text.strip():
            raise ValueError("give the text, address or prefix to find")
        wanted = Wanted(text.strip())
        edges = self._edges.names
        unread = [name for name in edges if name not in self._edges]
        skipped: list[Unseen] = []
        if len(unread) > _MOST_SEARCHED and not all_edges:
            edges = [name for name in edges if name in self._edges]
            skipped = [
                Unseen(
                    f"{len(unread)} edges",
                    "not read, so not searched; all_edges=True reads and searches them",
                    "not_covered",
                )
            ]
        lists = search_lists(self._listing, self._groups, self._names, wanted)
        profiles = self._profiles.names
        gate = asyncio.Semaphore(_READ_AT_ONCE)

        async def look(reads: Reads, name: str) -> Found:
            async with gate:
                found = await reads.get(name)
            if isinstance(found, Unseen):
                return Found(unseen=(found,))
            where = reads.label(name)
            return search_sections(where, found.sections, wanted, lists.groups)

        looked = await asyncio.gather(
            *(look(self._profiles, name) for name in profiles),
            *(look(self._edges, name) for name in edges),
        )
        found = joined([lists, *looked])
        head = [self._head]
        if not found.items:
            read = [
                counted(sum(name in reads for name in names), reads.kind)
                for reads, names in ((self._profiles, profiles), (self._edges, edges))
            ]
            head.append(f"nothing found in {' and '.join(read)}")
        if wanted.network is not None:
            head.append("rules that match any address are not listed")
        return compose(
            head,
            found.items,
            unseen=[*skipped, *found.unseen, NEVER_SEARCHED],
            offset=offset,
            noun="matches",
            call=f"text={shown_name(wanted.text)}{' all_edges=True' * all_edges}",
        )

    async def outline(self, match: str | None = None, offset: int = 0) -> Answer:
        """The profiles and the edges on each; counts only for a large tenant.

        *match* lists the edges and profiles whose name holds it, in any case.
        """
        counts_only = match is None and len(self._listing.edges) > _MOST_LISTED
        head = [self._head]
        if counts_only:
            head.append(f"{len(self._listing.edges)} edges; give match to list some")
        items = outline_items(self._listing, match, counts_only=counts_only)
        if match is not None and not items:
            head.append(f"no edge or profile name holds {shown_name(match)}")
        call = "" if match is None else f"match={shown_name(match)}"
        return compose(head, items, offset=offset, call=call)


async def open_tenant(
    client: VcoClientProtocol,
    enterprise_id: int | None = None,
    *,
    clock: Callable[[], datetime] = _now,
) -> TenantView:
    """List what enterprise *enterprise_id* holds; None for the token's own.

    Nothing is configured from here: a client that can write is refused. Raises
    `ObserveError` if a list cannot be read.
    """
    if not client.read_only:
        raise ValueError("a view only reads; open the client with read_only=True")
    enterprise = await checked_read(
        "the enterprise",
        client.enterprise.get_enterprise.send(
            GetEnterprise(
                enterprise_id=MISSING if enterprise_id is None else enterprise_id
            )
        ),
    )
    own = enterprise.id_
    listing = await list_objects(client, own, edges_with=_EDGES_WITH)
    catalogue = await catalogue_of(client, own)
    names = Names.of(
        listing.snapshot(catalogue, profiles={}, edges={}, groups=listing.groups)
    )
    return TenantView(client, listing, enterprise.name, names, clock)
