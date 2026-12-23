"""A tenant opened for reading: its lists, and each edge or profile once asked for."""

import dataclasses
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Final

from pydantic import MISSING

from pyvelo.client.enums.edge import GetEnterpriseEdgeListWith
from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.client.schemas.enterprise import GetEnterprise
from pyvelo.core.json import Json
from pyvelo.manage.bindings.base import Names
from pyvelo.manage.observe import (
    Listing,
    ObserveError,
    catalogue_of,
    checked_read,
    list_objects,
    read_edge,
    read_profile,
)
from pyvelo.manage.snapshot import EdgeWire, ProfileWire, vco_name
from pyvelo.view.answer import Answer, Unseen, compose, shown_name
from pyvelo.view.masking import masked_modules
from pyvelo.view.outline import outline_items

_EDGES_WITH: Final = (
    GetEnterpriseEdgeListWith.LICENSES,
    GetEnterpriseEdgeListWith.CONFIGURATION,
)
_MOST_LISTED: Final = 30


def _now() -> datetime:
    return datetime.now(UTC)


def _masked(wire: ProfileWire) -> ProfileWire:
    return dataclasses.replace(wire, modules=masked_modules(wire.modules))


def _masked_edge(wire: EdgeWire) -> EdgeWire:
    return dataclasses.replace(
        wire,
        modules=masked_modules(wire.modules),
        profile=None if wire.profile is None else _masked(wire.profile),
    )


@dataclass(frozen=True)
class _Kept[W]:
    """A configuration read, with its secrets hidden, and when it was read."""

    wire: W
    read_at: datetime


@dataclass
class TenantView:
    """What a tenant is configured to do, read when first asked for and then kept."""

    client: VcoClientProtocol
    listing: Listing
    tenant: str
    names: Names
    listed_at: datetime
    clock: Callable[[], datetime]
    _edges: dict[str, _Kept[EdgeWire]] = field(
        default_factory=dict[str, _Kept[EdgeWire]]
    )
    _profiles: dict[str, _Kept[ProfileWire]] = field(
        default_factory=dict[str, _Kept[ProfileWire]]
    )

    def _source(self, read_at: datetime) -> str:
        return f"release {self.listing.release}  read {read_at:%H:%M:%S} UTC"

    async def _kept[W](  # noqa: PLR0913, PLR0917 (one read and where it is kept)
        self,
        kind: str,
        name: str,
        rows: Sequence[Mapping[str, Json]],
        kept: dict[str, _Kept[W]],
        read: Callable[[Mapping[str, Json]], Awaitable[W]],
        masked: Callable[[W], W],
    ) -> _Kept[W] | Unseen:
        if name in kept:
            return kept[name]
        where = f"{kind} {shown_name(name)}"
        found = [row for row in rows if vco_name(row) == name]
        if len(found) != 1:
            return Unseen(where, f"{len(found)} are listed with this name", "failed")
        try:
            wire = await read(found[0])
        except ObserveError as error:
            return Unseen(where, str(error), "failed")
        kept[name] = _Kept(masked(wire), self.clock())
        return kept[name]

    async def _edge(self, name: str) -> _Kept[EdgeWire] | Unseen:
        return await self._kept(
            "edge",
            name,
            self.listing.edges,
            self._edges,
            lambda row: read_edge(self.client, row, self.listing.enterprise_id, {}),
            _masked_edge,
        )

    async def _profile(self, name: str) -> _Kept[ProfileWire] | Unseen:
        return await self._kept(
            "profile",
            name,
            self.listing.profiles,
            self._profiles,
            lambda row: read_profile(self.client, row, self.listing.enterprise_id),
            _masked,
        )

    async def edge_wire(self, name: str) -> EdgeWire | Unseen:
        """The edge *name* and its profile as stored, secrets hidden, or why not."""
        found = await self._edge(name)
        return found if isinstance(found, Unseen) else found.wire

    async def profile_wire(self, name: str) -> ProfileWire | Unseen:
        """The profile *name* as stored, secrets hidden, or why not."""
        found = await self._profile(name)
        return found if isinstance(found, Unseen) else found.wire

    async def outline(self, match: str | None = None, offset: int = 0) -> Answer:
        """The profiles and the edges on each; counts only for a large tenant.

        *match* lists the edges and profiles whose name holds it, in any case.
        """
        counts_only = match is None and len(self.listing.edges) > _MOST_LISTED
        head = [f"tenant {shown_name(self.tenant)}  {self._source(self.listed_at)}"]
        if counts_only:
            head.append(f"{len(self.listing.edges)} edges; give match to list some")
        items = outline_items(self.listing, match, counts_only=counts_only)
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
    return TenantView(client, listing, enterprise.name, names, clock(), clock)
