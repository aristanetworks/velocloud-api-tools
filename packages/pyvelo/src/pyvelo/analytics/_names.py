"""Names for the IDs analytics results carry, from pyvelo's resolvers."""

from __future__ import annotations

import asyncio
import uuid
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from pyvelo.core.identity import (
    ApplicationId,
    EdgeId,
    EdgeLogicalId,
    LinkId,
    LinkInternalId,
    SegmentId,
)
from pyvelo.resolvers.application import ApplicationResolver
from pyvelo.resolvers.base import ResolutionError, ResolverContext, ResolverRegistry
from pyvelo.resolvers.edge import EdgeResolver
from pyvelo.resolvers.link import LinkResolver
from pyvelo.resolvers.segment import SegmentResolver

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable

    from pyvelo.client.protocol import VcoClientProtocol
    from pyvelo.core.identity import (
        ApplicationIdentity,
        EdgeIdentity,
        LinkIdentity,
        SegmentIdentity,
    )


class ResolvedIds:
    """Loaded edge and link resolvers, answering by the IDs the VCO reports."""

    def __init__(self, edges: EdgeResolver, links: LinkResolver) -> None:
        """Answer from *edges* and *links*, both already loaded."""
        self._edges: EdgeResolver = edges
        self._links: LinkResolver = links
        self.registry: ResolverRegistry = ResolverRegistry()
        self.registry.register(edges)
        self.registry.register(links)

    def edge(self, logical_id: str) -> EdgeIdentity | None:
        """The edge with *logical_id*, else ``None``."""
        key = _uuid(logical_id)
        if key is None:
            return None
        try:
            return self._edges.lookup_key(EdgeLogicalId(key))
        except ResolutionError:
            return None

    def link(self, internal_id: str) -> LinkIdentity | None:
        """The link with *internal_id*, else ``None``."""
        key = _uuid(internal_id)
        if key is None:
            return None
        try:
            return self._links.lookup_key(LinkInternalId(key))
        except ResolutionError:
            return None

    def edge_by_id(self, edge_id: int) -> EdgeIdentity | None:
        """The edge with the numeric *edge_id*, else ``None``."""
        try:
            return self._edges.lookup_key(EdgeId(edge_id))
        except ResolutionError:
            return None

    def link_by_id(self, link_id: int) -> LinkIdentity | None:
        """The link with the numeric *link_id*, else ``None``."""
        try:
            return self._links.lookup_key(LinkId(link_id))
        except ResolutionError:
            return None


def edge_missing(logical_id: str) -> str:
    """The warning for an edge logical ID that no edge has."""
    return f"edge logical ID {logical_id} not found; edge_id left null"


def link_missing(internal_id: str) -> str:
    """The warning for a link internal ID that no link has."""
    return f"link internal ID {internal_id} not found; link_id left null"


def edge_id_missing(edge_id: int) -> str:
    """The warning for a numeric edge ID that no edge has."""
    return f"edge {edge_id} not found"


def link_id_missing(link_id: int) -> str:
    """The warning for a numeric link ID that no link has."""
    return f"link {link_id} not found"


def _uuid(text: str) -> uuid.UUID | None:
    try:
        return uuid.UUID(text)
    except ValueError:
        return None


async def load_ids(client: VcoClientProtocol, enterprise_id: int | None) -> ResolvedIds:
    """Load the edges and every link of the enterprise, together."""
    edges = EdgeResolver(client)
    links = LinkResolver(client)
    context = ResolverContext(enterprise_id=enterprise_id)
    _ = await asyncio.gather(edges.load(context), links.load(context))
    return ResolvedIds(edges, links)


class Lazy[T]:
    """A value loaded on the first ``get``, once; a failed load is tried again."""

    def __init__(self, load: Callable[[], Awaitable[T]]) -> None:
        """Load the value with *load* when it is first asked for."""
        self._load: Callable[[], Awaitable[T]] = load
        self._lock: asyncio.Lock = asyncio.Lock()
        self._value: tuple[T] | None = None

    async def get(self) -> T:
        """The value, loaded under a lock by the first caller."""
        if self._value is not None:
            return self._value[0]
        async with self._lock:
            if self._value is None:
                self._value = (await self._load(),)
            return self._value[0]


async def wanted[T](lazy: Lazy[T], *, want: bool) -> T | None:
    """The value of *lazy* when *want*, else None without loading it."""
    return await lazy.get() if want else None


async def load_applications(
    client: VcoClientProtocol, enterprise_id: int | None
) -> ApplicationResolver:
    """The enterprise's application catalog, loaded."""
    resolver = ApplicationResolver(client)
    await resolver.load(ResolverContext(enterprise_id=enterprise_id))
    return resolver


async def load_segments(
    client: VcoClientProtocol, enterprise_id: int | None
) -> SegmentResolver:
    """The enterprise's network segments, loaded."""
    resolver = SegmentResolver(client)
    await resolver.load(ResolverContext(enterprise_id=enterprise_id))
    return resolver


@dataclass(frozen=True)
class Names:
    """Loaded resolvers answering by the IDs the VCO reports, collecting warnings."""

    ids: ResolvedIds | None
    apps: ApplicationResolver | None
    segments: SegmentResolver | None
    warnings: list[str] = field(default_factory=list)

    def _warn(self, text: str) -> None:
        if text not in self.warnings:
            self.warnings.append(text)

    def _found[T](self, found: T | None, warning: str) -> T | None:
        if found is None:
            self._warn(warning)
        return found

    def app(self, app_id: int) -> ApplicationIdentity | None:
        """The application with *app_id*, else None."""
        if self.apps is None:
            return None
        try:
            return self.apps.lookup_key(ApplicationId(app_id))
        except ResolutionError:
            self._warn(f"app {app_id} not in the application catalog")
            return None

    def category(self, category_id: int) -> str | None:
        """The name of application class *category_id*, else None."""
        if self.apps is None:
            return None
        name = self.apps.category_name(category_id)
        if name is None:
            self._warn(f"category {category_id} not in the application catalog")
        return name

    def segment(self, segment_number: int) -> SegmentIdentity | None:
        """The segment numbered *segment_number* (``data.segmentId``), else None."""
        if self.segments is None:
            return None
        try:
            return self.segments.lookup_key(SegmentId(segment_number))
        except ResolutionError:
            self._warn(f"segment {segment_number} not found")
            return None

    def edge(self, logical_id: str) -> EdgeIdentity | None:
        """The edge with *logical_id*, else None."""
        if self.ids is None:
            return None
        return self._found(self.ids.edge(logical_id), edge_missing(logical_id))

    def link(self, internal_id: str) -> LinkIdentity | None:
        """The link with *internal_id*, else None."""
        if self.ids is None:
            return None
        return self._found(self.ids.link(internal_id), link_missing(internal_id))

    def edge_by_id(self, edge_id: int) -> EdgeIdentity | None:
        """The edge with the numeric *edge_id*, else None."""
        if self.ids is None:
            return None
        return self._found(self.ids.edge_by_id(edge_id), edge_id_missing(edge_id))

    def link_by_id(self, link_id: int) -> LinkIdentity | None:
        """The link with the numeric *link_id*, else None."""
        if self.ids is None:
            return None
        return self._found(self.ids.link_by_id(link_id), link_id_missing(link_id))
