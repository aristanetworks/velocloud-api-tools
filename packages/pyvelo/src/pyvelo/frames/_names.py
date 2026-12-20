"""Names for the IDs frames carry, from pyvelo's resolvers.

Name lookups, each loaded once per reader, and again after
``FrameReader.refresh_names``:

- edges_links: the enterprise's edges and links.
- apps: the application catalog.
- segments: the enterprise's network segments.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Literal

from anyio import Lock, gather

from pyvelo._concurrency import unwrap_single_task_error
from pyvelo.core.identity import (
    ApplicationId,
    EdgeId,
    EdgeLogicalId,
    LinkId,
    LinkInternalId,
    SegmentId,
    SegmentLogicalId,
)
from pyvelo.frames.id_columns import SEGMENT_ID, SEGMENT_NAME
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

type NameLookup = Literal["edges_links", "apps", "segments"]


def segment_cells(
    segment: SegmentIdentity | None, segment_id: int | None = None
) -> dict[str, object]:
    """*segment*'s ID and name cells; unresolved, *segment_id* and a null name."""
    if segment is None:
        return {SEGMENT_ID.name: segment_id, SEGMENT_NAME.name: None}
    return {SEGMENT_ID.name: segment.segment_id, SEGMENT_NAME.name: segment.name}


def edge_by_logical_id(
    registry: ResolverRegistry, logical_id: str
) -> EdgeIdentity | None:
    """The edge with *logical_id*, else ``None`` (also for text that is no UUID)."""
    key = _uuid(logical_id)
    return None if key is None else registry.find(EdgeLogicalId(key))


def link_by_internal_id(
    registry: ResolverRegistry, internal_id: str
) -> LinkIdentity | None:
    """The link with *internal_id*, else ``None`` (also for text that is no UUID)."""
    key = _uuid(internal_id)
    return None if key is None else registry.find(LinkInternalId(key))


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


async def load_ids(
    client: VcoClientProtocol, enterprise_id: int | None
) -> ResolverRegistry:
    """A registry with the enterprise's edges and every link loaded, together."""
    registry = ResolverRegistry()
    context = ResolverContext(enterprise_id=enterprise_id)
    edges = EdgeResolver(client)
    links = LinkResolver(client)
    registry.register(edges)
    registry.register(links)
    _ = await unwrap_single_task_error(gather(edges.load(context), links.load(context)))
    return registry


class Lazy[T]:
    """A value loaded on the first ``get`` and kept until ``reset``.

    A failed load is tried again on the next ``get``.
    """

    def __init__(self, load: Callable[[], Awaitable[T]]) -> None:
        """Load the value with *load* when it is first asked for."""
        self._load: Callable[[], Awaitable[T]] = load
        self._lock: Lock = Lock(fast_acquire=True)
        self._value: tuple[T] | None = None

    async def get(self) -> T:
        """The value, loaded under a lock by the first caller."""
        if self._value is not None:
            return self._value[0]
        async with self._lock:
            if self._value is None:
                self._value = (await self._load(),)
            return self._value[0]

    def reset(self) -> None:
        """Drop the loaded value; the next ``get`` loads it again."""
        self._value = None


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

    ids: ResolverRegistry | None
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

    def segment_by_logical_id(self, logical_id: uuid.UUID) -> SegmentIdentity | None:
        """The segment with *logical_id*, else None."""
        if self.segments is None:
            return None
        try:
            return self.segments.lookup_key(SegmentLogicalId(logical_id))
        except ResolutionError:
            self._warn(
                f"segment logical ID {logical_id} not found; segment_id left null"
            )
            return None

    def edge(self, logical_id: str) -> EdgeIdentity | None:
        """The edge with *logical_id*, else None."""
        if self.ids is None:
            return None
        return self._found(
            edge_by_logical_id(self.ids, logical_id), edge_missing(logical_id)
        )

    def link(self, internal_id: str) -> LinkIdentity | None:
        """The link with *internal_id*, else None."""
        if self.ids is None:
            return None
        return self._found(
            link_by_internal_id(self.ids, internal_id), link_missing(internal_id)
        )

    def edge_by_id(self, edge_id: int) -> EdgeIdentity | None:
        """The edge with the numeric *edge_id*, else None."""
        if self.ids is None:
            return None
        return self._found(self.ids.find(EdgeId(edge_id)), edge_id_missing(edge_id))

    def link_by_id(self, link_id: int) -> LinkIdentity | None:
        """The link with the numeric *link_id*, else None."""
        if self.ids is None:
            return None
        return self._found(self.ids.find(LinkId(link_id)), link_id_missing(link_id))
