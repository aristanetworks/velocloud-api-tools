"""SegmentResolver — resolves segment names to SegmentIdentity via VCO API."""

from collections.abc import Iterable
from typing import ClassVar, override

from pyvelo.client.enums.enterprise import NetworkSegmentType
from pyvelo.client.schemas.enterprise import GetEnterpriseNetworkSegments
from pyvelo.core.identity import (
    IdentityKey,
    SegmentId,
    SegmentIdentity,
    SegmentLogicalId,
    SegmentName,
    SegmentObjectId,
)
from pyvelo.core.json import Json, dig, whole
from pyvelo.resolvers._listing import entries
from pyvelo.resolvers.base import BaseResolver, ResolverContext


class SegmentResolver(BaseResolver[SegmentIdentity]):
    """Resolves a segment identifier to a :class:`SegmentIdentity`.

    Accepts:
        - :class:`SegmentName`: human-readable segment name.
        - :class:`SegmentId`: numeric segment ID (the segment_id field).
        - :class:`SegmentObjectId`: numeric VCO object ID (the id_ field).
        - :class:`SegmentLogicalId`: UUID logical ID.

    Loads the full segment list via ``enterprise/getEnterpriseNetworkSegments``
    when ``load()`` is called, scoped to the enterprise from ResolverContext.
    """

    identity_type: type[SegmentIdentity] = SegmentIdentity
    ambiguity_key: ClassVar[str] = "segment_id"

    @override
    def lookup_key(self, key: IdentityKey[SegmentIdentity]) -> SegmentIdentity:
        match key:
            case SegmentName(value=name):
                return self.lookup(name)
            case SegmentId(value=v):
                return self._by_key("segment_id", v)
            case SegmentObjectId(value=v):
                return self._by_key("object_id", v)
            case SegmentLogicalId(value=v):
                return self._by_key("logical_id", v)
            case _:
                raise TypeError(f"Unsupported key type: {type(key).__name__}")

    @override
    async def _load(self, context: ResolverContext) -> None:
        """Fetch all segments for the enterprise and populate lookup tables."""
        request = GetEnterpriseNetworkSegments()
        if context.enterprise_id is not None:
            request.enterprise_id = context.enterprise_id

        segments = await self._client.get_enterprise_network_segments(request)

        self._clear()

        for seg in segments:
            self._add(
                SegmentIdentity(
                    seg.name,
                    seg.data.segment_id,
                    seg.id_,
                    seg.logical_id,
                    NetworkSegmentType(seg.type_),
                )
            )

    def seed(self, rows: Iterable[Json]) -> None:
        """Register both the segment number and the object ID."""
        self._clear()
        for entry in entries(rows):
            number = whole(dig(entry.row, "data", "segmentId"))
            kind = entry.row.get("type")
            if (
                number is None
                or number < 0
                or self.by_field("segment_id", number) is not None
                or not isinstance(kind, str)
            ):
                raise ValueError("Invalid or duplicate segment")
            self._add(
                SegmentIdentity(
                    entry.name,
                    number,
                    entry.number,
                    entry.logical_id(),
                    NetworkSegmentType(kind),
                )
            )
        self._mark_loaded()

    def _add(self, identity: SegmentIdentity) -> None:
        self._register(
            identity.name,
            identity,
            segment_id=identity.segment_id,
            object_id=identity.object_id,
            logical_id=identity.logical_id,
        )
