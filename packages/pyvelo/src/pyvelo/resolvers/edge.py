"""EdgeResolver — resolves edge names to EdgeIdentity via VCO API."""

from collections.abc import Iterable
from typing import override
from uuid import UUID

from pydantic import MISSING

from pyvelo.client.enums.edge import EdgeField
from pyvelo.client.schemas.edge_filter_spec import EVERY_EDGE_STATE
from pyvelo.client.schemas.enterprise import GetEnterpriseEdges
from pyvelo.core.enums import ModelNumber
from pyvelo.core.identity import (
    DeviceFamily,
    EdgeId,
    EdgeIdentity,
    EdgeLogicalId,
    EdgeName,
    IdentityKey,
)
from pyvelo.core.json import Json
from pyvelo.resolvers._listing import entries
from pyvelo.resolvers.base import BaseResolver, ResolverContext
from pyvelo.wire.families import FAMILIES, family_of

_KEPT_FIELDS = (
    EdgeField.ID,
    EdgeField.NAME,
    EdgeField.LOGICAL_ID,
    EdgeField.MODEL_NUMBER,
)


class EdgeResolver(BaseResolver[EdgeIdentity]):
    """Resolves an edge identifier to an :class:`EdgeIdentity`.

    Accepts:
        - :class:`EdgeName`: human-readable edge name (exact or case-insensitive).
        - :class:`EdgeId`: numeric VCO edge ID.
        - :class:`EdgeLogicalId`: UUID logical ID.

    Loads the full edge list via ``enterprise/getEnterpriseEdges`` when
    ``load()`` is called, scoped to the enterprise from ResolverContext.
    """

    identity_type: type[EdgeIdentity] = EdgeIdentity

    @override
    def lookup_key(self, key: IdentityKey[EdgeIdentity]) -> EdgeIdentity:
        match key:
            case EdgeName(value=name):
                return self.lookup(name)
            case EdgeId(value=v):
                return self._by_key("id", v)
            case EdgeLogicalId(value=v):
                return self._by_key("logical_id", v)
            case _:
                raise TypeError(f"Unsupported key type: {type(key).__name__}")

    @override
    async def _load(self, context: ResolverContext) -> None:
        """Fetch all edges for the enterprise and populate lookup tables."""
        request = GetEnterpriseEdges(
            fields_needed=list(_KEPT_FIELDS),
        )
        if context.enterprise_id is not None:
            request.enterprise_id = context.enterprise_id

        edges = await self._client.get_enterprise_edges(
            request, filters=EVERY_EDGE_STATE
        )

        self._clear()

        for edge in edges:
            name = edge.name
            if name is None or name is MISSING:
                continue
            edge_id = edge.id_
            logical_id = edge.logical_id
            if (
                edge_id is None
                or edge_id is MISSING
                or logical_id is None
                or logical_id is MISSING
            ):
                continue
            raw_model = getattr(edge, "model_number", None)
            model_number = raw_model if raw_model is not MISSING else None

            self._add(name, edge_id, logical_id, model_number)

    def seed(self, rows: Iterable[Json]) -> None:
        """Register edge listing rows without another read."""
        self._clear()
        for entry in entries(rows):
            model = entry.row.get("modelNumber")
            if model is not None and not isinstance(model, str):
                raise ValueError("Invalid model number")
            self._add(
                entry.name,
                entry.number,
                entry.logical_id(),
                model,
            )
        self._mark_loaded()

    def _add(
        self,
        name: str,
        edge_id: int,
        logical_id: UUID,
        model_number: str | None,
    ) -> None:
        key = family_of(model_number) if model_number else None
        family = DeviceFamily(key) if key is not None and key in FAMILIES else None
        model = ModelNumber(model_number) if model_number in ModelNumber else None
        identity = EdgeIdentity(name, edge_id, logical_id, model, family)
        self._register(name, identity, id=edge_id, logical_id=logical_id)
