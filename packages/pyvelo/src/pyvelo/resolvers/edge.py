"""EdgeResolver — resolves edge names to EdgeIdentity via VCO API."""

from typing import override

from pydantic import MISSING

from pyvelo.client.enums.edge import EdgeField
from pyvelo.client.models.configuration.device_settings.families import family_of
from pyvelo.client.schemas.edge_filter_spec import EVERY_EDGE_STATE
from pyvelo.client.schemas.enterprise import GetEnterpriseEdges
from pyvelo.core.identity import (
    DeviceFamily,
    EdgeId,
    EdgeIdentity,
    EdgeLogicalId,
    EdgeName,
    IdentityKey,
)
from pyvelo.resolvers.base import BaseResolver, ResolverContext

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

            device_family = (
                DeviceFamily(family_of(model_number))
                if model_number is not None
                else None
            )
            identity = EdgeIdentity(
                name=name,
                id=edge_id,
                logical_id=logical_id,
                model_number=model_number,
                device_family=device_family,
            )
            self._register(name, identity, id=edge_id, logical_id=logical_id)
