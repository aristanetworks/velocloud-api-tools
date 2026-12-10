"""LinkResolver — resolves link identifiers to LinkIdentity via VCO API."""

from contextlib import aclosing
from typing import override

from pydantic import MISSING

from pyvelo.client.enums.edge import EdgeField, GetEdgesWith, GetEdgeWith
from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.client.schemas.edge import GetEdge
from pyvelo.client.schemas.enterprise import GetEnterpriseEdges, GetEnterpriseEdgesItem
from pyvelo.core.identity import (
    IdentityKey,
    LinkId,
    LinkIdentity,
    LinkInternalId,
    LinkLogicalId,
    LinkName,
    LookupRefusedError,
    link_name,
)
from pyvelo.resolvers.base import BaseResolver, ResolverContext

ENTERPRISE_WIDE_REPEATS = (
    "Link logical IDs and names repeat across edges; load the resolver for one edge "
    "(ResolverContext.edge_id) to look a link up by them."
)

_ENTERPRISE_EDGE_FIELDS = (
    EdgeField.ID,
    EdgeField.NAME,
    EdgeField.LOGICAL_ID,
    EdgeField.ENTERPRISE_ID,
)


class LinkResolver(BaseResolver[LinkIdentity]):
    """Resolves a link identifier to a :class:`LinkIdentity`.

    Keys: :class:`LinkName`, :class:`LinkId`, :class:`LinkLogicalId` and
    :class:`LinkInternalId`. With ``ResolverContext.edge_id`` set, ``load()`` reads
    that edge's recent links and every key works. Without it, ``load()`` reads
    every link of the enterprise; only ``LinkId`` and ``LinkInternalId`` resolve,
    as logical IDs and names repeat across edges.
    """

    identity_type: type[LinkIdentity] = LinkIdentity

    def __init__(self, client: VcoClientProtocol) -> None:
        """An empty resolver that loads its tables through *client*."""
        super().__init__(client)
        self._enterprise_wide: bool = False

    @override
    def lookup(self, name: str) -> LinkIdentity:
        self._refuse_repeats()
        return super().lookup(name)

    @override
    def lookup_key(self, key: IdentityKey[LinkIdentity]) -> LinkIdentity:
        match key:
            case LinkName(value=name):
                return self.lookup(name)
            case LinkId(value=v):
                return self._by_key("id", v)
            case LinkLogicalId(value=v):
                self._refuse_repeats(str(v))
                return self._by_key("logical_id", v)
            case LinkInternalId(value=v):
                return self._by_key("internal_id", v)
            case _:
                raise TypeError(f"Unsupported key type: {type(key).__name__}")

    @override
    async def _load(self, context: ResolverContext) -> None:
        """Fetch the links of an edge, or of the enterprise, into the lookup tables."""
        if context.edge_id is None:
            await self._load_enterprise(context)
            return

        request = GetEdge(
            id_=context.edge_id,
            with_=[GetEdgeWith.RECENT_LINKS],
        )
        if context.enterprise_id is not None:
            request.enterprise_id = context.enterprise_id

        edge = await self._client.get_edge(request)

        self._clear()
        self._enterprise_wide = False

        recent_links = edge.recent_links
        if not recent_links or recent_links is MISSING:
            return
        for link in recent_links:
            logical_id = link.logical_id if link.logical_id is not MISSING else None
            name = link_name(
                None if link.display_name is MISSING else link.display_name,
                None if link.name is MISSING else link.name,
                logical_id,
            )
            if not name or link.id_ is None or link.id_ is MISSING:
                continue
            internal_id = link.internal_id if link.internal_id is not MISSING else None
            if logical_id is None or internal_id is None:
                continue
            identity = LinkIdentity(
                name=name,
                id=link.id_,
                logical_id=logical_id,
                internal_id=internal_id,
                edge_id=context.edge_id,
            )
            self._register(
                name,
                identity,
                id=link.id_,
                logical_id=logical_id,
                internal_id=internal_id,
            )

    async def _load_enterprise(self, context: ResolverContext) -> None:
        request = GetEnterpriseEdges(
            with_=[GetEdgesWith.LINKS],
            fields_needed=list(_ENTERPRISE_EDGE_FIELDS),
            limit=GetEnterpriseEdges.page_size_for(None),
        )
        if context.enterprise_id is not None:
            request.enterprise_id = context.enterprise_id

        pages = self._client.portal_paginated(
            "enterprise/getEnterpriseEdges", request, GetEnterpriseEdgesItem
        )
        edges: list[GetEnterpriseEdgesItem] = []
        async with aclosing(pages):
            async for page in pages:
                edges.extend(page)

        self._clear()
        self._enterprise_wide = True
        for edge in edges:
            self._register_edge_links(edge)

    def _register_edge_links(self, edge: GetEnterpriseEdgesItem) -> None:
        if edge.id_ is None or edge.id_ is MISSING:
            return
        links = edge.links
        if links is None or links is MISSING:
            return
        for link in links:
            if link.id_ is None or link.id_ is MISSING:
                continue
            if link.internal_id is None or link.internal_id is MISSING:
                continue
            logical_id = link.logical_id if isinstance(link.logical_id, str) else ""
            name = link_name(
                None if link.display_name is MISSING else link.display_name,
                None if link.name is MISSING else link.name,
                logical_id,
            ) or str(link.id_)
            identity = LinkIdentity(
                name=name,
                id=link.id_,
                logical_id=logical_id,
                internal_id=link.internal_id,
                edge_id=edge.id_,
            )
            self._register(name, identity, id=link.id_, internal_id=link.internal_id)

    def _refuse_repeats(self, name: str = "") -> None:
        if self._enterprise_wide and self.loaded:
            raise LookupRefusedError(
                name=name,
                identity_type=self.identity_type,
                candidates=[],
                message=ENTERPRISE_WIDE_REPEATS,
            )
