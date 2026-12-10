"""Edge and link identities for link insights, and caller filters in the VCO's form."""

from __future__ import annotations

import asyncio
import uuid
from typing import TYPE_CHECKING, Final

from pyvelo.client.filters.spec import Server
from pyvelo.core.base import ApiFilter, ApiFiltersAnd, ApiFiltersOr
from pyvelo.core.identity import EdgeId, EdgeLogicalId, LinkId, LinkInternalId
from pyvelo.resolvers.base import ResolutionError, ResolverContext
from pyvelo.resolvers.edge import EdgeResolver
from pyvelo.resolvers.link import LinkResolver

if TYPE_CHECKING:
    from collections.abc import Callable

    from pyvelo.client.filters.spec import FilterSpec
    from pyvelo.client.protocol import VcoClientProtocol
    from pyvelo.core.base import ApiFilters
    from pyvelo.core.identity import EdgeIdentity, LinkIdentity

ID_FILTER_FIELDS: Final = frozenset({"edgeId", "linkId"})
ID_FILTER_OPERATORS: Final = frozenset({"is", "isNot", "in", "notIn"})
LIST_OPERATORS: Final = {"is": "in", "isNot": "notIn"}
VCO_FIELDS: Final = {"edgeId": "edgeLogicalId", "linkId": "linkLogicalId"}


class ResolvedIds:
    """Loaded edge and link resolvers, answering by the IDs the VCO reports."""

    def __init__(self, edges: EdgeResolver, links: LinkResolver) -> None:
        """Answer from *edges* and *links*, both already loaded."""
        self._edges: EdgeResolver = edges
        self._links: LinkResolver = links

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


def _conditions(filters: ApiFilters) -> list[ApiFilter]:
    if isinstance(filters, ApiFilter):
        return [filters]
    if isinstance(filters, ApiFiltersAnd):
        return filters.and_
    return filters.or_


def needs_ids(filters: ApiFilters | None) -> bool:
    """Whether any condition of *filters* is on ``edgeId`` or ``linkId``."""
    if filters is None:
        return False
    return any(c.field in ID_FILTER_FIELDS for c in _conditions(filters))


def _whole(field: str, value: object) -> int:
    if isinstance(value, float) and value.is_integer():
        return int(value)
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    raise ValueError(f"filters: {field} {value} is not an integer ID")


def _vco_id(field: str, number: int, ids: ResolvedIds) -> str:
    if field == "edgeId":
        edge = ids.edge_by_id(number)
        if edge is None:
            raise ValueError(f"filters: no edge has id {number} in this enterprise")
        return str(edge.logical_id)
    link = ids.link_by_id(number)
    if link is None:
        raise ValueError(f"filters: no link has id {number} in this enterprise")
    return str(link.internal_id)


def _check_id(condition: ApiFilter) -> list[int] | int:
    field = condition.field
    if condition.operator not in ID_FILTER_OPERATORS:
        raise ValueError(
            "filters: edgeId and linkId take is, isNot, in or notIn, "
            f"not {condition.operator}"
        )
    value = condition.value
    if isinstance(value, list):
        return [_whole(field, v) for v in value]
    return _whole(field, value)


def _translate_ids(condition: ApiFilter, ids: ResolvedIds | None) -> ApiFilter:
    field = condition.field
    numbers = _check_id(condition)
    if ids is None:
        raise ValueError(
            f"filters: {field} needs the enterprise's edges and links loaded"
        )
    translated: str | list[str | float] = (
        [_vco_id(field, n, ids) for n in numbers]
        if isinstance(numbers, list)
        else _vco_id(field, numbers, ids)
    )
    return ApiFilter(
        field=VCO_FIELDS[field], operator=condition.operator, value=translated
    )


def _rewrite(condition: ApiFilter, ids: ResolvedIds | None) -> ApiFilter:
    if condition.field in ID_FILTER_FIELDS:
        condition = _translate_ids(condition, ids)
    return _list_operator(condition)


def _stand_in(condition: ApiFilter) -> ApiFilter:
    if condition.field in ID_FILTER_FIELDS:
        _ = _check_id(condition)
        condition = ApiFilter(
            field=VCO_FIELDS[condition.field],
            operator=condition.operator,
            value=condition.value,
        )
    return _list_operator(condition)


def _list_operator(condition: ApiFilter) -> ApiFilter:
    operator = condition.operator
    if isinstance(condition.value, list) and operator in LIST_OPERATORS:
        operator = LIST_OPERATORS[operator]
    return ApiFilter(field=condition.field, operator=operator, value=condition.value)


def _each(
    filters: ApiFilters | None, rewrite: Callable[[ApiFilter], ApiFilter]
) -> ApiFilters | None:
    match filters:
        case None:
            return None
        case ApiFilter():
            return rewrite(filters)
        case ApiFiltersAnd():
            return ApiFiltersAnd(and_=[rewrite(c) for c in filters.and_])
        case ApiFiltersOr():
            return ApiFiltersOr(or_=[rewrite(c) for c in filters.or_])


def checked_filters(filters: ApiFilters | None, spec: FilterSpec) -> ApiFilters | None:
    """*filters* under the VCO's field names, IDs not yet looked up; bad IDs refused."""
    checked = _each(filters, _stand_in)
    if checked is None:
        return None
    sent = {f.where.vco_name for f in spec.fields if isinstance(f.where, Server)}
    unsupported = sorted({c.field for c in _conditions(checked)} - sent)
    if unsupported:
        fields = ", ".join(unsupported)
        raise ValueError(f"unsupported Link Insights filter fields: {fields}")
    return checked


def vco_filters(
    filters: ApiFilters | None, ids: ResolvedIds | None
) -> ApiFilters | None:
    """*filters* with ID conditions as logical IDs and list values under ``in``."""
    return _each(filters, lambda c: _rewrite(c, ids))
