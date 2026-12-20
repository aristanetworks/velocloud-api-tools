"""Operations for enterprise."""

from typing import final

from pydantic import MISSING

from pyvelo.client.attributes import OperationAttributes
from pyvelo.client.endpoints import (
    Counted,
    CountedRead,
    ExpandedRead,
    Group,
    PagedRead,
)
from pyvelo.client.enums.edge import GetEdgesWith
from pyvelo.client.filters.spec import FilterSpec
from pyvelo.client.operations._tagging import (
    CONFIG,
    EDGE,
    PM_HEALTH,
    PM_QOE,
    SECURITY,
)
from pyvelo.client.operations.enterprise import (
    edge_request,
)
from pyvelo.client.schemas.enterprise import (
    EDGE_LINK_FILTERS,
    EnterpriseEdgeLink,
    GetEnterpriseEdgeList,
    GetEnterpriseEdgeListItem,
    GetEnterpriseEdges,
    GetEnterpriseEdgesItem,
)
from pyvelo.core.base import ApiFilterTree, CountResult

_COUNT: Counted[CountResult] = Counted(answer=CountResult, total=lambda a: a.count)


def _with_links(request: GetEnterpriseEdges) -> GetEnterpriseEdges:
    with_ = [] if request.with_ is MISSING else request.with_
    if GetEdgesWith.LINKS in with_:
        return request
    return request.model_copy(update={"with_": [*with_, GetEdgesWith.LINKS]})


def _link_filters(_request: GetEnterpriseEdges) -> FilterSpec[ApiFilterTree]:
    return EDGE_LINK_FILTERS


@final
class EnterpriseGroup(Group):
    """The enterprise operations."""

    get_enterprise_edges = PagedRead(
        attributes=OperationAttributes(
            entity="edge",
            kind="inventory",
            effect="read",
            topics=frozenset({"platform"}),
        ),
        method="enterprise/getEnterpriseEdges",
        request=GetEnterpriseEdges,
        item=GetEnterpriseEdgesItem,
        prepare=edge_request,
        tags=frozenset({EDGE, PM_QOE, PM_HEALTH, CONFIG, SECURITY}),
    )

    get_enterprise_edge_links = ExpandedRead(
        attributes=OperationAttributes(
            entity="link",
            kind="inventory",
            effect="read",
            topics=frozenset({"overlay"}),
        ),
        method="enterprise/getEnterpriseEdges",
        request=GetEnterpriseEdges,
        row=GetEnterpriseEdgesItem,
        expand=EnterpriseEdgeLink.of_edge,
        adjust=_with_links,
        spec=_link_filters,
        prepare=edge_request,
        tags=frozenset({EDGE, PM_QOE, PM_HEALTH, CONFIG, SECURITY}),
    )
    """The WAN links of the enterprise's edges, one item per link with its edge."""

    get_enterprise_edge_list = CountedRead(
        attributes=OperationAttributes(
            entity="edge",
            kind="inventory",
            effect="read",
            topics=frozenset({"platform"}),
        ),
        method="enterprise/getEnterpriseEdgeList",
        request=GetEnterpriseEdgeList,
        item=GetEnterpriseEdgeListItem,
        count=_COUNT,
        tags=frozenset({EDGE, PM_QOE, PM_HEALTH, CONFIG, SECURITY}),
    )
