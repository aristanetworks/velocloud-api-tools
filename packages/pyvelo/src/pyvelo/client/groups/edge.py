"""Operations for edge."""

from typing import final

from pyvelo.client.endpoints import (
    Call,
    Group,
)
from pyvelo.client.operations._tagging import (
    EDGE,
)
from pyvelo.client.schemas.edge import GetEdge, GetEdgeResult


@final
class EdgeGroup(Group):
    """The edge operations."""

    get_edge = Call(
        method="edge/getEdge",
        request=GetEdge,
        result=GetEdgeResult,
        tags=frozenset({EDGE}),
    )
