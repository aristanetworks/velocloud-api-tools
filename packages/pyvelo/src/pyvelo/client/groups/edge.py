"""Operations for edge."""

from typing import final

from pyvelo.client.attributes import OperationAttributes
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
        attributes=OperationAttributes(
            entity="edge",
            kind="inventory",
            effect="read",
            topics=frozenset({"platform"}),
            anchor="edge",
        ),
        method="edge/getEdge",
        request=GetEdge,
        result=GetEdgeResult,
        tags=frozenset({EDGE}),
    )
