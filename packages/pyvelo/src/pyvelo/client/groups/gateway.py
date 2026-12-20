"""Operations for gateway."""

from __future__ import annotations

from typing import final

from pyvelo.client.attributes import GATEWAY_INVENTORY_READ
from pyvelo.client.endpoints import Group, ListCall
from pyvelo.client.schemas.gateway import (
    GetGatewayEdgeAssignments,
    GetGatewayEdgeAssignmentsResultItem,
)


@final
class GatewayGroup(Group):
    """The gateway operations."""

    get_gateway_edge_assignments = ListCall(
        method="gateway/getGatewayEdgeAssignments",
        request=GetGatewayEdgeAssignments,
        attributes=GATEWAY_INVENTORY_READ,
        item=GetGatewayEdgeAssignmentsResultItem,
    )
    """List Edges assigned to a gateway with their identities and owning enterprises."""
