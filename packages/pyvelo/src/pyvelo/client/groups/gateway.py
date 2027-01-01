"""Operations for gateway."""

from __future__ import annotations

from typing import final

from pyvelo.client.attributes import read
from pyvelo.client.endpoints import Group, ListCall
from pyvelo.client.schemas.gateway import (
    GetGatewayEdgeAssignments,
    GetGatewayEdgeAssignmentsResultItem,
)


@final
class GatewayGroup(Group):
    """The gateway operations."""

    get_gateway_edge_assignments = ListCall(
        ignores_enterprise=True,
        method="gateway/getGatewayEdgeAssignments",
        request=GetGatewayEdgeAssignments,
        attributes=read("inventory"),
        item=GetGatewayEdgeAssignmentsResultItem,
    )
    """List Edges assigned to a gateway with their identities and owning enterprises.

    The VCO ignores the request's enterprise, so an enterprise's client refuses it.
    """
