"""Operations for gateway."""

from __future__ import annotations

from typing import final

from pyvelo.client.attributes import OperationAttributes
from pyvelo.client.endpoints import Group, ListCall
from pyvelo.client.operations._tagging import CONFIG, EDGE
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
        attributes=OperationAttributes(
            entity="gateway",
            kind="inventory",
            effect="read",
            topics=frozenset({"platform"}),
        ),
        tags=frozenset({EDGE, CONFIG}),
        item=GetGatewayEdgeAssignmentsResultItem,
    )
    """Get all edge assignments for a specific VeloCloud gateway.

    Returns the list of edges that are assigned to the specified gateway, including
    their assignment type (primary, secondary, super). In the VeloCloud
    architecture, each edge is assigned to one or more gateways that provide cloud
    routing, traffic optimization, and Non-VeloCloud Site connectivity. This method
    shows which edges depend on a particular gateway. Useful for understanding
    gateway load, planning gateway maintenance windows, and assessing the impact of
    a gateway outage.

    Returns:
        Array of edge assignment objects with edge identity, enterprise, assignment
        type (primary/secondary/super), and segment information"""
