"""Operations for gateway_property."""

from __future__ import annotations

from typing import final

from pyvelo.client.attributes import OperationAttributes
from pyvelo.client.endpoints import Group, ListCall
from pyvelo.client.operations._tagging import SYSTEM
from pyvelo.client.schemas.gateway import (
    GetGatewayProperties,
    GetGatewayPropertiesResultItem,
)


@final
class GatewayPropertyGroup(Group):
    """The gateway_property operations."""

    get_gateway_properties = ListCall(
        method="gatewayProperty/getGatewayProperties",
        request=GetGatewayProperties,
        attributes=OperationAttributes(
            entity="property",
            kind="configuration",
            effect="read",
            topics=frozenset({"platform"}),
        ),
        tags=frozenset({SYSTEM}),
        item=GetGatewayPropertiesResultItem,
    )
    """Get all properties for a specific VeloCloud gateway.

    Returns the set of key-value properties configured for the specified gateway.
    Gateway properties store operational settings, feature flags, and configuration
    metadata for the gateway node. Properties can be queried by gatewayId, name, or
    value. Useful for inspecting gateway-specific settings and understanding
    operational parameters.

    Returns:
        Array of gateway property objects with name, value, dataType, and metadata"""
