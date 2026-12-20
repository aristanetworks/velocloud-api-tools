"""Operations for gateway_property."""

from __future__ import annotations

from typing import final

from pyvelo.client.attributes import (
    PROPERTY_CONFIGURATION_READ,
)
from pyvelo.client.endpoints import Group, ListCall
from pyvelo.client.schemas.gateway import (
    GetGatewayProperties,
    GetGatewayPropertiesResultItem,
)
from pyvelo.client.tags import SYSTEM


@final
class GatewayPropertyGroup(Group):
    """The gateway_property operations."""

    get_gateway_properties = ListCall(
        method="gatewayProperty/getGatewayProperties",
        request=GetGatewayProperties,
        attributes=PROPERTY_CONFIGURATION_READ,
        tags=frozenset({SYSTEM}),
        item=GetGatewayPropertiesResultItem,
    )
    """Read gateway property names, values and data types."""
