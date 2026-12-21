"""Operations for gateway_property."""

from __future__ import annotations

from typing import final

from pyvelo.client.attributes import read
from pyvelo.client.endpoints import Group, ListCall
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
        attributes=read("configuration"),
        item=GetGatewayPropertiesResultItem,
    )
    """Read gateway property names, values and data types."""
