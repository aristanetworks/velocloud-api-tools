"""Operations for system_property."""

from __future__ import annotations

from typing import final

from pyvelo.client.attributes import read
from pyvelo.client.endpoints import Call, Group, ListCall
from pyvelo.client.schemas.system import (
    GetSystemProperties,
    GetSystemProperty,
    SystemPropertyDetailResult,
    SystemPropertyResult,
)


@final
class SystemPropertyGroup(Group):
    """The system_property operations."""

    get_system_properties = ListCall(
        method="systemProperty/getSystemProperties",
        request=GetSystemProperties,
        attributes=read("configuration"),
        item=SystemPropertyResult,
    )
    """List global VCO properties with their names, types, values and defaults."""

    get_system_property = Call(
        method="systemProperty/getSystemProperty",
        request=GetSystemProperty,
        attributes=read("configuration"),
        result=SystemPropertyDetailResult,
    )
    """Read one global VCO property with its type, current value and default."""
