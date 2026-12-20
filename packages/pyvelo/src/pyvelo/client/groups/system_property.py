"""Operations for system_property."""

from __future__ import annotations

from typing import final

from pyvelo.client.attributes import (
    PROPERTY_CONFIGURATION_READ,
)
from pyvelo.client.endpoints import Call, Group, ListCall
from pyvelo.client.schemas.system import (
    GetSystemProperties,
    GetSystemProperty,
    SystemPropertyDetailResult,
    SystemPropertyResult,
)
from pyvelo.client.tags import SYSTEM


@final
class SystemPropertyGroup(Group):
    """The system_property operations."""

    get_system_properties = ListCall(
        method="systemProperty/getSystemProperties",
        request=GetSystemProperties,
        attributes=PROPERTY_CONFIGURATION_READ,
        tags=frozenset({SYSTEM}),
        item=SystemPropertyResult,
    )
    """List global VCO properties with their names, types, values and defaults."""

    get_system_property = Call(
        method="systemProperty/getSystemProperty",
        request=GetSystemProperty,
        attributes=PROPERTY_CONFIGURATION_READ,
        tags=frozenset({SYSTEM}),
        result=SystemPropertyDetailResult,
    )
    """Read one global VCO property with its type, current value and default."""
