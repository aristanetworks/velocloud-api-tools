"""Operations for system_property."""

from __future__ import annotations

from typing import final

from pyvelo.client.attributes import OperationAttributes
from pyvelo.client.endpoints import Call, Group, ListCall
from pyvelo.client.operations._tagging import SYSTEM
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
        attributes=OperationAttributes(
            entity="property",
            kind="configuration",
            effect="read",
            topics=frozenset({"platform"}),
        ),
        tags=frozenset({SYSTEM}),
        item=SystemPropertyResult,
    )
    """Get all VCO system properties.

    Returns the complete set of system-level properties configured on the VeloCloud
    Orchestrator. System properties are global key-value settings that control VCO
    behavior, feature flags, default values, and operational parameters across all
    enterprises and partners. Examples include session timeout, maximum API request
    sizes, feature toggles, and default configuration values. Useful for
    understanding VCO-wide settings and troubleshooting system-level behavior.

    Returns:
        Array of system property objects, each with name, value, dataType,
        defaultValue, and description"""

    get_system_property = Call(
        method="systemProperty/getSystemProperty",
        request=GetSystemProperty,
        attributes=OperationAttributes(
            entity="property",
            kind="configuration",
            effect="read",
            topics=frozenset({"platform"}),
        ),
        tags=frozenset({SYSTEM}),
        result=SystemPropertyDetailResult,
    )
    """Get a specific VCO system property by name or ID.

    Retrieves a single system property identified by name or object ID. System
    properties are global VCO-level settings that control platform behavior, feature
    availability, and default configuration values. Each property has a name, value,
    data type, and default value. Useful for querying specific VCO settings without
    fetching the entire property list.

    Returns:
        System property object with name, value, dataType, defaultValue, and
        description"""
