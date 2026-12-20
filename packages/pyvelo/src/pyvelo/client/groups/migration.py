"""Operations for migration."""

from __future__ import annotations

from typing import final

from pyvelo.client.attributes import (
    GATEWAY_INVENTORY_READ,
    PLATFORM_MIGRATION_STATUS_READ,
)
from pyvelo.client.endpoints import Group, ListCall
from pyvelo.client.schemas.migration import (
    GetMigrationActions,
    GetMigrationGateways,
    MigrationActionResult,
    MigrationGatewayResult,
)


@final
class MigrationGroup(Group):
    """The migration operations."""

    get_migration_actions = ListCall(
        method="migration/getMigrationActions",
        request=GetMigrationActions,
        attributes=PLATFORM_MIGRATION_STATUS_READ,
        item=MigrationActionResult,
    )
    """List migration actions with their types, status and timing."""

    get_migration_gateways = ListCall(
        method="migration/getMigrationGateways",
        request=GetMigrationGateways,
        attributes=GATEWAY_INVENTORY_READ,
        item=MigrationGatewayResult,
    )
    """List gateways involved in migrating a non-SD-WAN destination."""
