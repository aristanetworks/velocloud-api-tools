"""Operations for migration."""

from __future__ import annotations

from typing import final

from pyvelo.client.attributes import read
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
        attributes=read("status"),
        item=MigrationActionResult,
    )
    """List migration actions with their types, status and timing."""

    get_migration_gateways = ListCall(
        ignores_enterprise=True,
        method="migration/getMigrationGateways",
        request=GetMigrationGateways,
        attributes=read("inventory"),
        item=MigrationGatewayResult,
    )
    """List gateways involved in migrating a non-SD-WAN destination.

    An enterprise's client refuses it.
    """
