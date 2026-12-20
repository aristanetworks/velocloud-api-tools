"""Operations for migration."""

from __future__ import annotations

from typing import final

from pyvelo.client.attributes import OperationAttributes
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
        attributes=OperationAttributes(
            entity="migration",
            kind="status",
            effect="read",
            topics=frozenset({"platform"}),
        ),
        item=MigrationActionResult,
    )
    """Get migration actions from migration entity records for an enterprise.

    Returns pending and completed migration actions filtered by enterprise ID.
    Migration actions track operations such as EDGE_REBALANCE (redistributing edges
    across gateways), ENTERPRISE_REBALANCE (rebalancing an enterprise's gateway
    assignments), and DATACENTER_SWITCH_GATEWAY (switching an enterprise's
    datacenter gateway). These actions are generated during gateway maintenance,
    capacity planning, or infrastructure changes. Useful for monitoring migration
    progress and understanding pending infrastructure changes.

    Returns:
        Array of migration action records with action type, status, affected
        entities, and timestamps"""

    get_migration_gateways = ListCall(
        method="migration/getMigrationGateways",
        request=GetMigrationGateways,
        attributes=OperationAttributes(
            entity="gateway",
            kind="inventory",
            effect="read",
            topics=frozenset({"platform"}),
        ),
        item=MigrationGatewayResult,
    )
    """Get NSD migration gateways for an enterprise.

    Returns the list of gateways involved in Non-SD-WAN Destination (NSD) migration
    for the specified enterprise. NSD migrations occur when traffic routing through
    gateways to third-party services needs to be moved from one gateway to another,
    typically during gateway maintenance or capacity rebalancing. Useful for
    identifying which gateways are participating in NSD service migrations and
    tracking migration readiness.

    Returns:
        Array of gateway objects involved in NSD migration with gateway identity and
        migration status"""
