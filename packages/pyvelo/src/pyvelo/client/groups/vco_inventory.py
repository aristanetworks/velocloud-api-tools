"""Operations for vco_inventory."""

from __future__ import annotations

from typing import final

from pyvelo.client.attributes import OperationAttributes
from pyvelo.client.endpoints import Call, Group
from pyvelo.client.operations._tagging import SYSTEM
from pyvelo.client.schemas.vco_inventory import (
    GetPendingInventory,
    PendingInventoryResult,
)


@final
class VcoInventoryGroup(Group):
    """The vco_inventory operations."""

    get_pending_inventory = Call(
        method="vcoInventory/getPendingInventory",
        request=GetPendingInventory,
        attributes=OperationAttributes(
            entity="edge",
            kind="inventory",
            effect="action",
            topics=frozenset({"platform"}),
        ),
        tags=frozenset({SYSTEM}),
        result=PendingInventoryResult,
    )
    """Get pending edge inventory from Maestro awaiting assignment.

    Returns edge appliances that have been registered in the Maestro inventory
    system but have not yet been assigned to a partner or enterprise. These are new
    or unprovisioned edge devices that are available for deployment. The inventory
    is retrieved using Partner or Enterprise ID and stored in the VCO database with
    a "new" state. Useful for viewing available hardware inventory, planning new
    edge deployments, and managing the provisioning pipeline for new edge
    appliances.

    Returns:
        Array of pending inventory items with edge model, serial number, activation
        key, and registration status"""
