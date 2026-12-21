"""Operations for vco_inventory."""

from __future__ import annotations

from typing import final

from pyvelo.client.attributes import OperationAttributes
from pyvelo.client.endpoints import Call, Group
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
        attributes=OperationAttributes(kind="inventory", effect="action"),
        result=PendingInventoryResult,
    )
    """Retrieve pending Maestro inventory for a partner or enterprise. The VCO stores
    newly retrieved appliances in the new state. Records include model, serial
    number, activation key and registration status.
    """
