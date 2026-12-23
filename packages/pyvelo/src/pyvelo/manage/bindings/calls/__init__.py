"""Each scheduled step as one typed client call, IDs from the latest snapshot.

send dispatches an operation by its family; each family's module has one case per
operation. write_module is the module write, which is not an operation.
"""

from collections.abc import Mapping, Sequence

from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.client.schemas.configuration import (
    ConfigurationModuleUpdate,
    UpdateConfigurationModule,
)
from pyvelo.core.json import Json
from pyvelo.manage.bindings.calls.change import send_change
from pyvelo.manage.bindings.calls.create import send_create
from pyvelo.manage.bindings.calls.delete import send_delete
from pyvelo.manage.bindings.calls.ids import enterprise_of
from pyvelo.manage.bindings.calls.rename import send_rename
from pyvelo.manage.bindings.desired import Desired
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.operations import Operation, is_create, is_delete, is_rename
from pyvelo.manage.operations.change import GroupUpdate
from pyvelo.manage.snapshot import Snapshot


async def write_module(
    client: VcoClientProtocol,
    module_id: int,
    data: dict[str, Json],
    refs: dict[str, Json],
    enterprise_id: int,
) -> None:
    """Replace a module's data and refs, with no version check."""
    _ = await client.configuration.update_configuration_module(
        UpdateConfigurationModule(
            configuration_module_id=module_id,
            enterprise_id=enterprise_id,
            update=ConfigurationModuleUpdate(data=data, refs=refs),
        )
    )


async def send(  # noqa: PLR0913 (the call's inputs, ID lines and later updates)
    client: VcoClientProtocol,
    op: Operation,
    snapshot: Snapshot,
    ctx: Desired,
    *,
    ids: Mapping[ResourceKey, int | None],
    also: Sequence[GroupUpdate] = (),
) -> int | None:
    """Make *op*'s one call; the new VCO ID for a create, else None.

    *ids* is the store's ID lines; a rename is sent only to the object recorded.
    *also* is the run's later updates of *op*'s object group, sent with it.
    """
    enterprise = enterprise_of(snapshot)
    if is_create(op):
        return await send_create(client, op, snapshot, ctx, enterprise)
    if is_delete(op):
        await send_delete(client, op, snapshot, enterprise)
        return None
    if is_rename(op):
        await send_rename(client, op, snapshot, enterprise, ids)
        return None
    await send_change(client, op, snapshot, ctx, enterprise, also=also)
    return None
