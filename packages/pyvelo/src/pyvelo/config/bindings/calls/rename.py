"""The calls that rename a resource, each found under the name the VCO shows now."""

from typing import assert_never

from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.client.schemas.configuration import (
    ConfigurationUpdate,
    UpdateConfiguration,
)
from pyvelo.client.schemas.edge import EdgeAttributesUpdate, UpdateEdgeAttributes
from pyvelo.client.schemas.enterprise import UpdateObjectGroup
from pyvelo.config.bindings.calls.ids import group_entries, group_row, id_of
from pyvelo.config.model import ResourceKey
from pyvelo.config.operations.rename import (
    Rename,
    RenameAddressGroup,
    RenameEdge,
    RenameProfile,
)
from pyvelo.config.snapshot import Snapshot, vco_id


async def send_rename(
    client: VcoClientProtocol, op: Rename, snapshot: Snapshot, enterprise: int
) -> None:
    """Make *op*'s call, naming the object the snapshot shows under its old name."""
    shown = ResourceKey(op.resource.kind, op.old)
    name = op.resource.name
    match op:
        case RenameProfile():
            _ = await client.update_configuration(
                UpdateConfiguration(
                    id_=id_of(snapshot, shown),
                    enterprise_id=enterprise,
                    update=ConfigurationUpdate(name=name),
                )
            )
        case RenameEdge():
            _ = await client.update_edge_attributes(
                UpdateEdgeAttributes(
                    id_=id_of(snapshot, shown),
                    enterprise_id=enterprise,
                    update=EdgeAttributesUpdate(name=name),
                )
            )
        case RenameAddressGroup():
            row = group_row(snapshot, shown)
            _ = await client.update_object_group(
                UpdateObjectGroup(
                    id_=vco_id(row),
                    enterprise_id=enterprise,
                    name=name,
                    data=group_entries(row),
                )
            )
        case _:
            assert_never(op)
