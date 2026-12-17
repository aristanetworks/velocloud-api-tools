"""The calls that rename a resource, each found under the name the VCO shows now."""

from collections.abc import Mapping
from typing import assert_never

from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.client.schemas.configuration import (
    ConfigurationUpdate,
    UpdateConfiguration,
)
from pyvelo.client.schemas.edge import EdgeAttributesUpdate, UpdateEdgeAttributes
from pyvelo.client.schemas.enterprise import UpdateObjectGroup
from pyvelo.config.bindings.calls.ids import (
    OperationError,
    group_entries,
    group_row,
    id_of,
)
from pyvelo.config.model import ResourceKey
from pyvelo.config.operations.rename import (
    Rename,
    RenameAddressGroup,
    RenameEdge,
    RenameProfile,
)
from pyvelo.config.snapshot import Snapshot, vco_id


def _recorded(
    op: Rename, shown: ResourceKey, number: int, ids: Mapping[ResourceKey, int | None]
) -> int:
    if number not in {ids.get(op.resource), ids.get(shown)}:
        raise OperationError(
            f"{shown.label} reads with ID {number}, which is not the ID recorded"
            f" for {op.resource.name}; not renamed"
        )
    return number


async def send_rename(
    client: VcoClientProtocol,
    op: Rename,
    snapshot: Snapshot,
    enterprise: int,
    ids: Mapping[ResourceKey, int | None],
) -> None:
    """Make *op*'s call to the object under its old name, if it has the recorded ID."""
    shown = ResourceKey(op.resource.kind, op.old)
    name = op.resource.name
    match op:
        case RenameProfile():
            _ = await client.update_configuration(
                UpdateConfiguration(
                    id_=_recorded(op, shown, id_of(snapshot, shown), ids),
                    enterprise_id=enterprise,
                    update=ConfigurationUpdate(name=name),
                )
            )
        case RenameEdge():
            _ = await client.update_edge_attributes(
                UpdateEdgeAttributes(
                    id_=_recorded(op, shown, id_of(snapshot, shown), ids),
                    enterprise_id=enterprise,
                    update=EdgeAttributesUpdate(name=name),
                )
            )
        case RenameAddressGroup():
            row = group_row(snapshot, shown)
            _ = await client.update_object_group(
                UpdateObjectGroup(
                    id_=_recorded(op, shown, vco_id(row), ids),
                    enterprise_id=enterprise,
                    name=name,
                    data=group_entries(row),
                )
            )
        case _:
            assert_never(op)
