"""The calls that rename a resource, each sent to the object with its recorded ID."""

from collections.abc import Mapping
from typing import assert_never

from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.client.schemas.configuration import (
    ConfigurationUpdate,
    UpdateConfiguration,
)
from pyvelo.client.schemas.edge import EdgeAttributesUpdate, UpdateEdgeAttributes
from pyvelo.client.schemas.enterprise import UpdateObjectGroup
from pyvelo.manage.bindings.calls.ids import (
    OperationError,
    as_group_row,
    group_entries,
)
from pyvelo.manage.identity import Wire, wire_by_id
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.operations.rename import (
    Rename,
    RenameAddressGroup,
    RenameEdge,
    RenameProfile,
    RenameServiceGroup,
)
from pyvelo.manage.snapshot import Snapshot


def _recorded(
    op: Rename, snapshot: Snapshot, ids: Mapping[ResourceKey, int | None]
) -> tuple[int, Wire]:
    """The ID recorded for *op*'s resource, under its new or old key, and its wire."""
    kind = op.resource.kind
    number = ids.get(op.resource)
    if number is None:
        number = ids.get(ResourceKey(kind, op.old))
    wire = None if number is None else wire_by_id(kind, snapshot, number)
    if number is None or wire is None:
        raise OperationError(
            f"no {kind} with the ID recorded for {op.old!r} is read; not renamed"
        )
    return number, wire


async def send_rename(
    client: VcoClientProtocol,
    op: Rename,
    snapshot: Snapshot,
    enterprise: int,
    ids: Mapping[ResourceKey, int | None],
) -> None:
    """Make *op*'s call to the object with the recorded ID."""
    number, wire = _recorded(op, snapshot, ids)
    name = op.resource.name
    match op:
        case RenameProfile():
            _ = await client.configuration.update_configuration.send(
                UpdateConfiguration(
                    id_=number,
                    enterprise_id=enterprise,
                    update=ConfigurationUpdate(name=name),
                )
            )
        case RenameEdge():
            _ = await client.edge.update_edge_attributes.send(
                UpdateEdgeAttributes(
                    id_=number,
                    enterprise_id=enterprise,
                    update=EdgeAttributesUpdate(name=name),
                )
            )
        case RenameAddressGroup() | RenameServiceGroup():
            row = as_group_row(wire, op.resource)
            _ = await client.enterprise.update_object_group.send(
                UpdateObjectGroup(
                    id_=number,
                    enterprise_id=enterprise,
                    name=name,
                    data=group_entries(row, op.resource),
                )
            )
        case _:
            assert_never(op)
