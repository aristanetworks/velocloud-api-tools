"""The calls that delete a resource."""

from typing import Final, assert_never

from pyvelo.client.exceptions import VcoOperationError
from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.client.schemas.configuration import DeleteConfiguration
from pyvelo.client.schemas.edge import DeleteEdge as DeleteEdgeRequest
from pyvelo.client.schemas.enterprise import DeleteObjectGroup
from pyvelo.manage.bindings.calls.ids import OperationError, group_row, id_of
from pyvelo.manage.model import kind_noun
from pyvelo.manage.operations.delete import (
    Delete,
    DeleteAddressGroup,
    DeleteEdge,
    DeleteProfile,
    DeleteServiceGroup,
)
from pyvelo.manage.snapshot import Snapshot, vco_id

_IN_USE_CODE: Final = -32603


async def send_delete(
    client: VcoClientProtocol, op: Delete, snapshot: Snapshot, enterprise: int
) -> None:
    """Make *op*'s call."""
    match op:
        case DeleteEdge():
            await client.edge.delete_edge.send(
                DeleteEdgeRequest(
                    id_=id_of(snapshot, op.resource), enterprise_id=enterprise
                )
            )
        case DeleteProfile():
            _ = await client.configuration.delete_enterprise_profile.send(
                DeleteConfiguration(
                    id_=id_of(snapshot, op.resource), enterprise_id=enterprise
                )
            )
        case DeleteAddressGroup() | DeleteServiceGroup():
            group = vco_id(group_row(snapshot, op.resource))
            try:
                _ = await client.enterprise.delete_object_group.send(
                    DeleteObjectGroup(id_=group, enterprise_id=enterprise)
                )
            except VcoOperationError as error:
                if (error.code, error.error) != (
                    _IN_USE_CODE,
                    f"Object with id:{group} is in use",
                ):
                    raise
                raise OperationError(
                    f"{kind_noun(op.resource.kind)} {op.resource.name} is still"
                    " used by a rule"
                    " outside these files; remove that rule first"
                ) from error
        case _:
            assert_never(op)
