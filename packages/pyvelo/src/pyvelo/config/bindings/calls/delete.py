"""The calls that delete a resource."""

from typing import Final, assert_never

from pyvelo.client.exceptions import VcoOperationError
from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.client.schemas.configuration import DeleteConfiguration
from pyvelo.client.schemas.edge import DeleteEdge as DeleteEdgeRequest
from pyvelo.client.schemas.enterprise import DeleteObjectGroup
from pyvelo.config.bindings.calls.ids import OperationError, group_row, id_of
from pyvelo.config.operations.delete import (
    Delete,
    DeleteAddressGroup,
    DeleteEdge,
    DeleteProfile,
)
from pyvelo.config.snapshot import Snapshot, vco_id

_IN_USE: Final = "is in use"


async def send_delete(
    client: VcoClientProtocol, op: Delete, snapshot: Snapshot, enterprise: int
) -> None:
    """Make *op*'s call."""
    match op:
        case DeleteEdge():
            await client.delete_edge(
                DeleteEdgeRequest(
                    id_=id_of(snapshot, op.resource), enterprise_id=enterprise
                )
            )
        case DeleteProfile():
            _ = await client.delete_enterprise_profile(
                DeleteConfiguration(
                    id_=id_of(snapshot, op.resource), enterprise_id=enterprise
                )
            )
        case DeleteAddressGroup():
            request = DeleteObjectGroup(
                id_=vco_id(group_row(snapshot, op.resource)), enterprise_id=enterprise
            )
            try:
                _ = await client.delete_object_group(request)
            except VcoOperationError as error:
                if _IN_USE not in error.error:
                    raise
                raise OperationError(
                    f"address group {op.resource.name} is still used by a rule"
                    " outside these files; remove that rule first"
                ) from error
        case _:
            assert_never(op)
