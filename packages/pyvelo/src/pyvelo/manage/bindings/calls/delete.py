"""The calls that delete a resource, each sent to the object with its recorded ID."""

from collections.abc import Mapping
from typing import Final, assert_never

from pyvelo.client.exceptions import VcoOperationError
from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.client.schemas.configuration import DeleteConfiguration
from pyvelo.client.schemas.edge import DeleteEdge as DeleteEdgeRequest
from pyvelo.client.schemas.enterprise import DeleteObjectGroup
from pyvelo.manage.bindings.calls.ids import (
    CallRefusedError,
    OperationError,
    id_of,
)
from pyvelo.manage.model import ResourceKey, kind_noun
from pyvelo.manage.operations.delete import (
    Delete,
    DeleteAddressGroup,
    DeleteEdge,
    DeleteProfile,
    DeleteServiceGroup,
)
from pyvelo.manage.snapshot import Snapshot

_IN_USE_CODE: Final = -32603


def _recorded_id(
    key: ResourceKey, snapshot: Snapshot, ids: Mapping[ResourceKey, int | None]
) -> int:
    """*key*'s VCO ID; refused when its name is now on an object not recorded."""
    number = id_of(snapshot, key)
    if number != ids.get(key):
        raise OperationError(
            f"the {kind_noun(key.kind)} named {key.name!r} is not the one recorded;"
            " not deleted"
        )
    return number


async def send_delete(
    client: VcoClientProtocol,
    op: Delete,
    snapshot: Snapshot,
    enterprise: int,
    ids: Mapping[ResourceKey, int | None],
) -> None:
    """Make *op*'s call to the object with the recorded ID."""
    number = _recorded_id(op.resource, snapshot, ids)
    match op:
        case DeleteEdge():
            await client.edge.delete_edge.send(
                DeleteEdgeRequest(id_=number, enterprise_id=enterprise)
            )
        case DeleteProfile():
            await client.configuration.delete_enterprise_profile.send(
                DeleteConfiguration(id_=number, enterprise_id=enterprise)
            )
        case DeleteAddressGroup() | DeleteServiceGroup():
            try:
                await client.enterprise.delete_object_group.send(
                    DeleteObjectGroup(id_=number, enterprise_id=enterprise)
                )
            except VcoOperationError as error:
                if (error.code, error.error) != (
                    _IN_USE_CODE,
                    f"Object with id:{number} is in use",
                ):
                    raise
                raise CallRefusedError(
                    f"{kind_noun(op.resource.kind)} {op.resource.name} is still"
                    " in use: a rule that this run does not change uses it, or no"
                    " rule does, but the firewall or business policy of a profile or"
                    " edge still refers to it; remove the rule, or, if there is none,"
                    " save any change to that firewall or business policy"
                ) from error
        case _:
            assert_never(op)
