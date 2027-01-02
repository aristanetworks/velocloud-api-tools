"""The calls that change a resource that exists, hub roles included."""

from collections.abc import Sequence
from typing import assert_never

from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.client.schemas.edge import (
    DisableEdgeBackHaul,
    EnableEdgeBackHaul,
    EnableEdgeHub,
    SetEdgeEnterpriseConfiguration,
    SetSecureDeviceSecretsOption,
)
from pyvelo.client.schemas.enterprise import UpdateObjectGroup
from pyvelo.manage.bindings.calls.answers import answer_of
from pyvelo.manage.bindings.calls.ids import (
    OperationError,
    group_row,
    hub_id,
    id_of,
    updated_data,
    wire_named,
)
from pyvelo.manage.bindings.desired import Desired
from pyvelo.manage.bindings.put_helpers import segment_row
from pyvelo.manage.operations import Change
from pyvelo.manage.operations.change import (
    AssignProfile,
    GroupUpdate,
    SetDeviceSecretsOff,
    UpdateAddressGroupDomains,
    UpdateAddressGroupPrefixes,
    UpdateServiceGroupIcmpTypes,
    UpdateServiceGroupPorts,
)
from pyvelo.manage.operations.roles import (
    DisableBackhaul,
    EnableBackhaul,
    EnableHub,
    HubRole,
)
from pyvelo.manage.snapshot import MODULE_NAMES, ProfileWire, Snapshot, vco_id


def _role_request[R: (EnableEdgeHub, EnableEdgeBackHaul, DisableEdgeBackHaul)](
    request: type[R],
    snapshot: Snapshot,
    op: HubRole,
    enterprise: int,
) -> R:
    wire = wire_named(snapshot, op.resource)
    if not isinstance(wire, ProfileWire):
        raise OperationError(f"{op.resource.label} is not a profile")
    module = wire.modules.get("deviceSettings")
    if module is None:
        raise OperationError(
            f"Profile {op.resource.name!r} has no {MODULE_NAMES['deviceSettings']} read"
        )
    found = segment_row(module, op.segment).get("enterpriseObjectId")
    if not isinstance(found, int):
        raise OperationError(f"segment {op.segment!r} has no enterprise object ID")
    return request(
        id_=hub_id(snapshot, op.hub),
        configuration_id=vco_id(wire.record),
        module_id=vco_id(module),
        segment_object_id=found,
        enterprise_id=enterprise,
    )


async def send_change(  # noqa: PLR0913 (the call's inputs and the later group updates)
    client: VcoClientProtocol,
    op: Change,
    snapshot: Snapshot,
    ctx: Desired,
    enterprise: int,
    *,
    also: Sequence[GroupUpdate],
) -> None:
    """Make *op*'s call; a group update also sends *also*, the run's later ones."""
    match op:
        case SetDeviceSecretsOff():
            await client.edge.set_secure_device_secrets_option.send(
                SetSecureDeviceSecretsOption(
                    edge_id=id_of(snapshot, op.resource),
                    value=False,
                    enterprise_id=enterprise,
                )
            )
        case AssignProfile():
            await client.edge.set_edge_enterprise_configuration.send(
                SetEdgeEnterpriseConfiguration(
                    edge_id=id_of(snapshot, op.resource),
                    configuration_id=id_of(snapshot, op.profile),
                    enterprise_id=enterprise,
                )
            )
        case (
            UpdateAddressGroupPrefixes()
            | UpdateAddressGroupDomains()
            | UpdateServiceGroupPorts()
            | UpdateServiceGroupIcmpTypes()
        ):
            row = group_row(snapshot, op.resource)
            await client.enterprise.update_object_group.send(
                UpdateObjectGroup(
                    id_=vco_id(row),
                    enterprise_id=enterprise,
                    data=updated_data(row, op, ctx, also=also),
                )
            )
        case EnableHub():
            _ = await answer_of(
                client.edge.enable_edge_hub,
                _role_request(EnableEdgeHub, snapshot, op, enterprise),
            )
        case EnableBackhaul():
            _ = await answer_of(
                client.edge.enable_edge_backhaul,
                _role_request(EnableEdgeBackHaul, snapshot, op, enterprise),
            )
        case DisableBackhaul():
            _ = await answer_of(
                client.edge.disable_edge_backhaul,
                _role_request(DisableEdgeBackHaul, snapshot, op, enterprise),
            )
        case _:
            assert_never(op)
