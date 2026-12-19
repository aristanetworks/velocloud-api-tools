"""The calls that change a resource that exists, hub roles included."""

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
from pyvelo.config.bindings.calls.ids import (
    OperationError,
    group_data,
    group_row,
    id_of,
    wire_named,
)
from pyvelo.config.bindings.desired import Desired
from pyvelo.config.bindings.put_helpers import segment_row
from pyvelo.config.operations import Change
from pyvelo.config.operations.change import (
    AssignProfile,
    SetDeviceSecretsOff,
    UpdateAddressGroupDomains,
    UpdateAddressGroupPrefixes,
    UpdateServiceGroupEntries,
)
from pyvelo.config.operations.roles import (
    DisableBackhaul,
    EnableBackhaul,
    EnableHub,
    HubRole,
)
from pyvelo.config.snapshot import ProfileWire, Snapshot, vco_id, vco_name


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
        raise OperationError(f"Profile {op.resource.name!r} has no deviceSettings read")
    found = segment_row(module, op.segment).get("enterpriseObjectId")
    if not isinstance(found, int):
        raise OperationError(f"segment {op.segment!r} has no enterprise object ID")
    return request(
        id_=id_of(snapshot, op.hub),
        configuration_id=vco_id(wire.record),
        module_id=vco_id(module),
        segment_object_id=found,
        enterprise_id=enterprise,
    )


async def send_change(
    client: VcoClientProtocol,
    op: Change,
    snapshot: Snapshot,
    ctx: Desired,
    enterprise: int,
) -> None:
    """Make *op*'s call."""
    match op:
        case SetDeviceSecretsOff():
            _ = await client.set_secure_device_secrets_option(
                SetSecureDeviceSecretsOption(
                    edge_id=id_of(snapshot, op.resource),
                    value=False,
                    enterprise_id=enterprise,
                )
            )
        case AssignProfile():
            _ = await client.set_edge_enterprise_configuration(
                SetEdgeEnterpriseConfiguration(
                    edge_id=id_of(snapshot, op.resource),
                    configuration_id=id_of(snapshot, op.profile),
                    enterprise_id=enterprise,
                )
            )
        case UpdateAddressGroupPrefixes() | UpdateAddressGroupDomains():
            row = group_row(snapshot, op.resource)
            _ = await client.update_object_group(
                UpdateObjectGroup(
                    id_=vco_id(row),
                    enterprise_id=enterprise,
                    data=group_data(row, op, ctx),
                )
            )
        case UpdateServiceGroupEntries():
            row = group_row(snapshot, op.resource)
            _ = await client.update_object_group(
                UpdateObjectGroup(
                    id_=vco_id(row),
                    enterprise_id=enterprise,
                    name=vco_name(row),
                    data=group_data(row, op, ctx),
                )
            )
        case EnableHub():
            _ = await client.enable_edge_hub(
                _role_request(EnableEdgeHub, snapshot, op, enterprise)
            )
        case EnableBackhaul():
            _ = await client.enable_edge_backhaul(
                _role_request(EnableEdgeBackHaul, snapshot, op, enterprise)
            )
        case DisableBackhaul():
            _ = await client.disable_edge_backhaul(
                _role_request(DisableEdgeBackHaul, snapshot, op, enterprise)
            )
        case _:
            assert_never(op)
