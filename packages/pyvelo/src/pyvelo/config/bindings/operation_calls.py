"""Each scheduled operation as one typed client call, IDs from the latest snapshot."""

from ipaddress import IPv4Network
from typing import assert_never

from pyvelo.client.enums.enterprise import ObjectGroupType
from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.client.schemas.configuration import (
    ConfigurationModuleUpdate,
    DeleteConfiguration,
    UpdateConfigurationModule,
)
from pyvelo.client.schemas.edge import (
    CreateEdge,
    DeleteEdge,
    DisableEdgeBackHaul,
    DisableEdgeHub,
    EnableEdgeBackHaul,
    EnableEdgeHub,
    SetEdgeEnterpriseConfiguration,
    SetSecureDeviceSecretsOption,
)
from pyvelo.client.schemas.enterprise import (
    DeleteObjectGroup,
    InsertObjectGroup,
    UpdateObjectGroup,
)
from pyvelo.client.schemas.license import GetEnterpriseEdgeLicenses
from pyvelo.client.schemas.profiles import CreateProfile as CreateProfileRequest
from pyvelo.config.bindings.address_group_put import put_address_group
from pyvelo.config.bindings.desired import Desired
from pyvelo.config.bindings.put_helpers import segment_row
from pyvelo.config.model import ResourceKey
from pyvelo.config.operations import (
    AssignProfile,
    CreateAddressGroup,
    CreateProfile,
    DeleteAddressGroup,
    DeleteProfile,
    DisableBackhaul,
    DisableHub,
    EnableBackhaul,
    EnableHub,
    Operation,
    ProvisionEdge,
    SetDeviceSecretsOff,
    UpdateAddressGroup,
)
from pyvelo.config.operations import (
    DeleteEdge as DeleteEdgeOperation,
)
from pyvelo.config.snapshot import Snapshot, vco_id
from pyvelo.core.enums import ModelNumber
from pyvelo.core.json import Json


class OperationError(Exception):
    """An ID the snapshot cannot resolve, named."""


def enterprise_of(snapshot: Snapshot) -> int:
    """The enterprise ID *snapshot* was read from."""
    if snapshot.enterprise_id is None:
        raise OperationError("the snapshot was not read from a VCO")
    return snapshot.enterprise_id


def _profile_id(snapshot: Snapshot, key: ResourceKey) -> int:
    if key.name not in snapshot.profiles:
        raise OperationError(f"no Profile named {key.name!r} in the VCO")
    return vco_id(snapshot.profiles[key.name].record)


def _edge_id(snapshot: Snapshot, key: ResourceKey) -> int:
    if key.name not in snapshot.edges:
        raise OperationError(f"no Edge named {key.name!r} in the VCO")
    return vco_id(snapshot.edges[key.name].record)


def _group(snapshot: Snapshot, key: ResourceKey) -> dict[str, Json]:
    if key.name not in snapshot.address_groups:
        raise OperationError(f"no AddressGroup named {key.name!r} in the VCO")
    return snapshot.address_groups[key.name]


def _data(
    row: dict[str, Json], prefixes: tuple[IPv4Network, ...], ctx: Desired
) -> list[dict[str, Json]]:
    written = put_address_group(row, prefixes, ctx)["data"]
    if not isinstance(written, list):
        raise OperationError("an address group's data is not a list")
    rows = [r for r in written if isinstance(r, dict)]
    if len(rows) != len(written):
        raise OperationError(
            "an address group's data holds a row that is not an object"
        )
    return rows


async def _licence(client: VcoClientProtocol, name: str, enterprise: int) -> int:
    rows = await client.get_enterprise_edge_licenses(
        GetEnterpriseEdgeLicenses(enterprise_id=enterprise)
    )
    for row in rows:
        if row.name == name and isinstance(row.id_, int):
            return row.id_
    raise OperationError(f"no licence named {name!r} in the VCO")


def _segment(
    snapshot: Snapshot, op: EnableHub | EnableBackhaul | DisableBackhaul | DisableHub
) -> tuple[int, int, int, int]:
    profile = snapshot.profiles.get(op.resource.name)
    if profile is None:
        raise OperationError(f"no Profile named {op.resource.name!r} in the VCO")
    module = profile.modules.get("deviceSettings")
    if module is None:
        raise OperationError(f"Profile {op.resource.name!r} has no deviceSettings read")
    found = segment_row(module, op.segment).get("enterpriseObjectId")
    if not isinstance(found, int):
        raise OperationError(f"segment {op.segment!r} has no enterprise object ID")
    return (
        _edge_id(snapshot, op.hub),
        vco_id(profile.record),
        vco_id(module),
        found,
    )


async def write_module(
    client: VcoClientProtocol,
    module_id: int,
    data: dict[str, Json],
    refs: dict[str, Json],
    enterprise_id: int,
) -> None:
    """Replace a module's data and refs, with no version check."""
    _ = await client.update_configuration_module(
        UpdateConfigurationModule(
            configuration_module_id=module_id,
            enterprise_id=enterprise_id,
            update=ConfigurationModuleUpdate(data=data, refs=refs),
        )
    )


async def send(  # noqa: C901, PLR0912 (one case per operation)
    client: VcoClientProtocol, op: Operation, snapshot: Snapshot, ctx: Desired
) -> int | None:
    """Make *op*'s one call; the new VCO ID for a create, else None."""
    enterprise = enterprise_of(snapshot)
    match op:
        case CreateProfile():
            made = await client.create_enterprise_profile(
                CreateProfileRequest(name=op.resource.name, enterprise_id=enterprise)
            )
            return made.id_
        case ProvisionEdge():
            provisioned = await client.create_edge(
                CreateEdge(
                    enterprise_id=enterprise,
                    configuration_id=_profile_id(snapshot, op.profile),
                    name=op.resource.name,
                    model_number=ModelNumber(op.model),
                    edge_license_id=await _licence(client, op.licence, enterprise),
                )
            )
            return provisioned.id_
        case SetDeviceSecretsOff():
            _ = await client.set_secure_device_secrets_option(
                SetSecureDeviceSecretsOption(
                    edge_id=_edge_id(snapshot, op.resource),
                    value=False,
                    enterprise_id=enterprise,
                )
            )
        case AssignProfile():
            _ = await client.set_edge_enterprise_configuration(
                SetEdgeEnterpriseConfiguration(
                    edge_id=_edge_id(snapshot, op.resource),
                    configuration_id=_profile_id(snapshot, op.profile),
                    enterprise_id=enterprise,
                )
            )
        case CreateAddressGroup():
            inserted = await client.insert_object_group(
                InsertObjectGroup(
                    name=op.resource.name,
                    type_=ObjectGroupType.ADDRESS_GROUP,
                    data=_data(
                        {"name": op.resource.name, "data": []}, op.prefixes, ctx
                    ),
                    enterprise_id=enterprise,
                )
            )
            return inserted.id_
        case UpdateAddressGroup():
            row = _group(snapshot, op.resource)
            _ = await client.update_object_group(
                UpdateObjectGroup(
                    id_=vco_id(row),
                    enterprise_id=enterprise,
                    data=_data(row, op.prefixes, ctx),
                )
            )
        case EnableHub():
            hub, config, module, segment = _segment(snapshot, op)
            _ = await client.enable_edge_hub(
                EnableEdgeHub(
                    id_=hub,
                    configuration_id=config,
                    module_id=module,
                    segment_object_id=segment,
                    enterprise_id=enterprise,
                )
            )
        case EnableBackhaul():
            hub, config, module, segment = _segment(snapshot, op)
            _ = await client.enable_edge_backhaul(
                EnableEdgeBackHaul(
                    id_=hub,
                    configuration_id=config,
                    module_id=module,
                    segment_object_id=segment,
                    enterprise_id=enterprise,
                )
            )
        case DisableBackhaul():
            hub, config, module, segment = _segment(snapshot, op)
            _ = await client.disable_edge_backhaul(
                DisableEdgeBackHaul(
                    id_=hub,
                    configuration_id=config,
                    module_id=module,
                    segment_object_id=segment,
                    enterprise_id=enterprise,
                )
            )
        case DisableHub():
            hub, config, module, segment = _segment(snapshot, op)
            await client.disable_edge_hub(
                DisableEdgeHub(
                    id_=hub,
                    configuration_id=config,
                    module_id=module,
                    segment_object_id=segment,
                    enterprise_id=enterprise,
                )
            )
        case DeleteEdgeOperation():
            await client.delete_edge(
                DeleteEdge(
                    id_=_edge_id(snapshot, op.resource), enterprise_id=enterprise
                )
            )
        case DeleteProfile():
            _ = await client.delete_enterprise_profile(
                DeleteConfiguration(
                    id_=_profile_id(snapshot, op.resource), enterprise_id=enterprise
                )
            )
        case DeleteAddressGroup():
            _ = await client.delete_object_group(
                DeleteObjectGroup(
                    id_=vco_id(_group(snapshot, op.resource)),
                    enterprise_id=enterprise,
                )
            )
        case _:
            assert_never(op)
    return None
