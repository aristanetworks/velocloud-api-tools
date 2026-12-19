"""The calls that create a resource; each answers the new VCO ID."""

from typing import assert_never

import httpx2

from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.client.schemas.edge import CreateEdge
from pyvelo.client.schemas.enterprise import InsertObjectGroup
from pyvelo.client.schemas.license import GetEnterpriseEdgeLicenses
from pyvelo.client.schemas.profiles import CreateProfile as CreateProfileRequest
from pyvelo.config.bindings.calls.ids import (
    OperationError,
    group_data,
    group_type,
    id_of,
)
from pyvelo.config.bindings.desired import Desired
from pyvelo.config.operations.create import (
    Create,
    CreateAddressGroup,
    CreateProfile,
    CreateServiceGroup,
    ProvisionEdge,
)
from pyvelo.config.snapshot import Snapshot
from pyvelo.core.enums import ModelNumber


async def _licence(client: VcoClientProtocol, name: str, enterprise: int) -> int:
    rows = await client.get_enterprise_edge_licenses(
        GetEnterpriseEdgeLicenses(enterprise_id=enterprise)
    )
    for row in rows:
        if row.name == name and isinstance(row.id_, int):
            return row.id_
    raise OperationError(f"no licence named {name!r} in the VCO")


async def send_create(
    client: VcoClientProtocol,
    op: Create,
    snapshot: Snapshot,
    ctx: Desired,
    enterprise: int,
) -> int | None:
    """Make *op*'s call; the new VCO ID."""
    match op:
        case CreateProfile():
            made = await client.create_enterprise_profile(
                CreateProfileRequest(name=op.resource.name, enterprise_id=enterprise)
            )
            return made.id_
        case ProvisionEdge():
            try:
                licence = await _licence(client, op.licence, enterprise)
            except httpx2.TransportError as error:
                raise OperationError(f"cannot read the licences: {error}") from error
            provisioned = await client.create_edge(
                CreateEdge(
                    enterprise_id=enterprise,
                    configuration_id=id_of(snapshot, op.profile),
                    name=op.resource.name,
                    model_number=ModelNumber(op.model),
                    edge_license_id=licence,
                )
            )
            return provisioned.id_
        case CreateAddressGroup() | CreateServiceGroup():
            inserted = await client.insert_object_group(
                InsertObjectGroup(
                    name=op.resource.name,
                    type_=group_type(op.resource),
                    data=group_data(
                        {"name": op.resource.name, "data": []}, op, ctx, None
                    ),
                    enterprise_id=enterprise,
                )
            )
            return inserted.id_
        case _:
            assert_never(op)
