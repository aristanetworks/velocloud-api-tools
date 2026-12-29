"""The calls that create a resource; each answers the new VCO ID."""

from typing import assert_never

import httpx2
from pydantic import MISSING

from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.client.schemas.edge import CreateEdge
from pyvelo.client.schemas.enterprise import InsertObjectGroup
from pyvelo.client.schemas.license import GetEnterpriseEdgeLicenses
from pyvelo.client.schemas.profiles import CreateProfile as CreateProfileRequest
from pyvelo.core.enums import ModelNumber
from pyvelo.manage.bindings.calls.ids import (
    OperationError,
    created_data,
    group_type,
    id_of,
)
from pyvelo.manage.bindings.desired import Desired
from pyvelo.manage.operations.create import (
    Create,
    CreateAddressGroup,
    CreateProfile,
    CreateServiceGroup,
    ProvisionEdge,
)
from pyvelo.manage.snapshot import Snapshot


async def _licence(
    client: VcoClientProtocol, name: str | None, enterprise: int
) -> int | MISSING:
    if name is None:
        return MISSING
    rows = await client.license.get_enterprise_edge_licenses.send(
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
            made = await client.configuration.create_enterprise_profile.send(
                CreateProfileRequest(name=op.resource.name, enterprise_id=enterprise)
            )
            return made.id_
        case ProvisionEdge():
            try:
                licence = await _licence(client, op.licence, enterprise)
            except httpx2.TransportError as error:
                raise OperationError(f"cannot read the licences: {error}") from error
            provisioned = await client.edge.create_edge.send(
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
            inserted = await client.enterprise.insert_object_group.send(
                InsertObjectGroup(
                    name=op.resource.name,
                    type_=group_type(op.resource),
                    data=created_data({"name": op.resource.name, "data": []}, op, ctx),
                    enterprise_id=enterprise,
                )
            )
            return inserted.id_
        case _:
            assert_never(op)
