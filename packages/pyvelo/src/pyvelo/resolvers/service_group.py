"""ServiceGroupResolver — resolves service/port group names to ServiceGroupIdentity."""

from typing import ClassVar, final

from pyvelo.client.schemas.enterprise import GetPortObjectGroups
from pyvelo.core.identity import (
    ServiceGroupId,
    ServiceGroupIdentity,
    ServiceGroupLogicalId,
    ServiceGroupName,
)
from pyvelo.resolvers.object_group import ObjectGroupResolver


@final
class ServiceGroupResolver(ObjectGroupResolver[ServiceGroupIdentity]):
    """Resolves a service group, also called a port group."""

    identity_type: type[ServiceGroupIdentity] = ServiceGroupIdentity
    request: ClassVar = GetPortObjectGroups
    keys: ClassVar = {
        ServiceGroupName: "name",
        ServiceGroupId: "id",
        ServiceGroupLogicalId: "logical_id",
    }
