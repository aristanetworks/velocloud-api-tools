"""AddressGroupResolver — resolves address group names to AddressGroupIdentity."""

from typing import ClassVar, final

from pyvelo.client.schemas.enterprise import GetAddressObjectGroups
from pyvelo.config.resolvers.object_group import ObjectGroupResolver
from pyvelo.core.identity import (
    AddressGroupId,
    AddressGroupIdentity,
    AddressGroupLogicalId,
    AddressGroupName,
)


@final
class AddressGroupResolver(ObjectGroupResolver[AddressGroupIdentity]):
    """Resolves an address group by name, ``id`` or logical ID."""

    identity_type: type[AddressGroupIdentity] = AddressGroupIdentity
    request: ClassVar = GetAddressObjectGroups
    keys: ClassVar = {
        AddressGroupName: "name",
        AddressGroupId: "id",
        AddressGroupLogicalId: "logical_id",
    }
