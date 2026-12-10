"""AddressGroupResolver — resolves address group names to AddressGroupIdentity."""

from typing import ClassVar, final

from pyvelo.client.schemas.enterprise import GetAddressObjectGroups
from pyvelo.core.identity import (
    AddressGroupId,
    AddressGroupIdentity,
    AddressGroupLogicalId,
    AddressGroupName,
)
from pyvelo.resolvers.object_group import ObjectGroupResolver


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
