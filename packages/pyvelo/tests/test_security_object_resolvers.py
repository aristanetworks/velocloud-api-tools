import uuid

import pytest
from enterprise_helpers import add_security_object
from pyvelo.config.resolver import ResolverContext
from pyvelo.config.resolvers.address_group import AddressGroupResolver
from pyvelo.config.resolvers.security_object import (
    IdpsResolver,
    MaliciousIpFilteringResolver,
    SecurityServiceGroupResolver,
    UrlCategoryFilteringResolver,
    UrlReputationFilteringResolver,
)
from pyvelo.core.identity import (
    IdpsId,
    IdpsIdentity,
    IdpsLogicalId,
    IdpsName,
    MaliciousIpFilteringId,
    MaliciousIpFilteringIdentity,
    MaliciousIpFilteringLogicalId,
    MaliciousIpFilteringName,
    ResolutionError,
    SecurityServiceGroupId,
    SecurityServiceGroupIdentity,
    SecurityServiceGroupLogicalId,
    SecurityServiceGroupName,
    UrlCategoryFilteringId,
    UrlCategoryFilteringIdentity,
    UrlCategoryFilteringLogicalId,
    UrlCategoryFilteringName,
    UrlReputationFilteringId,
    UrlReputationFilteringIdentity,
    UrlReputationFilteringLogicalId,
    UrlReputationFilteringName,
)
from pyvelo.engine.json import Json
from pyvelo.testing import MockVcoClient

ADDRESSES: list[Json] = [
    {"ip": "10.0.0.1", "rule_type": "exact", "mask": "255.255.255.255"}
]

CASES = [
    (
        IdpsResolver,
        IdpsIdentity,
        (IdpsName, IdpsId, IdpsLogicalId),
        "idps",
        {"idsEnabled": True, "ipsEnabled": True, "logEnabled": False},
    ),
    (
        UrlCategoryFilteringResolver,
        UrlCategoryFilteringIdentity,
        (
            UrlCategoryFilteringName,
            UrlCategoryFilteringId,
            UrlCategoryFilteringLogicalId,
        ),
        "urlCategoryFiltering",
        {
            "allowAndLogCategories": [],
            "blockedCategories": [],
            "unknownCategoryAction": "allow",
        },
    ),
    (
        UrlReputationFilteringResolver,
        UrlReputationFilteringIdentity,
        (
            UrlReputationFilteringName,
            UrlReputationFilteringId,
            UrlReputationFilteringLogicalId,
        ),
        "urlReputationFiltering",
        {
            "minReputationScore": 1,
            "allowAndLogReputations": [],
            "unknownReputationAction": "allow",
        },
    ),
    (
        MaliciousIpFilteringResolver,
        MaliciousIpFilteringIdentity,
        (
            MaliciousIpFilteringName,
            MaliciousIpFilteringId,
            MaliciousIpFilteringLogicalId,
        ),
        "maliciousIpFiltering",
        {"action": "block"},
    ),
    (
        SecurityServiceGroupResolver,
        SecurityServiceGroupIdentity,
        (
            SecurityServiceGroupName,
            SecurityServiceGroupId,
            SecurityServiceGroupLogicalId,
        ),
        "securityServiceGroup",
        {},
    ),
]


@pytest.mark.parametrize(
    ("resolver_type", "identity", "keys", "type_text", "data"), CASES
)
async def test_each_security_object_is_found_by_name_id_and_logical_id(
    resolver_type: type,
    identity: type,
    keys: tuple[type, type, type],
    type_text: str,
    data: Json,
) -> None:
    client = MockVcoClient()
    object_id, logical_id = add_security_object(client, type_text, "Shared", data)
    address_id, _ = add_security_object(client, "address_group", "Shared", ADDRESSES)
    resolver = resolver_type(client)
    await resolver.load(ResolverContext(enterprise_id=1))
    by_name, by_id, by_logical = keys
    found = [
        resolver.lookup_key(by_name("Shared")),
        resolver.lookup_key(by_id(object_id)),
        resolver.lookup_key(by_logical(uuid.UUID(logical_id))),
    ]
    assert all(each.id != address_id for each in found)
    assert found == [identity("Shared", object_id, uuid.UUID(logical_id))] * 3


async def test_the_address_resolver_does_not_return_a_security_object() -> None:
    client = MockVcoClient()
    _ = add_security_object(client, "idps", "Only", {})
    resolver = AddressGroupResolver(client)
    await resolver.load(ResolverContext(enterprise_id=1))
    with pytest.raises(ResolutionError):
        _ = resolver.lookup("Only")
