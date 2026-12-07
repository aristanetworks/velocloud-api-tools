"""Resolvers for the security object groups."""

from typing import ClassVar, final

from pyvelo.client.schemas.enterprise import (
    GetIdpsObjectGroups,
    GetMaliciousIpFilteringObjectGroups,
    GetSecurityServiceGroupObjectGroups,
    GetUrlCategoryFilteringObjectGroups,
    GetUrlReputationFilteringObjectGroups,
)
from pyvelo.config.resolvers.object_group import ObjectGroupResolver
from pyvelo.core.identity import (
    IdpsId,
    IdpsIdentity,
    IdpsLogicalId,
    IdpsName,
    MaliciousIpFilteringId,
    MaliciousIpFilteringIdentity,
    MaliciousIpFilteringLogicalId,
    MaliciousIpFilteringName,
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


@final
class SecurityServiceGroupResolver(ObjectGroupResolver[SecurityServiceGroupIdentity]):
    """Resolves a security service group by name, ``id`` or logical ID."""

    identity_type: type[SecurityServiceGroupIdentity] = SecurityServiceGroupIdentity
    request: ClassVar = GetSecurityServiceGroupObjectGroups
    keys: ClassVar = {
        SecurityServiceGroupName: "name",
        SecurityServiceGroupId: "id",
        SecurityServiceGroupLogicalId: "logical_id",
    }


@final
class IdpsResolver(ObjectGroupResolver[IdpsIdentity]):
    """Resolves an IDPS object by name, ``id`` or logical ID."""

    identity_type: type[IdpsIdentity] = IdpsIdentity
    request: ClassVar = GetIdpsObjectGroups
    keys: ClassVar = {
        IdpsName: "name",
        IdpsId: "id",
        IdpsLogicalId: "logical_id",
    }


@final
class UrlCategoryFilteringResolver(ObjectGroupResolver[UrlCategoryFilteringIdentity]):
    """Resolves a URL category filtering object by name, ``id`` or logical ID."""

    identity_type: type[UrlCategoryFilteringIdentity] = UrlCategoryFilteringIdentity
    request: ClassVar = GetUrlCategoryFilteringObjectGroups
    keys: ClassVar = {
        UrlCategoryFilteringName: "name",
        UrlCategoryFilteringId: "id",
        UrlCategoryFilteringLogicalId: "logical_id",
    }


@final
class UrlReputationFilteringResolver(
    ObjectGroupResolver[UrlReputationFilteringIdentity]
):
    """Resolves a URL reputation filtering object by name, ``id`` or logical ID."""

    identity_type: type[UrlReputationFilteringIdentity] = UrlReputationFilteringIdentity
    request: ClassVar = GetUrlReputationFilteringObjectGroups
    keys: ClassVar = {
        UrlReputationFilteringName: "name",
        UrlReputationFilteringId: "id",
        UrlReputationFilteringLogicalId: "logical_id",
    }


@final
class MaliciousIpFilteringResolver(ObjectGroupResolver[MaliciousIpFilteringIdentity]):
    """Resolves a malicious IP filtering object by name, ``id`` or logical ID."""

    identity_type: type[MaliciousIpFilteringIdentity] = MaliciousIpFilteringIdentity
    request: ClassVar = GetMaliciousIpFilteringObjectGroups
    keys: ClassVar = {
        MaliciousIpFilteringName: "name",
        MaliciousIpFilteringId: "id",
        MaliciousIpFilteringLogicalId: "logical_id",
    }
