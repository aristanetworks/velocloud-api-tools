"""Operations for enterprise_proxy."""

from __future__ import annotations

from typing import final

from pyvelo.client.attributes import read
from pyvelo.client.endpoints import Call, Group, ListCall
from pyvelo.client.schemas.enterprise_proxy import (
    EnterpriseProxyCapabilitiesResult,
    EnterpriseProxyCloneableEnterpriseItem,
    EnterpriseProxyConfigurationItem,
    EnterpriseProxyEdgeInventoryItem,
    EnterpriseProxyEdgeItem,
    EnterpriseProxyEnterpriseItem,
    EnterpriseProxyEnterprisesWithPropertyItem,
    EnterpriseProxyGatewayItem,
    EnterpriseProxyGatewayPoolItem,
    EnterpriseProxyItem,
    EnterpriseProxyOperatorProfileItem,
    EnterpriseProxyPropertyResult,
    EnterpriseProxyRateLimitsResult,
    EnterpriseProxyResult,
    EnterpriseProxyServiceItem,
    EnterpriseProxyUserItem,
    EnterpriseProxyUserResult,
    GetEnterpriseProxies,
    GetEnterpriseProxy,
    GetEnterpriseProxyCapabilities,
    GetEnterpriseProxyCloneableEnterprises,
    GetEnterpriseProxyConfigurations,
    GetEnterpriseProxyEdgeInventory,
    GetEnterpriseProxyEdges,
    GetEnterpriseProxyEnterprises,
    GetEnterpriseProxyEnterprisesWithProperty,
    GetEnterpriseProxyGatewayPools,
    GetEnterpriseProxyGateways,
    GetEnterpriseProxyOperatorProfiles,
    GetEnterpriseProxyProperty,
    GetEnterpriseProxyRateLimits,
    GetEnterpriseProxyServices,
    GetEnterpriseProxyUser,
    GetEnterpriseProxyUsers,
)
from pyvelo.client.tags import ADMIN

_PARTNER_INVENTORY_READ = read("partner", "inventory", "partner")
_PARTNER_EDGE_INVENTORY_READ = read("edge", "inventory", "partner", "platform")
_PARTNER_ENTERPRISE_INVENTORY_READ = read("enterprise", "inventory", "partner")
_PARTNER_PROFILE_CONFIGURATION_READ = read(
    "profile", "configuration", "partner", "platform"
)
_PARTNER_USER_ACCESS_READ = read("user", "access", "partner", "access")


@final
class EnterpriseProxyGroup(Group):
    """The enterprise_proxy operations."""

    get_enterprise_proxy = Call(
        method="enterpriseProxy/getEnterpriseProxy",
        request=GetEnterpriseProxy,
        attributes=read("partner", "inventory", "partner", anchor="partner"),
        tags=frozenset({ADMIN}),
        result=EnterpriseProxyResult,
    )
    """Read partner identity, domain and contact details. Request gateway pool details
    or IDs through with_.
    """

    get_enterprise_proxies = ListCall(
        method="enterpriseProxy/getEnterpriseProxies",
        request=GetEnterpriseProxies,
        attributes=_PARTNER_INVENTORY_READ,
        tags=frozenset({ADMIN}),
        item=EnterpriseProxyItem,
    )
    """List enterprise proxies with partner names, domains and identifiers."""

    get_enterprise_proxy_edges = ListCall(
        method="enterpriseProxy/getEnterpriseProxyEdges",
        request=GetEnterpriseProxyEdges,
        attributes=_PARTNER_EDGE_INVENTORY_READ,
        tags=frozenset({ADMIN}),
        item=EnterpriseProxyEdgeItem,
    )
    """List Edges across the partner's managed enterprises with their enterprise
    associations.
    """

    get_enterprise_proxy_enterprises = ListCall(
        method="enterpriseProxy/getEnterpriseProxyEnterprises",
        request=GetEnterpriseProxyEnterprises,
        attributes=_PARTNER_ENTERPRISE_INVENTORY_READ,
        tags=frozenset({ADMIN}),
        item=EnterpriseProxyEnterpriseItem,
    )
    """List enterprises managed by the partner. Request Edge counts to avoid loading
    full Edge records. Options also include configuration updates and service
    licenses.
    """

    get_enterprise_proxy_gateway_pools = ListCall(
        method="enterpriseProxy/getEnterpriseProxyGatewayPools",
        request=GetEnterpriseProxyGatewayPools,
        attributes=read("gateway_pool", "inventory", "partner", "platform"),
        tags=frozenset({ADMIN}),
        item=EnterpriseProxyGatewayPoolItem,
    )
    """List partner gateway pools, optionally including member gateways and assigned
    enterprises.
    """

    get_enterprise_proxy_gateways = ListCall(
        method="enterpriseProxy/getEnterpriseProxyGateways",
        request=GetEnterpriseProxyGateways,
        attributes=read("gateway", "inventory", "partner", "platform"),
        tags=frozenset({ADMIN}),
        item=EnterpriseProxyGatewayItem,
    )
    """List the partner's gateways with their IP addresses, state and location."""

    get_enterprise_proxy_operator_profiles = ListCall(
        method="enterpriseProxy/getEnterpriseProxyOperatorProfiles",
        request=GetEnterpriseProxyOperatorProfiles,
        attributes=_PARTNER_PROFILE_CONFIGURATION_READ,
        tags=frozenset({ADMIN}),
        item=EnterpriseProxyOperatorProfileItem,
    )
    """List the partner's operator profiles with software images and base configuration
    settings.
    """

    get_enterprise_proxy_property = Call(
        method="enterpriseProxy/getEnterpriseProxyProperty",
        request=GetEnterpriseProxyProperty,
        attributes=read("property", "configuration", "partner", "platform"),
        tags=frozenset({ADMIN}),
        result=EnterpriseProxyPropertyResult,
    )
    """Read a partner property's value, data type and metadata."""

    get_enterprise_proxy_user = Call(
        method="enterpriseProxy/getEnterpriseProxyUser",
        request=GetEnterpriseProxyUser,
        attributes=_PARTNER_USER_ACCESS_READ,
        tags=frozenset({ADMIN}),
        result=EnterpriseProxyUserResult,
    )
    """Look up a partner administrator's username, email, role and account status."""

    get_enterprise_proxy_users = ListCall(
        method="enterpriseProxy/getEnterpriseProxyUsers",
        request=GetEnterpriseProxyUsers,
        attributes=_PARTNER_USER_ACCESS_READ,
        tags=frozenset({ADMIN}),
        item=EnterpriseProxyUserItem,
    )
    """List partner administrators with contact details, roles and account status."""

    get_enterprise_proxy_configurations = ListCall(
        method="enterpriseProxy/getEnterpriseProxyConfigurations",
        request=GetEnterpriseProxyConfigurations,
        attributes=_PARTNER_PROFILE_CONFIGURATION_READ,
        tags=frozenset({ADMIN}),
        item=EnterpriseProxyConfigurationItem,
    )
    """List configuration profiles available to the partner, including names and
    descriptions.
    """

    get_enterprise_proxy_edge_inventory = ListCall(
        method="enterpriseProxy/getEnterpriseProxyEdgeInventory",
        request=GetEnterpriseProxyEdgeInventory,
        attributes=_PARTNER_EDGE_INVENTORY_READ,
        tags=frozenset({ADMIN}),
        item=EnterpriseProxyEdgeInventoryItem,
    )
    """Read partner Edge inventory grouped by enterprise with model, serial number and
    activation details.
    """

    get_enterprise_proxy_rate_limits = Call(
        method="enterpriseProxy/getEnterpriseProxyRateLimits",
        request=GetEnterpriseProxyRateLimits,
        attributes=_PARTNER_INVENTORY_READ,
        tags=frozenset({ADMIN}),
        result=EnterpriseProxyRateLimitsResult,
    )
    """Read partner API limits on concurrent requests and requests per time window."""

    get_enterprise_proxy_services = ListCall(
        method="enterpriseProxy/getEnterpriseProxyServices",
        request=GetEnterpriseProxyServices,
        attributes=read("network_service", "configuration", "partner", "services"),
        tags=frozenset({ADMIN}),
        item=EnterpriseProxyServiceItem,
    )
    """List partner network services with their types and configuration."""

    get_enterprise_proxy_capabilities = Call(
        method="enterpriseProxy/getEnterpriseProxyCapabilities",
        request=GetEnterpriseProxyCapabilities,
        attributes=_PARTNER_INVENTORY_READ,
        tags=frozenset({ADMIN}),
        result=EnterpriseProxyCapabilitiesResult,
    )
    """Check which capabilities the VCO enables for the partner."""

    get_enterprise_proxy_cloneable_enterprises = ListCall(
        method="enterpriseProxy/getEnterpriseProxyCloneableEnterprises",
        request=GetEnterpriseProxyCloneableEnterprises,
        attributes=_PARTNER_ENTERPRISE_INVENTORY_READ,
        tags=frozenset({ADMIN}),
        item=EnterpriseProxyCloneableEnterpriseItem,
    )
    """Find enterprises the partner can use as templates when provisioning customers."""

    get_enterprise_proxy_enterprises_with_property = ListCall(
        method="enterpriseProxy/getEnterpriseProxyEnterprisesWithProperty",
        request=GetEnterpriseProxyEnterprisesWithProperty,
        attributes=read("enterprise", "configuration", "partner", "platform"),
        tags=frozenset({ADMIN}),
        item=EnterpriseProxyEnterprisesWithPropertyItem,
    )
    """List managed enterprises that have the specified property."""
