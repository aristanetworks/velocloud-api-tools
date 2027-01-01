"""Operations for enterprise_proxy."""

from __future__ import annotations

from typing import final

from pyvelo.client.attributes import OperationAttributes, read
from pyvelo.client.endpoints import Call, Group, ListCall
from pyvelo.client.schemas.api_token import (
    ApiTokenId,
    ApiTokenRow,
    ApiTokenValue,
    CreatedApiToken,
    CreateUserApiToken,
)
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
    GetEnterpriseProxyApiTokens,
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
from pyvelo.core import RowsModifiedConfirmation


@final
class EnterpriseProxyGroup(Group):
    """The enterprise_proxy operations."""

    get_enterprise_proxy = Call(
        method="enterpriseProxy/getEnterpriseProxy",
        request=GetEnterpriseProxy,
        attributes=read("inventory"),
        result=EnterpriseProxyResult,
    )
    """Read partner identity, domain and contact details. Request gateway pool details
    or IDs through with_.
    """

    get_enterprise_proxies = ListCall(
        method="enterpriseProxy/getEnterpriseProxies",
        request=GetEnterpriseProxies,
        attributes=read("inventory"),
        item=EnterpriseProxyItem,
    )
    """List enterprise proxies with partner names, domains and identifiers."""

    get_enterprise_proxy_edges = ListCall(
        method="enterpriseProxy/getEnterpriseProxyEdges",
        request=GetEnterpriseProxyEdges,
        attributes=read("inventory"),
        item=EnterpriseProxyEdgeItem,
    )
    """List Edges across the partner's managed enterprises with their enterprise
    associations.
    """

    get_enterprise_proxy_enterprises = ListCall(
        method="enterpriseProxy/getEnterpriseProxyEnterprises",
        request=GetEnterpriseProxyEnterprises,
        attributes=read("inventory"),
        item=EnterpriseProxyEnterpriseItem,
    )
    """List enterprises managed by the partner. Request Edge counts to avoid loading
    full Edge records. Options also include configuration updates and service
    licenses.
    """

    get_enterprise_proxy_gateway_pools = ListCall(
        method="enterpriseProxy/getEnterpriseProxyGatewayPools",
        request=GetEnterpriseProxyGatewayPools,
        attributes=read("inventory"),
        item=EnterpriseProxyGatewayPoolItem,
    )
    """List partner gateway pools, optionally including member gateways and assigned
    enterprises.
    """

    get_enterprise_proxy_gateways = ListCall(
        method="enterpriseProxy/getEnterpriseProxyGateways",
        request=GetEnterpriseProxyGateways,
        attributes=read("inventory"),
        item=EnterpriseProxyGatewayItem,
    )
    """List the partner's gateways with their IP addresses, state and location."""

    get_enterprise_proxy_operator_profiles = ListCall(
        method="enterpriseProxy/getEnterpriseProxyOperatorProfiles",
        request=GetEnterpriseProxyOperatorProfiles,
        attributes=read("configuration"),
        item=EnterpriseProxyOperatorProfileItem,
    )
    """List the partner's operator profiles with software images and base configuration
    settings.
    """

    get_enterprise_proxy_property = Call(
        ignores_enterprise=True,
        method="enterpriseProxy/getEnterpriseProxyProperty",
        request=GetEnterpriseProxyProperty,
        attributes=read("configuration"),
        result=EnterpriseProxyPropertyResult,
    )
    """Read a partner property's value, data type and metadata.

    The VCO ignores the request's enterprise, so an enterprise's client refuses it.
    """

    get_enterprise_proxy_api_tokens = ListCall(
        method="enterpriseProxy/getApiTokens",
        request=GetEnterpriseProxyApiTokens,
        attributes=read("access"),
        item=ApiTokenRow,
    )
    """List the partner's API tokens: names, lifetimes and the users they are for."""

    create_enterprise_proxy_api_token = Call(
        method="enterpriseProxy/createApiToken",
        request=CreateUserApiToken,
        attributes=OperationAttributes(kind="access", effect="create"),
        result=CreatedApiToken,
    )
    """Create an API token for a partner user and return its ID. The VCO refuses a
    name it has used before at this level, even for a revoked token.
    """

    download_enterprise_proxy_api_token = Call(
        method="enterpriseProxy/downloadApiToken",
        request=ApiTokenId,
        attributes=OperationAttributes(kind="access", effect="action"),
        result=ApiTokenValue,
    )
    """Fetch the value of a newly created API token. The VCO gives it only once."""

    revoke_enterprise_proxy_api_token = Call(
        method="enterpriseProxy/revokeApiToken",
        request=ApiTokenId,
        attributes=OperationAttributes(kind="access", effect="delete"),
        result=RowsModifiedConfirmation,
    )
    """Revoke an API token by ID. It stops working at once."""

    get_enterprise_proxy_user = Call(
        method="enterpriseProxy/getEnterpriseProxyUser",
        request=GetEnterpriseProxyUser,
        attributes=read("access"),
        result=EnterpriseProxyUserResult,
    )
    """Look up a partner administrator's username, email, role and account status."""

    get_enterprise_proxy_users = ListCall(
        method="enterpriseProxy/getEnterpriseProxyUsers",
        request=GetEnterpriseProxyUsers,
        attributes=read("access"),
        item=EnterpriseProxyUserItem,
    )
    """List partner administrators with contact details, roles and account status."""

    get_enterprise_proxy_configurations = ListCall(
        method="enterpriseProxy/getEnterpriseProxyConfigurations",
        request=GetEnterpriseProxyConfigurations,
        attributes=read("configuration"),
        item=EnterpriseProxyConfigurationItem,
    )
    """List configuration profiles available to the partner, including names and
    descriptions.
    """

    get_enterprise_proxy_edge_inventory = ListCall(
        method="enterpriseProxy/getEnterpriseProxyEdgeInventory",
        request=GetEnterpriseProxyEdgeInventory,
        attributes=read("inventory"),
        item=EnterpriseProxyEdgeInventoryItem,
    )
    """Read partner Edge inventory grouped by enterprise with model, serial number and
    activation details.
    """

    get_enterprise_proxy_rate_limits = Call(
        method="enterpriseProxy/getEnterpriseProxyRateLimits",
        request=GetEnterpriseProxyRateLimits,
        attributes=read("inventory"),
        result=EnterpriseProxyRateLimitsResult,
    )
    """Read partner API limits on concurrent requests and requests per time window."""

    get_enterprise_proxy_services = ListCall(
        method="enterpriseProxy/getEnterpriseProxyServices",
        request=GetEnterpriseProxyServices,
        attributes=read("configuration"),
        item=EnterpriseProxyServiceItem,
    )
    """List partner network services with their types and configuration."""

    get_enterprise_proxy_capabilities = Call(
        method="enterpriseProxy/getEnterpriseProxyCapabilities",
        request=GetEnterpriseProxyCapabilities,
        attributes=read("inventory"),
        result=EnterpriseProxyCapabilitiesResult,
    )
    """Check which capabilities the VCO enables for the partner."""

    get_enterprise_proxy_cloneable_enterprises = ListCall(
        method="enterpriseProxy/getEnterpriseProxyCloneableEnterprises",
        request=GetEnterpriseProxyCloneableEnterprises,
        attributes=read("inventory"),
        item=EnterpriseProxyCloneableEnterpriseItem,
    )
    """Find enterprises the partner can use as templates when provisioning customers."""

    get_enterprise_proxy_enterprises_with_property = ListCall(
        method="enterpriseProxy/getEnterpriseProxyEnterprisesWithProperty",
        request=GetEnterpriseProxyEnterprisesWithProperty,
        attributes=read("configuration"),
        item=EnterpriseProxyEnterprisesWithPropertyItem,
    )
    """List managed enterprises that have the specified property."""
