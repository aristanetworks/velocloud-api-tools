"""Operations for network."""

from __future__ import annotations

from typing import final

from pyvelo.client.attributes import (
    API_TOKEN_ACCESS_READ,
    ENTERPRISE_INVENTORY_READ,
    GATEWAY_INVENTORY_READ,
    PROFILE_CONFIGURATION_READ,
    USER_ACCESS_READ,
    read,
)
from pyvelo.client.endpoints import Group, ListCall
from pyvelo.client.schemas.network import (
    GetEligibleReplacementGateways,
    GetEligibleReplacementGatewaysResultItem,
    GetNetworkApiTokens,
    GetNetworkApiTokensResultItem,
    GetNetworkCloneableEnterprises,
    GetNetworkCloneableEnterprisesResultItem,
    GetNetworkConfigurations,
    GetNetworkConfigurationsResultItem,
    GetNetworkEnterprises,
    GetNetworkEnterprisesResultItem,
    GetNetworkGatewayPools,
    GetNetworkGatewayPoolsResultItem,
    GetNetworkGateways,
    GetNetworkGatewaysResultItem,
    GetNetworkOperatorUsers,
    GetNetworkOperatorUsersResultItem,
)
from pyvelo.client.tags import SYSTEM


@final
class NetworkGroup(Group):
    """The network operations."""

    get_network_enterprises = ListCall(
        method="network/getNetworkEnterprises",
        request=GetNetworkEnterprises,
        attributes=ENTERPRISE_INVENTORY_READ,
        tags=frozenset({SYSTEM}),
        item=GetNetworkEnterprisesResultItem,
    )
    """List all enterprises in the network (operator-level view)."""

    get_network_api_tokens = ListCall(
        method="network/getApiTokens",
        request=GetNetworkApiTokens,
        attributes=API_TOKEN_ACCESS_READ,
        tags=frozenset({SYSTEM}),
        item=GetNetworkApiTokensResultItem,
    )
    """List network API token names and lifetimes."""

    get_eligible_replacement_gateways = ListCall(
        method="network/getEligibleReplacementGateways",
        request=GetEligibleReplacementGateways,
        attributes=GATEWAY_INVENTORY_READ,
        tags=frozenset({SYSTEM}),
        item=GetEligibleReplacementGatewaysResultItem,
    )
    """Find replacement gateways that meet the requested eligibility criteria."""

    get_network_cloneable_enterprises = ListCall(
        method="network/getNetworkCloneableEnterprises",
        request=GetNetworkCloneableEnterprises,
        attributes=ENTERPRISE_INVENTORY_READ,
        tags=frozenset({SYSTEM}),
        item=GetNetworkCloneableEnterprisesResultItem,
    )
    """List enterprises available as cloning templates at the network level."""

    get_network_configurations = ListCall(
        method="network/getNetworkConfigurations",
        request=GetNetworkConfigurations,
        attributes=PROFILE_CONFIGURATION_READ,
        tags=frozenset({SYSTEM}),
        item=GetNetworkConfigurationsResultItem,
    )
    """List operator profiles with software images and default Edge settings. Include
    refs for links to network services.
    """

    get_network_gateway_pools = ListCall(
        method="network/getNetworkGatewayPools",
        request=GetNetworkGatewayPools,
        attributes=read("gateway_pool", "inventory", "platform"),
        tags=frozenset({SYSTEM}),
        item=GetNetworkGatewayPoolsResultItem,
    )
    """List network gateway pools, optionally including member gateways and assigned
    enterprises.
    """

    get_network_gateways = ListCall(
        method="network/getNetworkGateways",
        request=GetNetworkGateways,
        attributes=GATEWAY_INVENTORY_READ,
        tags=frozenset({SYSTEM}),
        item=GetNetworkGatewaysResultItem,
    )
    """List network gateways with IP addresses, state and location."""

    get_network_operator_users = ListCall(
        method="network/getNetworkOperatorUsers",
        request=GetNetworkOperatorUsers,
        attributes=USER_ACCESS_READ,
        tags=frozenset({SYSTEM}),
        item=GetNetworkOperatorUsersResultItem,
    )
    """List network operator accounts with roles and contact details."""
