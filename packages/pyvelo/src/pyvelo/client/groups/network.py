"""Operations for network."""

from __future__ import annotations

from typing import final

from pyvelo.client.attributes import OperationAttributes, read
from pyvelo.client.endpoints import Call, Group, ListCall
from pyvelo.client.schemas.api_token import (
    ApiTokenId,
    ApiTokenValue,
    CreateApiToken,
    CreatedApiToken,
    RefreshApiToken,
)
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
from pyvelo.core import RowsModifiedConfirmation


@final
class NetworkGroup(Group):
    """The network operations."""

    get_network_enterprises = ListCall(
        method="network/getNetworkEnterprises",
        request=GetNetworkEnterprises,
        attributes=read("inventory"),
        item=GetNetworkEnterprisesResultItem,
    )
    """List all enterprises in the network (operator-level view)."""

    get_network_api_tokens = ListCall(
        method="network/getApiTokens",
        request=GetNetworkApiTokens,
        attributes=read("access"),
        item=GetNetworkApiTokensResultItem,
    )
    """List network API token names and lifetimes."""

    create_network_api_token = Call(
        method="network/createApiToken",
        request=CreateApiToken,
        attributes=OperationAttributes(kind="access", effect="create"),
        result=CreatedApiToken,
    )
    """Create an API token for an operator user and return its ID. The VCO refuses a
    name it has used before at this level, even for a revoked token.
    """

    download_network_api_token = Call(
        method="network/downloadApiToken",
        request=ApiTokenId,
        attributes=OperationAttributes(kind="access", effect="action"),
        result=ApiTokenValue,
    )
    """Fetch the value of a newly created API token. The VCO gives it only once."""

    revoke_network_api_token = Call(
        method="network/revokeApiToken",
        request=ApiTokenId,
        attributes=OperationAttributes(kind="access", effect="delete"),
        result=RowsModifiedConfirmation,
    )
    """Revoke an API token by ID. It stops working at once."""

    refresh_network_api_token = Call(
        method="network/refreshApiToken",
        request=RefreshApiToken,
        attributes=OperationAttributes(kind="access", effect="action"),
        result=ApiTokenValue,
    )
    """Replace the value of an operator's API token and start its lifetime again. The
    old value stops working at once.
    """

    get_eligible_replacement_gateways = ListCall(
        method="network/getEligibleReplacementGateways",
        request=GetEligibleReplacementGateways,
        attributes=read("inventory"),
        item=GetEligibleReplacementGatewaysResultItem,
    )
    """Find replacement gateways that meet the requested eligibility criteria."""

    get_network_cloneable_enterprises = ListCall(
        method="network/getNetworkCloneableEnterprises",
        request=GetNetworkCloneableEnterprises,
        attributes=read("inventory"),
        item=GetNetworkCloneableEnterprisesResultItem,
    )
    """List enterprises available as cloning templates at the network level."""

    get_network_configurations = ListCall(
        method="network/getNetworkConfigurations",
        request=GetNetworkConfigurations,
        attributes=read("configuration"),
        item=GetNetworkConfigurationsResultItem,
    )
    """List operator profiles with software images and default Edge settings. Include
    refs for links to network services.
    """

    get_network_gateway_pools = ListCall(
        method="network/getNetworkGatewayPools",
        request=GetNetworkGatewayPools,
        attributes=read("inventory"),
        item=GetNetworkGatewayPoolsResultItem,
    )
    """List network gateway pools, optionally including member gateways and assigned
    enterprises.
    """

    get_network_gateways = ListCall(
        method="network/getNetworkGateways",
        request=GetNetworkGateways,
        attributes=read("inventory"),
        item=GetNetworkGatewaysResultItem,
    )
    """List network gateways with IP addresses, state and location."""

    get_network_operator_users = ListCall(
        method="network/getNetworkOperatorUsers",
        request=GetNetworkOperatorUsers,
        attributes=read("access"),
        item=GetNetworkOperatorUsersResultItem,
    )
    """List network operator accounts with roles and contact details."""
