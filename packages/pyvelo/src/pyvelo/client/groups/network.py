"""Operations for network."""

from __future__ import annotations

from typing import final

from pyvelo.client.attributes import OperationAttributes
from pyvelo.client.endpoints import Group, ListCall
from pyvelo.client.operations._tagging import SYSTEM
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


@final
class NetworkGroup(Group):
    """The network operations."""

    get_network_enterprises = ListCall(
        method="network/getNetworkEnterprises",
        request=GetNetworkEnterprises,
        attributes=OperationAttributes(
            entity="enterprise",
            kind="inventory",
            effect="read",
            topics=frozenset({"platform"}),
        ),
        tags=frozenset({SYSTEM}),
        item=GetNetworkEnterprisesResultItem,
    )
    """List all enterprises in the network (operator-level view)."""

    get_network_api_tokens = ListCall(
        method="network/getApiTokens",
        request=GetNetworkApiTokens,
        attributes=OperationAttributes(
            entity="api_token",
            kind="access",
            effect="read",
            topics=frozenset({"access"}),
        ),
        tags=frozenset({SYSTEM}),
        item=GetNetworkApiTokensResultItem,
    )
    """Get all API tokens provisioned at the network (operator) level.

    Returns all API tokens created within the specified network/operator context.
    These are operator-level tokens that provide programmatic access to VCO API
    methods available to operator administrators. Each token record includes name,
    creation date, expiration, and associated user. Useful for auditing
    operator-level API access and managing token lifecycle for automation systems.

    Returns:
        Array of API token objects with name, creation date, expiration, associated
        user, and status"""

    get_eligible_replacement_gateways = ListCall(
        method="network/getEligibleReplacementGateways",
        request=GetEligibleReplacementGateways,
        attributes=OperationAttributes(
            entity="gateway",
            kind="inventory",
            effect="read",
            topics=frozenset({"platform"}),
        ),
        tags=frozenset({SYSTEM}),
        item=GetEligibleReplacementGatewaysResultItem,
    )
    """Get gateways eligible to replace a specific gateway.

    Returns a list of gateways that are similar to the specified gateway with
    respect to roles and gateway pool assignments, making them suitable
    replacements. This is used during gateway decommissioning, maintenance, or
    capacity rebalancing to identify which other gateways can take over the
    workload. Useful for planning gateway replacements and ensuring continuity of
    service during infrastructure changes.

    Returns:
        Array of eligible replacement gateway objects with matching roles, pool
        memberships, and capacity information"""

    get_network_cloneable_enterprises = ListCall(
        method="network/getNetworkCloneableEnterprises",
        request=GetNetworkCloneableEnterprises,
        attributes=OperationAttributes(
            entity="enterprise",
            kind="inventory",
            effect="read",
            topics=frozenset({"platform"}),
        ),
        tags=frozenset({SYSTEM}),
        item=GetNetworkCloneableEnterprisesResultItem,
    )
    """Get all enterprises on the network that can serve as templates for cloning.

    Returns all cloneable enterprises on the specified network, including delegation
    information. Cloning an enterprise creates a new enterprise with identical
    configuration profiles, services, and settings, which accelerates customer
    onboarding. This operator-level method shows all enterprises across the network
    that are eligible to be used as clone sources. Useful for identifying enterprise
    templates when provisioning new customers at the operator level.

    Returns:
        Array of cloneable enterprise objects with enterprise details and delegation
        information"""

    get_network_configurations = ListCall(
        method="network/getNetworkConfigurations",
        request=GetNetworkConfigurations,
        attributes=OperationAttributes(
            entity="profile",
            kind="configuration",
            effect="read",
            topics=frozenset({"platform"}),
        ),
        tags=frozenset({SYSTEM}),
        item=GetNetworkConfigurationsResultItem,
    )
    """Get all operator configuration profiles (software images) on the network.

    Returns all operator configuration profiles associated with the network.
    Operator profiles define the base-layer software image, default device settings,
    and feature availability for edges. These profiles are assigned to enterprises
    and serve as the foundation of the configuration inheritance hierarchy. This
    method does not return templates. Optionally includes refs (associations with
    network services). Useful for reviewing available software images and
    operator-level configuration options.

    Returns:
        Array of operator configuration profile objects with name, software version,
        and optionally refs (network service associations)"""

    get_network_gateway_pools = ListCall(
        method="network/getNetworkGatewayPools",
        request=GetNetworkGatewayPools,
        attributes=OperationAttributes(
            entity="gateway_pool",
            kind="inventory",
            effect="read",
            topics=frozenset({"platform"}),
        ),
        tags=frozenset({SYSTEM}),
        item=GetNetworkGatewayPoolsResultItem,
    )
    """Get all gateway pools on the network.

    Returns all gateway pools associated with the specified network. Gateway pools
    are logical groupings of VeloCloud gateways that enable geographic or functional
    partitioning of gateway resources. Pools can optionally include their member
    gateways and the enterprises assigned to each pool. Partners and enterprises are
    assigned to specific gateway pools to control which gateways handle their
    traffic. Useful for understanding the gateway infrastructure topology and
    pool-to-enterprise/partner mappings.

    Returns:
        Array of gateway pool objects with pool name, member gateways, and
        enterprise assignments"""

    get_network_gateways = ListCall(
        method="network/getNetworkGateways",
        request=GetNetworkGateways,
        attributes=OperationAttributes(
            entity="gateway",
            kind="inventory",
            effect="read",
            topics=frozenset({"platform"}),
        ),
        tags=frozenset({SYSTEM}),
        item=GetNetworkGatewaysResultItem,
    )
    """Get all gateways on the network.

    Returns all VeloCloud gateways associated with the specified network. Gateways
    are infrastructure nodes deployed in cloud PoPs or on-premise locations that
    provide traffic routing, multi-path optimization, and connectivity to
    Non-VeloCloud Sites for SD-WAN edges. Each gateway includes its operational
    state, IP addresses, software version, and pool membership. Useful for
    monitoring the complete gateway infrastructure, checking gateway health, and
    planning capacity.

    Returns:
        Array of gateway objects with name, IP addresses, state, software version,
        location, and pool membership"""

    get_network_operator_users = ListCall(
        method="network/getNetworkOperatorUsers",
        request=GetNetworkOperatorUsers,
        attributes=OperationAttributes(
            entity="user", kind="access", effect="read", topics=frozenset({"access"})
        ),
        tags=frozenset({SYSTEM}),
        item=GetNetworkOperatorUsersResultItem,
    )
    """Get all operator admin users on the network.

    Returns all operator-level administrator users associated with the specified
    network. Operator users have the highest level of access on the VCO and can
    manage all aspects of the platform including gateways, partners, enterprises,
    system properties, and software images. Each user includes username, email,
    role, and login status. Useful for auditing operator-level access and managing
    platform administrator accounts.

    Returns:
        Array of operator user objects with username, email, role, isActive, and
        lastLogin"""
