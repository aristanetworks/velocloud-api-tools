"""Operations for edge."""

from __future__ import annotations

from typing import final

from pydantic import RootModel

from pyvelo.client.attributes import OperationAttributes, helper
from pyvelo.client.endpoints import (
    Call,
    Group,
    ListCall,
)
from pyvelo.client.exceptions import VcoEmptyResultError, VcoOperationError
from pyvelo.client.operations._tagging import (
    CONFIG,
    EDGE,
    PM_QOE,
)
from pyvelo.client.schemas.configuration import (
    EdgeConfiguration,
    EnterpriseConfigurationProfile,
)
from pyvelo.client.schemas.edge import (
    ClientVisibilityModeResult,
    CreateEdge,
    CreateEdgeResult,
    DeleteEdge,
    DisableEdgeBackHaul,
    DisableEdgeHub,
    DisableEdgeToEdgeBridge,
    EdgeCertificate,
    EdgeConfigurationModulesResult,
    EdgeGatewayAssignmentResult,
    EdgeSdwanPeerEntry,
    EnableEdgeBackHaul,
    EnableEdgeHub,
    EnableEdgeToEdgeBridge,
    GetClientVisibilityMode,
    GetEdge,
    GetEdgeCertificates,
    GetEdgeConfigurationModules,
    GetEdgeConfigurationStack,
    GetEdgeGatewayAssignmentsView,
    GetEdgeResult,
    GetEdgeSdwanPeers,
    GetHaInterfaces,
    GetInterconnectGateways,
    GetSecureDeviceSecretsOption,
    HaInterfaceItem,
    InterconnectGatewayItem,
    RequestEdgeHaFailover,
    SecureDeviceSecretsOptionResult,
)
from pyvelo.client.schemas.enterprise import EnterpriseServiceBase
from pyvelo.core import RowsModifiedConfirmation

GetEdgeConfigurationStackResult = tuple[
    EdgeConfiguration, EnterpriseConfigurationProfile
]

GetEdgeConfigurationStackResultModel = RootModel[GetEdgeConfigurationStackResult]


def stack_with_levels(
    stack: GetEdgeConfigurationStackResult,
) -> GetEdgeConfigurationStackResult:
    """Give every module of an edge's stack the config level of its layer.

    The edge's own configuration and every model inside it get the edge level,
    the profile's the profile level, as a configuration read with
    ``get_configuration`` has. The two are changed in place and returned.
    """
    return (stack[0].for_edge(), stack[1].for_profile())


@final
class EdgeGroup(Group):
    """The edge operations."""

    create_edge = Call(
        method="edge/edgeProvision",
        request=CreateEdge,
        attributes=OperationAttributes(
            entity="edge",
            kind="inventory",
            effect="create",
            topics=frozenset({"platform"}),
        ),
        tags=frozenset({EDGE}),
        result=CreateEdgeResult,
    )
    """Provision a new edge and return its ID and activation key."""

    _delete_edge = Call(
        method="edge/deleteEdge",
        request=DeleteEdge,
        attributes=OperationAttributes(
            entity="edge",
            kind="inventory",
            effect="delete",
            topics=frozenset({"platform"}),
            destructive=True,
            anchor="edge",
        ),
        tags=frozenset({EDGE}),
        result=RowsModifiedConfirmation,
    )

    @helper(
        OperationAttributes(
            entity="edge",
            kind="inventory",
            effect="delete",
            topics=frozenset({"platform"}),
            destructive=True,
            anchor="edge",
        )
    )
    async def delete_edge(self, request: DeleteEdge) -> None:
        """Delete an edge from the enterprise."""
        result = await self._delete_edge.send(request)
        if result.error:
            raise VcoOperationError("delete edge", result.error)

    _get_edge_configuration_stack = Call(
        method="edge/getEdgeConfigurationStack",
        request=GetEdgeConfigurationStack,
        attributes=OperationAttributes(
            entity="configuration",
            kind="configuration",
            effect="read",
            topics=frozenset({"platform"}),
        ),
        tags=frozenset({EDGE, CONFIG}),
        result=GetEdgeConfigurationStackResultModel,
    )

    @helper(
        OperationAttributes(
            entity="configuration",
            kind="configuration",
            effect="read",
            topics=frozenset({"platform"}),
        )
    )
    async def get_edge_configuration_stack(
        self, request: GetEdgeConfigurationStack
    ) -> GetEdgeConfigurationStackResult:
        """Get the full configuration stack for an edge.

        Returns the complete configuration profile (including all modules) of the
        specified Edge. The stack includes edge-specific overrides and the assigned
        enterprise profile. Each layer contains modules such as deviceSettings, QOS,
        firewall, and controlPlane. Useful for understanding the effective configuration
        an Edge receives and for diagnosing configuration conflicts across layers.

        Returns:
            Array of configuration profiles in stack order (edge-specific, enterprise
            profile), each containing their associated configuration modules. Every
            module has the config level of its layer, as one read with
            ``get_configuration`` has.
        """
        result = await self._get_edge_configuration_stack.send(request)
        return stack_with_levels(result.root)

    get_edge_sdwan_peers = ListCall(
        method="edge/getEdgeSDWANPeers",
        request=GetEdgeSdwanPeers,
        attributes=OperationAttributes(
            entity="peer", kind="status", effect="read", topics=frozenset({"overlay"})
        ),
        tags=frozenset({EDGE, PM_QOE}),
        item=EdgeSdwanPeerEntry,
    )
    """Get SD-WAN peers that have established overlay paths with an edge.

    Returns the list of SD-WAN peers (other edges and gateways) that have active
    VCMP (VeloCloud Multi-Path Protocol) tunnels with the specified edge. Optionally
    supports filtering and time interval parameters. Useful for understanding the
    overlay mesh topology, verifying peer-to-peer connectivity, and troubleshooting
    path establishment issues in the SD-WAN fabric.

    Returns:
        Array of SD-WAN peer objects, each containing peer edge/gateway identity,
        path count, path state, and associated link information"""

    get_edge = Call(
        attributes=OperationAttributes(
            entity="edge",
            kind="inventory",
            effect="read",
            topics=frozenset({"platform"}),
            anchor="edge",
        ),
        method="edge/getEdge",
        request=GetEdge,
        result=GetEdgeResult,
        tags=frozenset({EDGE}),
    )
    """Get comprehensive details for a specific SD-WAN edge.

    Retrieves the specified Edge with optional related entities. Supports queries by
    Edge ID and can include site location data, WAN link details, configuration
    profiles, and recent link activity. The edge object contains core attributes
    such as name, model, software version, activation state, HA mode, serial number,
    and current service state (CONNECTED, DEGRADED, etc.). This is the primary
    method for inspecting a single edge's full state.

    Returns:
        Edge object with core attributes (name, model, softwareVersion, edgeState,
        serviceState, haState, serialNumber, etc.) plus optionally resolved site,
        links, and configuration data"""

    get_edge_gateway_assignment_view = Call(
        method="edge/getEdgeGatewayAssignmentsView",
        request=GetEdgeGatewayAssignmentsView,
        attributes=OperationAttributes(
            entity="gateway",
            kind="inventory",
            effect="read",
            topics=frozenset({"platform"}),
        ),
        tags=frozenset({EDGE, CONFIG}),
        result=EdgeGatewayAssignmentResult,
    )
    """Get the gateway assignments view for an edge.

    Returns the complete gateway assignment information for the specified edge,
    including primary, secondary, and super gateway assignments across all segments.
    In the VeloCloud SD-WAN architecture, edges connect to gateways for cloud-based
    traffic routing, multi-path optimization, and access to Non-VeloCloud Sites
    (NVS). This view shows which gateways are assigned to the edge and their roles.
    Useful for understanding an edge's gateway topology, troubleshooting gateway
    connectivity, and verifying gateway redundancy.

    Returns:
        Gateway assignment details including primary, secondary, and super gateway
        assignments with gateway names, IPs, roles, and per-segment assignment
        information"""

    get_edge_configuration_modules = Call(
        method="edge/getEdgeConfigurationModules",
        request=GetEdgeConfigurationModules,
        attributes=OperationAttributes(
            entity="module",
            kind="configuration",
            effect="read",
            topics=frozenset({"platform"}),
        ),
        tags=frozenset({EDGE, CONFIG}),
        result=EdgeConfigurationModulesResult,
    )
    """Get the effective (composite) configuration modules for an edge.

    Returns the reconciled configuration modules for the specified Edge in precisely
    the same format that those modules are dispatched to the Edge. This method
    merges elements from the various profile-level and edge-level modules that
    comprise an Edge's configuration stack. For example, the effective set of
    firewall rules is determined by concatenating rules from the profile-level and
    edge-level firewall modules. Useful for understanding exactly what configuration
    an Edge is running, without needing to manually merge the stack layers.

    Returns:
        Composite configuration modules reflecting the effective merged
        configuration, including deviceSettings, QOS, firewall, controlPlane, and
        other module types"""

    get_client_visibility_mode = Call(
        method="edge/getClientVisibilityMode",
        request=GetClientVisibilityMode,
        attributes=OperationAttributes(
            entity="enterprise",
            kind="inventory",
            effect="read",
            topics=frozenset({"platform"}),
        ),
        tags=frozenset({EDGE}),
        result=ClientVisibilityModeResult,
    )
    """Get the client visibility mode setting for an edge.

    Retrieves the current client visibility mode for the specified edge, which
    controls how the edge identifies and reports on individual client devices behind
    it. The mode determines whether traffic statistics and flow data are aggregated
    or broken down by individual client IP/MAC address. Useful for understanding the
    granularity of per-client monitoring and troubleshooting flow visibility
    settings.

    Returns:
        Client visibility mode setting (e.g., IP_ADDRESS, MAC_ADDRESS, or NONE)"""

    get_ha_interfaces = ListCall(
        method="edge/getHaInterfaces",
        request=GetHaInterfaces,
        attributes=OperationAttributes(
            entity="interface",
            kind="status",
            effect="read",
            topics=frozenset({"platform"}),
        ),
        tags=frozenset({EDGE}),
        item=HaInterfaceItem,
    )
    """Get High Availability (HA) status and interface details for an edge.

    Retrieves the HA state for the specified edge, including information about both
    the active and standby appliances in an HA pair. Returns interface-level details
    such as IP addresses, MAC addresses, and link status for each HA member. Useful
    for monitoring HA failover readiness, verifying HA pairing, and troubleshooting
    HA synchronization issues.

    Returns:
        HA interface details including active/standby status, IP addresses, MAC
        addresses, and link state for each HA member"""

    _request_edge_ha_failover = Call(
        method="edge/edgeRequestEdgeHaFailover",
        request=RequestEdgeHaFailover,
        attributes=OperationAttributes(
            entity="edge",
            kind="action",
            effect="action",
            topics=frozenset({"platform"}),
            destructive=True,
            anchor="edge",
        ),
        tags=frozenset({EDGE}),
        result=RowsModifiedConfirmation,
    )

    @helper(
        OperationAttributes(
            entity="edge",
            kind="action",
            effect="action",
            topics=frozenset({"platform"}),
            destructive=True,
            anchor="edge",
        )
    )
    async def request_edge_ha_failover(self, request: RequestEdgeHaFailover) -> None:
        """Trigger an HA failover on an edge, promoting the standby to active.

        Instructs the VCO to initiate an HA failover for the specified edge. The current
        active appliance transitions to standby and the standby appliance becomes
        active. The edge must have HA configured and a healthy standby peer. This is a
        destructive operation that causes a brief traffic interruption during the
        switchover.

        Raises:
            VcoOperationError: If the failover request fails (e.g. no HA peer, edge
                offline).
        """
        result = await self._request_edge_ha_failover.send(request)
        if result.error:
            raise VcoOperationError("request edge HA failover", result.error)

    get_interconnect_gateways = ListCall(
        method="edge/getInterconnectGateways",
        request=GetInterconnectGateways,
        attributes=OperationAttributes(
            entity="gateway",
            kind="inventory",
            effect="read",
            topics=frozenset({"platform"}),
        ),
        tags=frozenset({EDGE}),
        item=InterconnectGatewayItem,
    )
    """Get interconnect gateways available to an enterprise.

    Returns the list of gateways that support interconnect functionality for the
    specified enterprise. Interconnect gateways enable connectivity between
    different VeloCloud network segments or between VeloCloud and external networks
    via gateway-based interconnection points. Useful for understanding which
    gateways support multi-segment or cross-network routing and for planning
    interconnect topology.

    Returns:
        Array of interconnect gateway objects with gateway identity, location,
        capabilities, and interconnect configuration details"""

    get_secure_device_secrets_option = ListCall(
        method="edge/getSecureDeviceSecretsOption",
        request=GetSecureDeviceSecretsOption,
        attributes=OperationAttributes(
            entity="enterprise",
            kind="inventory",
            effect="read",
            topics=frozenset({"platform"}),
        ),
        tags=frozenset({EDGE}),
        item=SecureDeviceSecretsOptionResult,
    )
    """Get the secure device secrets option status for an edge.

    Retrieves whether the secure device secrets feature is enabled or disabled for
    the specified edge. When enabled, sensitive configuration data such as PSK keys,
    RADIUS secrets, and other credentials are encrypted and stored securely on the
    edge appliance using a TPM (Trusted Platform Module) or software-based
    encryption. Useful for auditing security posture and compliance across the
    SD-WAN deployment.

    Returns:
        Secure device secrets configuration including enabled/disabled status"""

    get_edge_certificates = ListCall(
        method="edge/getEdgeCertificates",
        request=GetEdgeCertificates,
        attributes=OperationAttributes(
            entity="certificate",
            kind="inventory",
            effect="read",
            topics=frozenset({"security"}),
        ),
        tags=frozenset({EDGE}),
        item=EdgeCertificate,
    )
    """Get PKI certificates for a SINGLE specific edge.

    Returns the list of PKI certificates associated with one edge. Each
    certificate includes validity dates (validFrom, validTo), subject key ID, serial
    number, and fingerprints. Use validTo to identify certificates approaching
    expiration.

    IMPORTANT — when to use:
    - Use ONLY when you already know the specific edge_id and only need
      that one edge's certificates.
    - For ANY question that spans multiple edges or "all edges" (e.g.
      "edges with certificates expiring in N days", auditing the whole
      enterprise, finding renewals due) DO NOT fan out one call per edge.
      Use `get_enterprise_edges(with=["certificates"])` instead — it
      returns every edge plus its certificates in a single paginated
      response and is dramatically faster and more reliable.

    Returns:
        Array of edge certificate objects with validity period, key identifiers,
        serial number, and fingerprint information"""

    enable_edge_hub = Call(
        method="edge/enableEdgeForEdgeHub",
        request=EnableEdgeHub,
        attributes=OperationAttributes(
            entity="network_service",
            kind="configuration",
            effect="update",
            topics=frozenset({"services"}),
        ),
        result=EnterpriseServiceBase,
    )
    """Designate an edge as a VPN hub on a profile segment."""

    enable_edge_to_edge_bridge = Call(
        method="edge/enableEdgeForEdgeToEdgeBridge",
        request=EnableEdgeToEdgeBridge,
        attributes=OperationAttributes(
            entity="network_service",
            kind="configuration",
            effect="update",
            topics=frozenset({"services"}),
        ),
        result=EnterpriseServiceBase,
    )
    """Designate an edge hub as a site-to-site bridge on a profile segment."""

    enable_edge_backhaul = Call(
        method="edge/enableEdgeForBackHaul",
        request=EnableEdgeBackHaul,
        attributes=OperationAttributes(
            entity="network_service",
            kind="configuration",
            effect="update",
            topics=frozenset({"services"}),
        ),
        result=EnterpriseServiceBase,
    )
    """Designate an edge hub for backhaul on a profile segment."""

    _disable_edge_hub = Call(
        method="edge/disableEdgeForEdgeHub",
        request=DisableEdgeHub,
        attributes=OperationAttributes(
            entity="network_service",
            kind="configuration",
            effect="update",
            topics=frozenset({"services"}),
        ),
        result=RowsModifiedConfirmation,
    )

    @helper(
        OperationAttributes(
            entity="network_service",
            kind="configuration",
            effect="update",
            topics=frozenset({"services"}),
        )
    )
    async def disable_edge_hub(self, request: DisableEdgeHub) -> None:
        """Remove VPN hub designation from an edge on a profile segment.

        An Edge that is not a hub there is answered with ``null``; that is
        returned as ``None`` too.
        """
        try:
            await self._disable_edge_hub.send(request)
        except VcoEmptyResultError:
            return

    _disable_edge_to_edge_bridge = Call(
        method="edge/disableEdgeForEdgeToEdgeBridge",
        request=DisableEdgeToEdgeBridge,
        attributes=OperationAttributes(
            entity="network_service",
            kind="configuration",
            effect="update",
            topics=frozenset({"services"}),
        ),
        result=EnterpriseServiceBase,
    )

    @helper(
        OperationAttributes(
            entity="network_service",
            kind="configuration",
            effect="update",
            topics=frozenset({"services"}),
        )
    )
    async def disable_edge_to_edge_bridge(
        self, request: DisableEdgeToEdgeBridge
    ) -> EnterpriseServiceBase | None:
        """Remove site-to-site bridge designation from an edge on a profile segment.

        ``None`` when the VCO answers ``null``: the Edge has no hub service there.
        """
        try:
            return await self._disable_edge_to_edge_bridge.send(request)
        except VcoEmptyResultError:
            return None

    _disable_edge_backhaul = Call(
        method="edge/disableEdgeForBackHaul",
        request=DisableEdgeBackHaul,
        attributes=OperationAttributes(
            entity="network_service",
            kind="configuration",
            effect="update",
            topics=frozenset({"services"}),
        ),
        result=EnterpriseServiceBase,
    )

    @helper(
        OperationAttributes(
            entity="network_service",
            kind="configuration",
            effect="update",
            topics=frozenset({"services"}),
        )
    )
    async def disable_edge_backhaul(
        self, request: DisableEdgeBackHaul
    ) -> EnterpriseServiceBase | None:
        """Remove backhaul designation from an edge on a profile segment.

        ``None`` when the VCO answers ``null``: the Edge has no hub service there.
        """
        try:
            return await self._disable_edge_backhaul.send(request)
        except VcoEmptyResultError:
            return None
