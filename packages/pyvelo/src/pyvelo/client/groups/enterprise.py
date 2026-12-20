"""Operations for enterprise."""

from __future__ import annotations

# ruff: noqa: TC001  # The catalog resolves helper annotations at runtime.
from typing import TYPE_CHECKING, cast, final

from pydantic import MISSING

from pyvelo.client.attributes import (
    ALERT_CONFIGURATION_READ,
    API_TOKEN_ACCESS_READ,
    APP_CATALOG_READ,
    CONFIGURATION_READ,
    ENTERPRISE_INVENTORY_READ,
    PLATFORM_MIGRATION_STATUS_READ,
    PROFILE_CONFIGURATION_READ,
    PROPERTY_CONFIGURATION_READ,
    ROUTE_CONFIGURATION_READ,
    USER_ACCESS_READ,
    OperationAttributes,
    read,
)
from pyvelo.client.endpoints import (
    COUNT_RESULT,
    Call,
    CountedRead,
    ExpandedRead,
    Group,
    ListCall,
    PagedRead,
    shaped,
)
from pyvelo.client.enums.edge import EdgeField, GetEdgesWith
from pyvelo.client.exceptions import (
    VcoEmptyResultError,
)
from pyvelo.client.filters.report import Reported, report_or_none
from pyvelo.client.filters.translate import Split, item_keys, local_names, split
from pyvelo.client.schemas.configuration import EnterpriseConfigurationProfile
from pyvelo.client.schemas.enterprise import (
    EDGE_LINK_FILTERS,
    AnyEnterpriseService,
    AnyObjectGroup,
    AuthMigrationStatusResult,
    CustomApp,
    DeleteEnterpriseNetworkSegment,
    DeleteEnterpriseService,
    DeleteObjectGroup,
    DisableClusterBackHaul,
    DisableClusterHub,
    DisableClusterToEdgeBridge,
    EnableClusterBackHaul,
    EnableClusterHub,
    EnableClusterToEdgeBridge,
    EnterpriseAddressResult,
    EnterpriseAlertConfigurationResult,
    EnterpriseAllAlertsRecipientsResult,
    EnterpriseApiTokenResult,
    EnterpriseCapabilitiesResult,
    EnterpriseDefaultOperatorConfigurationResult,
    EnterpriseDistributedCostCalculationResult,
    EnterpriseEdgeLink,
    EnterpriseGatewayHandoffResult,
    EnterpriseMaximumSegmentsResult,
    EnterpriseOperatorConfigurationResult,
    EnterprisePropertyResult,
    EnterpriseRateLimitsResult,
    EnterpriseResult,
    EnterpriseRouteConfigurationResult,
    EnterpriseRouteTableResult,
    EnterpriseSecurityObjectResult,
    EnterpriseServiceBase,
    EnterpriseServiceSummary,
    EnterprisesMissingGatewayResult,
    EnterpriseSpecificOperatorConfigurationsResult,
    EnterprisesWithPropertyResult,
    EnterpriseUseNsdPolicyResult,
    EnterpriseUser,
    GetAuthMigrationStatus,
    GetEnterprise,
    GetEnterpriseAddresses,
    GetEnterpriseAlertConfigurations,
    GetEnterpriseAllAlertsRecipients,
    GetEnterpriseApiTokens,
    GetEnterpriseCapabilities,
    GetEnterpriseCustomApps,
    GetEnterpriseDefaultOperatorConfiguration,
    GetEnterpriseDistributedCostCalculation,
    GetEnterpriseEdgeList,
    GetEnterpriseEdgeListItem,
    GetEnterpriseEdges,
    GetEnterpriseEdgesItem,
    GetEnterpriseGatewayHandoff,
    GetEnterpriseMaximumSegments,
    GetEnterpriseNetworkSegments,
    GetEnterpriseNsdConfigurationResult,
    GetEnterpriseOperatorConfiguration,
    GetEnterprisePrivateNetworks,
    GetEnterpriseProperty,
    GetEnterpriseRateLimits,
    GetEnterpriseRouteConfiguration,
    GetEnterpriseRouteTable,
    GetEnterpriseSecurityObjects,
    GetEnterpriseServices,
    GetEnterprisesMissingGateway,
    GetEnterpriseSpecificOperatorConfigurations,
    GetEnterprisesWithProperty,
    GetEnterpriseUseNsdPolicy,
    GetEnterpriseUsers,
    GetNsdConfiguration,
    GetObjectGroups,
    InsertEnterpriseNetworkSegment,
    InsertEnterpriseService,
    InsertObjectGroup,
    NetworkSegment,
    PrivateNetwork,
    UpdateObjectGroup,
)
from pyvelo.client.schemas.event import EnterpriseAlertItem, GetEnterpriseAlertsList
from pyvelo.client.schemas.profiles import GetEnterpriseConfigurations
from pyvelo.client.tags import (
    ADMIN,
    COMMON,
    CONFIG,
    EDGE,
    EVENTS,
    PM_HEALTH,
    PM_QOE,
    SECURITY,
    DomainTag,
)
from pyvelo.core import InsertionConfirmation, RowsModifiedConfirmation
from pyvelo.core.base import ApiFilterTree
from pyvelo.core.filters import Filter

if TYPE_CHECKING:
    from pyvelo.client.filters.spec import FilterSpec


def _edge_request(
    request: GetEnterpriseEdges,
    plan: Split[ApiFilterTree],
    spec: FilterSpec[ApiFilterTree],
) -> GetEnterpriseEdges:
    """*request* carrying the VCO's part of *plan* and the keys pyvelo's part reads."""
    request = plan.request(request)
    if request.fields_needed is MISSING:
        return request
    keys = item_keys(local_names(plan.report), spec, GetEnterpriseEdgesItem)
    needed = [f for f in map(EdgeField, keys) if f not in request.fields_needed]
    if not needed:
        return request
    return request.model_copy(
        update={"fields_needed": [*request.fields_needed, *needed]}
    )


def _with_links(request: GetEnterpriseEdges) -> GetEnterpriseEdges:
    with_ = [] if request.with_ is MISSING else request.with_
    if GetEdgesWith.LINKS in with_:
        return request
    return request.model_copy(update={"with_": [*with_, GetEdgesWith.LINKS]})


def _link_filters(_request: GetEnterpriseEdges) -> FilterSpec[ApiFilterTree]:
    return EDGE_LINK_FILTERS


_EDGE_INVENTORY_READ = read("edge", "inventory", "platform")
_EDGE_TAGS: frozenset[DomainTag] = frozenset(
    {EDGE, PM_QOE, PM_HEALTH, CONFIG, SECURITY}
)

_NETWORK_SERVICE_CONFIGURATION_READ = read(
    "network_service", "configuration", "services"
)
_OBJECT_GROUP_CONFIGURATION_READ = read("object_group", "configuration", "security")


_NETWORK_SERVICE_CONFIGURATION_UPDATE = OperationAttributes(
    entity="network_service",
    kind="configuration",
    effect="update",
    topics=frozenset({"services"}),
)


@final
class EnterpriseGroup(Group):
    """The enterprise operations."""

    get_enterprise_edges = PagedRead(
        attributes=_EDGE_INVENTORY_READ,
        method="enterprise/getEnterpriseEdges",
        request=GetEnterpriseEdges,
        item=GetEnterpriseEdgesItem,
        prepare=_edge_request,
        tags=_EDGE_TAGS,
    )
    """List the enterprise's Edge appliances with optional detail includes.

    Each Edge record holds identification, activation state, software version,
    HA configuration and operational state; ``with_`` on the request adds site,
    WAN links, licenses or the assigned profile. Without an ``edge_state``
    condition the read skips never-activated edges; pass ``EVERY_EDGE_STATE`` to
    read them all. The VCO applies what it can of *filters* and *sort*; pyvelo
    applies the rest and records the split as the read's ``filter_report``, with
    *quick_search*, which is matched literally."""

    get_enterprise_edge_links = ExpandedRead(
        attributes=read("link", "inventory", "overlay"),
        method="enterprise/getEnterpriseEdges",
        request=GetEnterpriseEdges,
        row=GetEnterpriseEdgesItem,
        expand=EnterpriseEdgeLink.of_edge,
        adjust=_with_links,
        spec=_link_filters,
        prepare=_edge_request,
        tags=_EDGE_TAGS,
    )
    """The WAN links of the enterprise's edges, one item per link with its edge.

    Reads ``enterprise/getEnterpriseEdges`` with ``links`` added to ``with_``;
    edges without links yield nothing. ``scanned`` counts edges, ``matched``
    links, and ``collect`` cut inside an edge's links reports truncation.
    *filters* and *sort* on edge fields split as in the edge read, ``edge_state``
    default included; those on link fields are applied to each link here."""

    get_enterprise_edge_list = CountedRead(
        attributes=_EDGE_INVENTORY_READ,
        method="enterprise/getEnterpriseEdgeList",
        request=GetEnterpriseEdgeList,
        item=GetEnterpriseEdgeListItem,
        count=COUNT_RESULT,
        tags=_EDGE_TAGS,
    )
    """List Edge appliances using the UI-oriented edge-list endpoint.

    This endpoint supports a broader ``with_`` enum than
    ``enterprise/getEnterpriseEdges`` and returns pruned edge objects intended
    for inventory-style lists. The VCO applies what it can of *filters* and
    *sort*, ``id`` breaking ties; pyvelo applies the rest and records the split as
    the read's ``filter_report``, with *quick_search*, which is matched literally."""

    get_enterprise_configurations = ListCall(
        method="enterprise/getEnterpriseConfigurations",
        request=GetEnterpriseConfigurations,
        attributes=PROFILE_CONFIGURATION_READ,
        tags=frozenset({CONFIG}),
        item=EnterpriseConfigurationProfile,
    )
    """List all configuration profiles in an enterprise."""

    get_enterprise_services = ListCall(
        method="enterprise/getEnterpriseServices",
        request=GetEnterpriseServices,
        attributes=_NETWORK_SERVICE_CONFIGURATION_READ,
        tags=frozenset({CONFIG}),
        item=cast("type[AnyEnterpriseService]", AnyEnterpriseService),
    )
    """List enterprise network services.

    These include cloud security, DNS, and data centers."""

    get_enterprise_service_summaries = ListCall(
        method="enterprise/getEnterpriseServices",
        request=GetEnterpriseServices,
        attributes=_NETWORK_SERVICE_CONFIGURATION_READ,
        tags=frozenset({CONFIG}),
        item=EnterpriseServiceSummary,
    )
    """List enterprise network services by ID, logical ID, name and type only.

    ``get_enterprise_services`` parses each service by its type and refuses
    one of a type the models do not list. This lists them all."""

    insert_enterprise_service = Call(
        method="enterprise/insertEnterpriseService",
        request=InsertEnterpriseService,
        attributes=OperationAttributes(
            entity="network_service",
            kind="configuration",
            effect="create",
            topics=frozenset({"services"}),
        ),
        tags=frozenset({CONFIG}),
        result=InsertionConfirmation,
    )
    """Create a new enterprise service.

    The service may be DNS, authentication, syslog, netflow, cloud security, etc."""

    delete_enterprise_service = Call(
        method="enterprise/deleteEnterpriseService",
        request=DeleteEnterpriseService,
        attributes=OperationAttributes(
            entity="network_service",
            kind="configuration",
            effect="delete",
            topics=frozenset({"services"}),
            destructive=True,
        ),
        result=RowsModifiedConfirmation,
    )
    """Delete an enterprise service by ID or logical ID."""

    get_nsd_configuration = Call(
        method="enterprise/getNSDConfiguration",
        request=GetNsdConfiguration,
        attributes=_NETWORK_SERVICE_CONFIGURATION_READ,
        tags=frozenset({CONFIG}),
        result=GetEnterpriseNsdConfigurationResult,
    )
    """Retrieve the NSD BGP configurations for an enterprise."""

    get_enterprise_private_networks = ListCall(
        method="enterprise/getEnterprisePrivateNetworks",
        request=GetEnterprisePrivateNetworks,
        attributes=_NETWORK_SERVICE_CONFIGURATION_READ,
        tags=frozenset({CONFIG}),
        item=PrivateNetwork,
    )
    """List private network names in an enterprise.

    These objects are referenced within WAN configuration modules."""

    get_object_groups = ListCall(
        method="enterprise/getObjectGroups",
        request=GetObjectGroups,
        attributes=_OBJECT_GROUP_CONFIGURATION_READ,
        tags=frozenset({CONFIG}),
        item=cast("type[AnyObjectGroup]", AnyObjectGroup),
    )
    """List object groups used in firewall and business policies.

    Object groups are address groups and port groups."""

    insert_object_group = Call(
        method="enterprise/insertObjectGroup",
        request=InsertObjectGroup,
        attributes=OperationAttributes(
            entity="object_group",
            kind="configuration",
            effect="create",
            topics=frozenset({"security"}),
        ),
        result=InsertionConfirmation,
    )
    """Create a new object group for use in firewall and business policies.

    An object group is an address group or a port group."""

    update_object_group = Call(
        method="enterprise/updateObjectGroup",
        request=UpdateObjectGroup,
        attributes=OperationAttributes(
            entity="object_group",
            kind="configuration",
            effect="update",
            topics=frozenset({"security"}),
        ),
        result=RowsModifiedConfirmation,
    )
    """Update an existing object group's name, description, or data entries."""

    delete_object_group = Call(
        method="enterprise/deleteObjectGroup",
        request=DeleteObjectGroup,
        attributes=OperationAttributes(
            entity="object_group",
            kind="configuration",
            effect="delete",
            topics=frozenset({"security"}),
            destructive=True,
        ),
        result=RowsModifiedConfirmation,
    )
    """Delete an object group.

    Fails if the object group is still referenced by profiles or edges."""

    get_enterprise_network_segments = ListCall(
        method="enterprise/getEnterpriseNetworkSegments",
        request=GetEnterpriseNetworkSegments,
        attributes=read("segment", "configuration", "platform"),
        tags=frozenset({CONFIG}),
        item=NetworkSegment,
    )
    """List enterprise network segments with IDs and definitions. Segment 0 is the
    default.
    """

    insert_enterprise_network_segment = Call(
        method="enterprise/insertEnterpriseNetworkSegment",
        request=InsertEnterpriseNetworkSegment,
        attributes=OperationAttributes(
            entity="segment",
            kind="configuration",
            effect="create",
            topics=frozenset({"platform"}),
        ),
        result=NetworkSegment,
    )
    """Create a new network segment (VRF) in the enterprise."""

    delete_enterprise_network_segment = Call(
        method="enterprise/deleteEnterpriseNetworkSegment",
        request=DeleteEnterpriseNetworkSegment,
        attributes=OperationAttributes(
            entity="segment",
            kind="configuration",
            effect="delete",
            topics=frozenset({"platform"}),
            destructive=True,
        ),
        result=RowsModifiedConfirmation,
    )
    """Delete a network segment from the enterprise."""

    get_enterprise_custom_apps = ListCall(
        method="enterprise/getEnterpriseCustomApps",
        request=GetEnterpriseCustomApps,
        attributes=APP_CATALOG_READ,
        tags=frozenset({CONFIG}),
        item=CustomApp,
    )
    """List custom application definitions and their traffic matching criteria."""

    get_enterprise = Call(
        enterprise_selectors=frozenset({"id_", "enterprise_logical_id"}),
        method="enterprise/getEnterprise",
        request=GetEnterprise,
        attributes=read("enterprise", "inventory", "platform", anchor="enterprise"),
        tags=frozenset({ADMIN, COMMON}),
        result=EnterpriseResult,
    )
    """Read enterprise identifiers, account details and service settings. Include
    enterpriseProxy in with_ for the associated partner.
    """

    get_enterprise_users = ListCall(
        method="enterprise/getEnterpriseUsers",
        request=GetEnterpriseUsers,
        attributes=USER_ACCESS_READ,
        tags=frozenset({ADMIN}),
        item=EnterpriseUser,
    )
    """List enterprise users with identities, roles and account status."""

    get_enterprise_gateway_handoff = Call(
        method="enterprise/getEnterpriseGatewayHandoff",
        request=GetEnterpriseGatewayHandoff,
        attributes=read("gateway", "configuration", "platform"),
        tags=frozenset({ADMIN}),
        result=EnterpriseGatewayHandoffResult,
    )
    """Inspect enterprise gateway handoff settings, including VLAN, QoS and NAT
    configuration.
    """

    get_enterprise_capabilities = Call(
        method="enterprise/getEnterpriseCapabilities",
        request=GetEnterpriseCapabilities,
        attributes=ENTERPRISE_INVENTORY_READ,
        tags=frozenset({ADMIN}),
        result=EnterpriseCapabilitiesResult,
    )
    """Check which capabilities are enabled for an enterprise by capability name."""

    get_enterprise_addresses = ListCall(
        method="enterprise/getEnterpriseAddresses",
        request=GetEnterpriseAddresses,
        attributes=ENTERPRISE_INVENTORY_READ,
        tags=frozenset({CONFIG}),
        item=EnterpriseAddressResult,
    )
    """List the IP addresses associated with the enterprise's Orchestrators, gateways
    and data centers.
    """

    get_enterprise_all_alerts_recipients = Call(
        method="enterprise/getEnterpriseAllAlertsRecipients",
        request=GetEnterpriseAllAlertsRecipients,
        attributes=ALERT_CONFIGURATION_READ,
        tags=frozenset({EVENTS}),
        result=EnterpriseAllAlertsRecipientsResult,
    )
    """List enterprise alert recipients with their notification settings and email
    addresses.
    """

    get_enterprise_rate_limits = Call(
        method="enterprise/getEnterpriseRateLimits",
        request=GetEnterpriseRateLimits,
        attributes=ENTERPRISE_INVENTORY_READ,
        tags=frozenset({ADMIN}),
        result=EnterpriseRateLimitsResult,
    )
    """Read enterprise API limits on concurrent requests and requests per time
    window.
    """

    get_enterprise_property = Call(
        method="enterprise/getEnterpriseProperty",
        request=GetEnterpriseProperty,
        attributes=PROPERTY_CONFIGURATION_READ,
        tags=frozenset({ADMIN}),
        result=EnterprisePropertyResult,
    )
    """Look up an enterprise property by name, including its value, type and
    metadata.
    """

    get_enterprise_default_operator_configuration = Call(
        method="enterprise/getEnterpriseDefaultOperatorConfiguration",
        request=GetEnterpriseDefaultOperatorConfiguration,
        attributes=CONFIGURATION_READ,
        tags=frozenset({ADMIN}),
        result=EnterpriseDefaultOperatorConfigurationResult,
    )
    """Read the default operator profile that supplies base settings for the
    enterprise, including modules and version information.
    """

    get_enterprise_distributed_cost_calculation = Call(
        method="enterprise/getEnterpriseDistributedCostCalculation",
        request=GetEnterpriseDistributedCostCalculation,
        attributes=ENTERPRISE_INVENTORY_READ,
        tags=frozenset({ADMIN}),
        result=EnterpriseDistributedCostCalculationResult,
    )
    """Check whether Edges participate in distributed route cost calculation."""

    get_enterprise_maximum_segments = Call(
        method="enterprise/getEnterpriseMaximumSegments",
        request=GetEnterpriseMaximumSegments,
        attributes=ENTERPRISE_INVENTORY_READ,
        tags=frozenset({CONFIG}),
        result=EnterpriseMaximumSegmentsResult,
    )
    """Read the maximum number of network segments the enterprise may define."""

    get_enterprise_operator_configuration = Call(
        method="enterprise/getEnterpriseOperatorConfiguration",
        request=GetEnterpriseOperatorConfiguration,
        attributes=CONFIGURATION_READ,
        tags=frozenset({ADMIN}),
        result=EnterpriseOperatorConfigurationResult,
    )
    """Read the enterprise's assigned operator profile and software image, optionally
    including its modules.
    """

    get_enterprise_specific_operator_configurations = ListCall(
        method="enterprise/getEnterpriseSpecificOperatorConfigurations",
        request=GetEnterpriseSpecificOperatorConfigurations,
        attributes=PROFILE_CONFIGURATION_READ,
        tags=frozenset({ADMIN}),
        item=EnterpriseSpecificOperatorConfigurationsResult,
    )
    """List the additional operator profiles available to the enterprise for Edge
    configuration.
    """

    get_enterprises_missing_gateway = ListCall(
        method="enterprise/getEnterprisesMissingGateway",
        request=GetEnterprisesMissingGateway,
        attributes=ENTERPRISE_INVENTORY_READ,
        tags=frozenset({ADMIN}),
        item=EnterprisesMissingGatewayResult,
    )
    """Find enterprises missing a gateway assignment of the requested type."""

    get_enterprises_with_property = ListCall(
        method="enterprise/getEnterprisesWithProperty",
        request=GetEnterprisesWithProperty,
        attributes=read("enterprise", "configuration", "platform"),
        tags=frozenset({ADMIN}),
        item=EnterprisesWithPropertyResult,
    )
    """Find enterprises with the specified property."""

    get_auth_migration_status = Call(
        method="enterprise/getAuthMigrationStatus",
        request=GetAuthMigrationStatus,
        attributes=PLATFORM_MIGRATION_STATUS_READ,
        tags=frozenset({ADMIN}),
        result=AuthMigrationStatusResult,
    )
    """Check authentication migration progress and status for each selected
    enterprise.
    """

    get_enterprise_api_tokens = ListCall(
        method="enterprise/getApiTokens",
        request=GetEnterpriseApiTokens,
        attributes=API_TOKEN_ACCESS_READ,
        tags=frozenset({ADMIN}),
        item=EnterpriseApiTokenResult,
    )
    """List enterprise API token names and lifetimes. The token value is available only
    at creation.
    """

    get_security_objects = ListCall(
        method="enterprise/getSecurityObjects",
        request=GetEnterpriseSecurityObjects,
        attributes=_OBJECT_GROUP_CONFIGURATION_READ,
        tags=frozenset({SECURITY, CONFIG}),
        item=EnterpriseSecurityObjectResult,
    )
    """List enterprise security objects, including address and service groups used by
    firewall rules.
    """

    get_enterprise_alert_configurations = ListCall(
        method="enterprise/getEnterpriseAlertConfigurations",
        request=GetEnterpriseAlertConfigurations,
        attributes=ALERT_CONFIGURATION_READ,
        tags=frozenset({EVENTS}),
        item=EnterpriseAlertConfigurationResult,
    )
    """List alert rules with their event types, severity, notification recipients and
    thresholds.
    """

    _get_enterprise_route_table = Call(
        method="enterprise/getEnterpriseRouteTable",
        request=GetEnterpriseRouteTable,
        attributes=read("route", "status", "routing"),
        tags=frozenset({PM_HEALTH}),
        result=EnterpriseRouteTableResult,
    )

    @shaped(_get_enterprise_route_table)
    async def get_enterprise_route_table(
        self,
        request: GetEnterpriseRouteTable,
        *,
        filters: Filter | None = None,
    ) -> Reported[EnterpriseRouteTableResult]:
        """Get the enterprise route table, optionally scoped by profile(s).

        Static, connected and learned routes, each with its preferred and eligible
        exits and its segment. The conditions the VCO answers wrongly are tested by
        pyvelo on ``subnets``; the ``filter_report`` beside the result records both.
        """
        plan = split(filters, GetEnterpriseRouteTable.filterable, None)
        try:
            result = await self._get_enterprise_route_table.send(plan.request(request))
        except VcoEmptyResultError:
            result = EnterpriseRouteTableResult()
        if plan.client is not None:
            kept = [entry for entry in result.subnets if plan.client(entry)]
            result = result.model_copy(update={"subnets": kept})
        return Reported(result, report_or_none(plan.report))

    get_enterprise_route_configuration = Call(
        method="enterprise/getEnterpriseRouteConfiguration",
        request=GetEnterpriseRouteConfiguration,
        attributes=ROUTE_CONFIGURATION_READ,
        tags=frozenset({CONFIG}),
        result=EnterpriseRouteConfigurationResult,
    )
    """Read global route advertisement preferences and routing configuration for the
    enterprise.
    """

    get_enterprise_use_nsd_policy = Call(
        method="enterprise/getEnterpriseUseNSDPolicy",
        request=GetEnterpriseUseNsdPolicy,
        attributes=_NETWORK_SERVICE_CONFIGURATION_READ,
        tags=frozenset({ADMIN, CONFIG}),
        result=EnterpriseUseNsdPolicyResult,
    )
    """Check whether enterprise policies can steer traffic through non-SD-WAN
    destinations.
    """

    get_enterprise_alerts = PagedRead(
        method="enterprise/getEnterpriseAlertsList",
        request=GetEnterpriseAlertsList,
        attributes=read("alert", "events", "alerts"),
        tags=frozenset({EVENTS}),
        item=EnterpriseAlertItem,
    )
    """Read an enterprise's alerts in *interval*, built-in and configured alike.

    Newest first unless *sort* says otherwise. The VCO applies what it can of
    *filters* and *sort*; pyvelo applies the rest and records the split as the
    read's ``filter_report``."""

    enable_cluster_hub = Call(
        method="enterprise/enableClusterForEdgeHub",
        request=EnableClusterHub,
        attributes=_NETWORK_SERVICE_CONFIGURATION_UPDATE,
        result=EnterpriseServiceBase,
    )
    """Designate a cluster as a VPN hub on a profile segment."""

    enable_cluster_to_edge_bridge = Call(
        method="enterprise/enableClusterForEdgeToEdgeBridge",
        request=EnableClusterToEdgeBridge,
        attributes=_NETWORK_SERVICE_CONFIGURATION_UPDATE,
        result=EnterpriseServiceBase,
    )
    """Designate a cluster hub as a site-to-site bridge on a profile segment."""

    enable_cluster_backhaul = Call(
        method="enterprise/enableClusterForBackHaul",
        request=EnableClusterBackHaul,
        attributes=_NETWORK_SERVICE_CONFIGURATION_UPDATE,
        result=EnterpriseServiceBase,
    )
    """Designate a cluster hub for backhaul on a profile segment."""

    disable_cluster_hub = Call(
        method="enterprise/disableClusterForEdgeHub",
        request=DisableClusterHub,
        attributes=_NETWORK_SERVICE_CONFIGURATION_UPDATE,
        result=EnterpriseServiceBase,
    )
    """Remove VPN hub designation from a cluster on a profile segment."""

    disable_cluster_to_edge_bridge = Call(
        method="enterprise/disableClusterForEdgeToEdgeBridge",
        request=DisableClusterToEdgeBridge,
        attributes=_NETWORK_SERVICE_CONFIGURATION_UPDATE,
        result=EnterpriseServiceBase,
    )
    """Remove a cluster's site-to-site bridge designation on a profile segment."""

    disable_cluster_backhaul = Call(
        method="enterprise/disableClusterForBackHaul",
        request=DisableClusterBackHaul,
        attributes=_NETWORK_SERVICE_CONFIGURATION_UPDATE,
        result=EnterpriseServiceBase,
    )
    """Remove backhaul designation from a cluster on a profile segment."""
