"""Operations for enterprise."""

from __future__ import annotations

# ruff: noqa: TC001  # The catalog resolves helper annotations at runtime.
from typing import TYPE_CHECKING, cast, final

from pydantic import MISSING

from pyvelo.client.attributes import OperationAttributes
from pyvelo.client.endpoints import (
    Call,
    Counted,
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
)
from pyvelo.core import InsertionConfirmation, RowsModifiedConfirmation
from pyvelo.core.base import ApiFilterTree, CountResult
from pyvelo.core.filters import Filter

if TYPE_CHECKING:
    from pyvelo.client.filters.spec import FilterSpec

_COUNT: Counted[CountResult] = Counted(answer=CountResult, total=lambda a: a.count)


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


@final
class EnterpriseGroup(Group):
    """The enterprise operations."""

    get_enterprise_edges = PagedRead(
        attributes=OperationAttributes(
            entity="edge",
            kind="inventory",
            effect="read",
            topics=frozenset({"platform"}),
        ),
        method="enterprise/getEnterpriseEdges",
        request=GetEnterpriseEdges,
        item=GetEnterpriseEdgesItem,
        prepare=_edge_request,
        tags=frozenset({EDGE, PM_QOE, PM_HEALTH, CONFIG, SECURITY}),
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
        attributes=OperationAttributes(
            entity="link",
            kind="inventory",
            effect="read",
            topics=frozenset({"overlay"}),
        ),
        method="enterprise/getEnterpriseEdges",
        request=GetEnterpriseEdges,
        row=GetEnterpriseEdgesItem,
        expand=EnterpriseEdgeLink.of_edge,
        adjust=_with_links,
        spec=_link_filters,
        prepare=_edge_request,
        tags=frozenset({EDGE, PM_QOE, PM_HEALTH, CONFIG, SECURITY}),
    )
    """The WAN links of the enterprise's edges, one item per link with its edge.

    Reads ``enterprise/getEnterpriseEdges`` with ``links`` added to ``with_``;
    edges without links yield nothing. ``scanned`` counts edges, ``matched``
    links, and ``collect`` cut inside an edge's links reports truncation.
    *filters* and *sort* on edge fields split as in the edge read, ``edge_state``
    default included; those on link fields are applied to each link here."""

    get_enterprise_edge_list = CountedRead(
        attributes=OperationAttributes(
            entity="edge",
            kind="inventory",
            effect="read",
            topics=frozenset({"platform"}),
        ),
        method="enterprise/getEnterpriseEdgeList",
        request=GetEnterpriseEdgeList,
        item=GetEnterpriseEdgeListItem,
        count=_COUNT,
        tags=frozenset({EDGE, PM_QOE, PM_HEALTH, CONFIG, SECURITY}),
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
        attributes=OperationAttributes(
            entity="profile",
            kind="configuration",
            effect="read",
            topics=frozenset({"platform"}),
        ),
        tags=frozenset({CONFIG}),
        item=EnterpriseConfigurationProfile,
    )
    """List all configuration profiles in an enterprise."""

    get_enterprise_services = ListCall(
        method="enterprise/getEnterpriseServices",
        request=GetEnterpriseServices,
        attributes=OperationAttributes(
            entity="network_service",
            kind="configuration",
            effect="read",
            topics=frozenset({"services"}),
        ),
        tags=frozenset({CONFIG}),
        item=cast("type[AnyEnterpriseService]", AnyEnterpriseService),
    )
    """List enterprise network services.

    These include cloud security, DNS, and data centers."""

    get_enterprise_service_summaries = ListCall(
        method="enterprise/getEnterpriseServices",
        request=GetEnterpriseServices,
        attributes=OperationAttributes(
            entity="network_service",
            kind="configuration",
            effect="read",
            topics=frozenset({"services"}),
        ),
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
        attributes=OperationAttributes(
            entity="network_service",
            kind="configuration",
            effect="read",
            topics=frozenset({"services"}),
        ),
        tags=frozenset({CONFIG}),
        result=GetEnterpriseNsdConfigurationResult,
    )
    """Retrieve the NSD BGP configurations for an enterprise."""

    get_enterprise_private_networks = ListCall(
        method="enterprise/getEnterprisePrivateNetworks",
        request=GetEnterprisePrivateNetworks,
        attributes=OperationAttributes(
            entity="network_service",
            kind="configuration",
            effect="read",
            topics=frozenset({"services"}),
        ),
        tags=frozenset({CONFIG}),
        item=PrivateNetwork,
    )
    """List private network names in an enterprise.

    These objects are referenced within WAN configuration modules."""

    get_object_groups = ListCall(
        method="enterprise/getObjectGroups",
        request=GetObjectGroups,
        attributes=OperationAttributes(
            entity="object_group",
            kind="configuration",
            effect="read",
            topics=frozenset({"security"}),
        ),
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
        attributes=OperationAttributes(
            entity="segment",
            kind="configuration",
            effect="read",
            topics=frozenset({"platform"}),
        ),
        tags=frozenset({CONFIG}),
        item=NetworkSegment,
    )
    """List network segments configured in an enterprise.

    Retrieves the set of network segments (VRFs) defined for the enterprise. In the
    VeloCloud SD-WAN architecture, segments provide network-level isolation across
    the overlay, allowing distinct routing tables, firewall policies, and business
    policies per segment. The default segment (segment 0) always exists; additional
    segments are created for multi-tenant or regulatory isolation use cases. Useful
    for understanding the enterprise's segmentation topology and for building
    segment-aware configuration or monitoring queries.

    Returns:
        Array of network segment definitions including segment ID, name, and type"""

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
        attributes=OperationAttributes(
            entity="app",
            kind="catalog",
            effect="read",
            topics=frozenset({"applications"}),
        ),
        tags=frozenset({CONFIG}),
        item=CustomApp,
    )
    """List custom application definitions for an enterprise.

    Retrieves user-defined application definitions that extend the VeloCloud DPI
    engine's built-in application classification. Custom apps are defined by IP/port
    patterns, domain names, or other L3-L7 criteria and allow enterprises to create
    business policy and QoS rules targeting internal or unrecognized traffic. Useful
    for auditing custom app coverage and checking for conflicts with built-in app
    definitions.

    Returns:
        Array of custom application definitions with match criteria and status"""

    get_enterprise = Call(
        enterprise_selectors=frozenset({"id_", "enterprise_logical_id"}),
        method="enterprise/getEnterprise",
        request=GetEnterprise,
        attributes=OperationAttributes(
            entity="enterprise",
            kind="inventory",
            effect="read",
            topics=frozenset({"platform"}),
            anchor="enterprise",
        ),
        tags=frozenset({ADMIN, COMMON}),
        result=EnterpriseResult,
    )
    """Get enterprise (customer) details from VeloCloud Orchestrator.

    Retrieves core identity, account, service, gateway-pool, and operator-profile
    data for one customer enterprise. The target may be selected by integer ID or
    logical UUID; an enterprise-scoped session can infer its own enterprise. The
    optional ``with`` value ``enterpriseProxy`` includes the associated partner/MSP.
    Use an Edge-list operation to enumerate the enterprise's Edges.

    Returns:
        Enterprise object with its IDs, name, account and service status, gateway
        pool, operator profile, and optional enterpriseProxy relationship"""

    get_enterprise_users = ListCall(
        method="enterprise/getEnterpriseUsers",
        request=GetEnterpriseUsers,
        attributes=OperationAttributes(
            entity="user", kind="access", effect="read", topics=frozenset({"access"})
        ),
        tags=frozenset({ADMIN}),
        item=EnterpriseUser,
    )
    """Get all admin users for an enterprise.

    Returns all enterprise administrator users for the specified enterprise. Each
    user object includes identity, role, active/locked/native status, last login,
    user type, and access level. The request ``id`` and ``enterpriseId`` fields both
    identify the target enterprise; this endpoint does not select an individual
    user. This operation is useful for read-only access audits; it does not create
    or modify users or API tokens.

    Returns:
        Array of enterprise user objects with identity, role, status, lastLogin,
        userType, and accessLevel fields"""

    get_enterprise_gateway_handoff = Call(
        method="enterprise/getEnterpriseGatewayHandoff",
        request=GetEnterpriseGatewayHandoff,
        attributes=OperationAttributes(
            entity="gateway",
            kind="configuration",
            effect="read",
            topics=frozenset({"platform"}),
        ),
        tags=frozenset({ADMIN}),
        result=EnterpriseGatewayHandoffResult,
    )
    """Get the gateway handoff configuration for an enterprise.

    Returns the gateway handoff configuration for the specified enterprise, which
    defines how traffic is handed off from VeloCloud gateways to the enterprise's
    data center or cloud infrastructure. This includes VLAN tagging, QoS mapping,
    NAT settings, and per-segment handoff rules. In the SD-WAN architecture,
    gateways act as traffic aggregation points, and the handoff configuration
    determines how gateway-routed traffic reaches its final destination. Useful for
    troubleshooting gateway-to-datacenter connectivity and verifying handoff
    policies.

    Returns:
        Gateway handoff configuration including VLAN, QoS, NAT, and per-segment
        handoff rules"""

    get_enterprise_capabilities = Call(
        method="enterprise/getEnterpriseCapabilities",
        request=GetEnterpriseCapabilities,
        attributes=OperationAttributes(
            entity="enterprise",
            kind="inventory",
            effect="read",
            topics=frozenset({"platform"}),
        ),
        tags=frozenset({ADMIN}),
        result=EnterpriseCapabilitiesResult,
    )
    """Get all feature capabilities enabled or disabled for an enterprise.

    Returns the full set of enterprise capabilities (feature flags) such as BGP, COS
    mapping, PKI, stateful firewall, enhanced firewall, segmentation, and other
    advanced features. Each capability indicates whether the feature is currently
    enabled or disabled for the enterprise. These capabilities are typically managed
    by the operator or partner and control which features are available to the
    enterprise admin. Useful for verifying feature entitlements and understanding
    available functionality.

    Returns:
        Object mapping capability names to their enabled/disabled status (e.g.,
        enableBGP, enablePKI, enableStatefulFirewall, enableSegmentation)"""

    get_enterprise_addresses = ListCall(
        method="enterprise/getEnterpriseAddresses",
        request=GetEnterpriseAddresses,
        attributes=OperationAttributes(
            entity="enterprise",
            kind="inventory",
            effect="read",
            topics=frozenset({"platform"}),
        ),
        tags=frozenset({CONFIG}),
        item=EnterpriseAddressResult,
    )
    """Get public IP addresses for management and control entities of an enterprise.

    Returns all public IP address information for the Orchestrator(s), Gateway(s),
    and datacenter(s) associated with the specified enterprise. These are the IP
    addresses used for management plane and control plane communication in the
    SD-WAN overlay. Useful for firewall whitelisting, verifying control plane
    connectivity, and understanding the network infrastructure serving an
    enterprise.

    Returns:
        Array of IP address records for Orchestrators, Gateways, and datacenters
        associated with the enterprise"""

    get_enterprise_all_alerts_recipients = Call(
        method="enterprise/getEnterpriseAllAlertsRecipients",
        request=GetEnterpriseAllAlertsRecipients,
        attributes=OperationAttributes(
            entity="alert",
            kind="configuration",
            effect="read",
            topics=frozenset({"alerts"}),
        ),
        tags=frozenset({EVENTS}),
        result=EnterpriseAllAlertsRecipientsResult,
    )
    """Get all recipients configured to receive all alerts for an enterprise.

    Returns the list of email addresses and webhook endpoints configured to receive
    all alert notifications for the specified enterprise. These are global alert
    recipients that receive every triggered alert regardless of alert type. Useful
    for auditing alert notification configuration and verifying that the correct
    personnel are receiving enterprise-wide alerts.

    Returns:
        List of alert recipient configurations including email addresses and webhook
        URLs"""

    get_enterprise_rate_limits = Call(
        method="enterprise/getEnterpriseRateLimits",
        request=GetEnterpriseRateLimits,
        attributes=OperationAttributes(
            entity="enterprise",
            kind="inventory",
            effect="read",
            topics=frozenset({"platform"}),
        ),
        tags=frozenset({ADMIN}),
        result=EnterpriseRateLimitsResult,
    )
    """Get API rate limit settings for an enterprise.

    Returns the rate limit configuration for the specified enterprise, including
    concurrency limits (maximum simultaneous API requests) and leaky-bucket limits
    (maximum requests per time window). These limits prevent any single enterprise
    from monopolizing VCO API resources. When limits are exceeded, the API returns
    HTTP 429 responses. Useful for understanding API usage constraints and
    diagnosing rate-limiting issues.

    Returns:
        Rate limit configuration including concurrency limits, burst limits, and
        penalty duration settings"""

    get_enterprise_property = Call(
        method="enterprise/getEnterpriseProperty",
        request=GetEnterpriseProperty,
        attributes=OperationAttributes(
            entity="property",
            kind="configuration",
            effect="read",
            topics=frozenset({"platform"}),
        ),
        tags=frozenset({ADMIN}),
        result=EnterprisePropertyResult,
    )
    """Get a specific enterprise property by name.

    Retrieves a single enterprise property identified by name. Enterprise properties
    are key-value pairs that store enterprise-level settings, feature flags, and
    configuration metadata. Properties control various behaviors such as edge
    software management policies, analytics settings, and operational preferences.
    Useful for querying specific configuration values without fetching the entire
    enterprise object.

    Returns:
        Property object with name, value, dataType, and metadata"""

    get_enterprise_default_operator_configuration = Call(
        method="enterprise/getEnterpriseDefaultOperatorConfiguration",
        request=GetEnterpriseDefaultOperatorConfiguration,
        attributes=OperationAttributes(
            entity="configuration",
            kind="configuration",
            effect="read",
            topics=frozenset({"platform"}),
        ),
        tags=frozenset({ADMIN}),
        result=EnterpriseDefaultOperatorConfigurationResult,
    )
    """Get the default operator configuration assigned to an enterprise.

    Returns the default operator profile that serves as the base configuration layer
    for the enterprise. Operator profiles (also called Software Images) are managed
    by the network operator and define default settings for device configuration,
    control plane behavior, and available features. The default operator profile is
    inherited by all enterprise configuration profiles unless overridden. Useful for
    understanding the baseline configuration an enterprise inherits from the
    operator.

    Returns:
        Operator configuration profile object with modules, version, and settings"""

    get_enterprise_distributed_cost_calculation = Call(
        method="enterprise/getEnterpriseDistributedCostCalculation",
        request=GetEnterpriseDistributedCostCalculation,
        attributes=OperationAttributes(
            entity="enterprise",
            kind="inventory",
            effect="read",
            topics=frozenset({"platform"}),
        ),
        tags=frozenset({ADMIN}),
        result=EnterpriseDistributedCostCalculationResult,
    )
    """Get the distributed cost calculation property for an enterprise.

    Returns whether distributed cost calculation is enabled for the specified
    enterprise. Distributed cost calculation controls how routing cost metrics are
    computed across the SD-WAN overlay, affecting path selection and traffic
    steering decisions. When enabled, edges participate in distributed route cost
    computation rather than relying solely on centralized orchestrator-based
    calculations. Useful for understanding routing behavior and verifying advanced
    routing configuration.

    Returns:
        Distributed cost calculation property with enabled/disabled status"""

    get_enterprise_maximum_segments = Call(
        method="enterprise/getEnterpriseMaximumSegments",
        request=GetEnterpriseMaximumSegments,
        attributes=OperationAttributes(
            entity="enterprise",
            kind="inventory",
            effect="read",
            topics=frozenset({"platform"}),
        ),
        tags=frozenset({CONFIG}),
        result=EnterpriseMaximumSegmentsResult,
    )
    """Get the maximum number of network segments allowed for an enterprise.

    Returns the maximum segments limit configured for the specified enterprise.
    Network segments in VeloCloud SD-WAN provide isolated routing domains (similar
    to VRFs) that enable traffic separation across the overlay. The maximum segments
    setting caps how many segments an enterprise can define, which is constrained by
    operator policy and licensing. Useful for capacity planning and understanding
    segmentation limits.

    Returns:
        Maximum segments value for the enterprise"""

    get_enterprise_operator_configuration = Call(
        method="enterprise/getEnterpriseOperatorConfiguration",
        request=GetEnterpriseOperatorConfiguration,
        attributes=OperationAttributes(
            entity="configuration",
            kind="configuration",
            effect="read",
            topics=frozenset({"platform"}),
        ),
        tags=frozenset({ADMIN}),
        result=EnterpriseOperatorConfigurationResult,
    )
    """Get the operator profile assigned to an enterprise.

    Fetches the operator profile (Software Image) currently assigned to the target
    enterprise, with optional module details. The operator profile defines the
    base-layer configuration that all enterprise profiles inherit from, including
    device settings defaults, control plane behavior, and feature availability.
    Operator profiles are managed by the network operator and determine the software
    image and default policies for edges. Useful for understanding the foundation
    configuration layer and its module settings.

    Returns:
        Operator profile object with profile metadata, software version, and
        configuration modules"""

    get_enterprise_specific_operator_configurations = ListCall(
        method="enterprise/getEnterpriseSpecificOperatorConfigurations",
        request=GetEnterpriseSpecificOperatorConfigurations,
        attributes=OperationAttributes(
            entity="profile",
            kind="configuration",
            effect="read",
            topics=frozenset({"platform"}),
        ),
        tags=frozenset({ADMIN}),
        item=EnterpriseSpecificOperatorConfigurationsResult,
    )
    """Get all operator configurations specifically assigned to an enterprise.

    Returns the set of operator configurations (Software Images) that have been
    explicitly assigned to the enterprise by the operator or partner. Unlike the
    default operator configuration, these are additional operator profiles that the
    enterprise can select from when configuring edge profiles. Useful for
    understanding which software images and operator-level configurations are
    available to the enterprise.

    Returns:
        Array of operator configuration profiles assigned to the enterprise"""

    get_enterprises_missing_gateway = ListCall(
        method="enterprise/getEnterprisesMissingGateway",
        request=GetEnterprisesMissingGateway,
        attributes=OperationAttributes(
            entity="enterprise",
            kind="inventory",
            effect="read",
            topics=frozenset({"platform"}),
        ),
        tags=frozenset({ADMIN}),
        item=EnterprisesMissingGatewayResult,
    )
    """Get the enterprises that are missing required gateway type assignments.

    Returns enterprises that do not have a complete gateway assignment, meaning they
    lack the required gateway types (e.g., primary, secondary, or super gateways)
    needed for proper SD-WAN operation. Edges require gateway assignments for
    cloud-routed traffic, multi-path optimization, and Non-VeloCloud Site
    connectivity. Useful for identifying enterprises with incomplete deployments
    that may experience connectivity issues.

    Returns:
        Array of enterprise objects that have missing gateway type assignments"""

    get_enterprises_with_property = ListCall(
        method="enterprise/getEnterprisesWithProperty",
        request=GetEnterprisesWithProperty,
        attributes=OperationAttributes(
            entity="enterprise",
            kind="configuration",
            effect="read",
            topics=frozenset({"platform"}),
        ),
        tags=frozenset({ADMIN}),
        item=EnterprisesWithPropertyResult,
    )
    """Get all enterprises that have a specific property name and value.

    Searches across all enterprises to find those that have a particular enterprise
    property set with the specified value. Enterprise properties are key-value pairs
    that store configuration metadata, feature flags, and operational settings.
    Useful for identifying which enterprises have specific features enabled, finding
    enterprises with particular configuration settings, or auditing property usage
    across the VCO.

    Returns:
        Array of enterprise objects that have the specified property and value"""

    get_auth_migration_status = Call(
        method="enterprise/getAuthMigrationStatus",
        request=GetAuthMigrationStatus,
        attributes=OperationAttributes(
            entity="migration",
            kind="status",
            effect="read",
            topics=frozenset({"platform"}),
        ),
        tags=frozenset({ADMIN}),
        result=AuthMigrationStatusResult,
    )
    """Get the authentication migration status for one or more enterprises.

    Returns the status of authentication system migration (e.g., from local
    authentication to SSO/SAML or from legacy to modern auth) for the specified
    enterprises. This is used during orchestrator-wide authentication upgrades to
    track which enterprises have been migrated, are in progress, or still need
    migration. Useful for planning and monitoring authentication infrastructure
    transitions.

    Returns:
        Migration status for each specified enterprise, including migration state
        and completion details"""

    get_enterprise_api_tokens = ListCall(
        method="enterprise/getApiTokens",
        request=GetEnterpriseApiTokens,
        attributes=OperationAttributes(
            entity="api_token",
            kind="access",
            effect="read",
            topics=frozenset({"access"}),
        ),
        tags=frozenset({ADMIN}),
        item=EnterpriseApiTokenResult,
    )
    """Get all API tokens provisioned for an enterprise.

    Returns all API tokens that have been created within the specified enterprise
    context. API tokens provide programmatic access to the VCO API and are typically
    longer-lived than session cookies. Each token record includes the token name,
    creation date, expiration, associated user, and current status. Note that the
    actual token value is only available at creation time. Useful for auditing API
    access, managing token lifecycle, and reviewing programmatic access to the
    enterprise.

    Returns:
        Array of API token objects with name, creation date, expiration, associated
        user, and status"""

    get_security_objects = ListCall(
        method="enterprise/getSecurityObjects",
        request=GetEnterpriseSecurityObjects,
        attributes=OperationAttributes(
            entity="object_group",
            kind="configuration",
            effect="read",
            topics=frozenset({"security"}),
        ),
        tags=frozenset({SECURITY, CONFIG}),
        item=EnterpriseSecurityObjectResult,
    )
    """Get all security objects defined for an enterprise.

    Returns all security objects configured for the specified enterprise. Security
    objects include address groups (collections of IP addresses/subnets), service
    groups (collections of ports/protocols), and FQDN groups that can be referenced
    in firewall rules, business policies, and other security configurations. Useful
    for reviewing the reusable security building blocks available for policy
    configuration and auditing security object definitions.

    Returns:
        Array of security objects including address groups, service groups, and FQDN
        groups with their member definitions"""

    get_enterprise_alert_configurations = ListCall(
        method="enterprise/getEnterpriseAlertConfigurations",
        request=GetEnterpriseAlertConfigurations,
        attributes=OperationAttributes(
            entity="alert",
            kind="configuration",
            effect="read",
            topics=frozenset({"alerts"}),
        ),
        tags=frozenset({EVENTS}),
        item=EnterpriseAlertConfigurationResult,
    )
    """Get all alert configurations for an enterprise.

    Returns all alert configuration rules for the specified enterprise. Alert
    configurations define which events trigger alert notifications, the severity
    levels, notification recipients (email, webhook), and any filtering criteria
    (e.g., specific edges or links). These configurations control the alerting
    behavior across the enterprise's SD-WAN deployment. Useful for auditing alert
    policies, understanding notification routing, and troubleshooting missing or
    excessive alerts.

    Returns:
        Array of alert configuration objects with alert type, enabled status,
        severity, recipients, and filtering criteria"""

    _get_enterprise_route_table = Call(
        method="enterprise/getEnterpriseRouteTable",
        request=GetEnterpriseRouteTable,
        attributes=OperationAttributes(
            entity="route", kind="status", effect="read", topics=frozenset({"routing"})
        ),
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
        attributes=OperationAttributes(
            entity="route",
            kind="configuration",
            effect="read",
            topics=frozenset({"routing"}),
        ),
        tags=frozenset({CONFIG}),
        result=EnterpriseRouteConfigurationResult,
    )
    """Get enterprise global routing preferences.

    Returns all global routing preferences for the specified enterprise, including
    enterprise route advertisement policy, routing preferences (overlay vs
    underlay), OSPF settings, and BGP advertisement policy. These preferences govern
    how routes are distributed across the SD-WAN overlay, which routes are
    advertised to BGP/OSPF peers, and how route preferences are calculated. Useful
    for understanding and troubleshooting routing behavior across the enterprise
    deployment.

    Returns:
        Global routing preferences including route advertisement, OSPF, BGP
        advertisement policy, and overlay/underlay routing preferences"""

    get_enterprise_use_nsd_policy = Call(
        method="enterprise/getEnterpriseUseNSDPolicy",
        request=GetEnterpriseUseNsdPolicy,
        attributes=OperationAttributes(
            entity="network_service",
            kind="configuration",
            effect="read",
            topics=frozenset({"services"}),
        ),
        tags=frozenset({ADMIN, CONFIG}),
        result=EnterpriseUseNsdPolicyResult,
    )
    """Get the "Use NSD Policy" property for an enterprise.

    Returns whether Non-SD-WAN Destination (NSD) services can be considered in
    overlay flow control (OFC) routing decisions for the specified enterprise. When
    enabled, traffic steering policies can route traffic through NSD services (e.g.,
    cloud security providers or third-party data centers) as part of the SD-WAN
    routing decision. Useful for understanding whether NSD-based routing is active
    and for troubleshooting traffic steering to third-party services.

    Returns:
        NSD policy property indicating whether NSD routing is enabled or disabled"""

    get_enterprise_alerts = PagedRead(
        method="enterprise/getEnterpriseAlertsList",
        request=GetEnterpriseAlertsList,
        attributes=OperationAttributes(
            entity="alert", kind="events", effect="read", topics=frozenset({"alerts"})
        ),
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
        attributes=OperationAttributes(
            entity="network_service",
            kind="configuration",
            effect="update",
            topics=frozenset({"services"}),
        ),
        result=EnterpriseServiceBase,
    )
    """Designate a cluster as a VPN hub on a profile segment."""

    enable_cluster_to_edge_bridge = Call(
        method="enterprise/enableClusterForEdgeToEdgeBridge",
        request=EnableClusterToEdgeBridge,
        attributes=OperationAttributes(
            entity="network_service",
            kind="configuration",
            effect="update",
            topics=frozenset({"services"}),
        ),
        result=EnterpriseServiceBase,
    )
    """Designate a cluster hub as a site-to-site bridge on a profile segment."""

    enable_cluster_backhaul = Call(
        method="enterprise/enableClusterForBackHaul",
        request=EnableClusterBackHaul,
        attributes=OperationAttributes(
            entity="network_service",
            kind="configuration",
            effect="update",
            topics=frozenset({"services"}),
        ),
        result=EnterpriseServiceBase,
    )
    """Designate a cluster hub for backhaul on a profile segment."""

    disable_cluster_hub = Call(
        method="enterprise/disableClusterForEdgeHub",
        request=DisableClusterHub,
        attributes=OperationAttributes(
            entity="network_service",
            kind="configuration",
            effect="update",
            topics=frozenset({"services"}),
        ),
        result=EnterpriseServiceBase,
    )
    """Remove VPN hub designation from a cluster on a profile segment."""

    disable_cluster_to_edge_bridge = Call(
        method="enterprise/disableClusterForEdgeToEdgeBridge",
        request=DisableClusterToEdgeBridge,
        attributes=OperationAttributes(
            entity="network_service",
            kind="configuration",
            effect="update",
            topics=frozenset({"services"}),
        ),
        result=EnterpriseServiceBase,
    )
    """Remove a cluster's site-to-site bridge designation on a profile segment."""

    disable_cluster_backhaul = Call(
        method="enterprise/disableClusterForBackHaul",
        request=DisableClusterBackHaul,
        attributes=OperationAttributes(
            entity="network_service",
            kind="configuration",
            effect="update",
            topics=frozenset({"services"}),
        ),
        result=EnterpriseServiceBase,
    )
    """Remove backhaul designation from a cluster on a profile segment."""
