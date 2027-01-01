"""Operations for enterprise."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, cast, final

from pydantic import MISSING, RootModel

from pyvelo.client.attributes import OperationAttributes, helper, read
from pyvelo.client.endpoints import (
    COUNT_RESULT,
    Call,
    CountedRead,
    ExpandedRead,
    Group,
    ListCall,
    PagedRead,
)
from pyvelo.client.enums.edge import EdgeField, GetEdgesWith
from pyvelo.client.exceptions import (
    VcoEmptyResultError,
    VcoOperationError,
)
from pyvelo.client.filters.report import Reported, report_or_none
from pyvelo.client.filters.translate import Split, item_keys, local_names, split
from pyvelo.client.schemas.api_token import (
    ApiTokenId,
    ApiTokenValue,
    CreatedApiToken,
    CreateUserApiToken,
    RefreshApiToken,
)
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
from pyvelo.core import InsertionConfirmation, RowsModifiedConfirmation
from pyvelo.core.identity import EnterpriseIdentity

if TYPE_CHECKING:
    from pyvelo.client.filters.spec import FilterSpec
    from pyvelo.client.paged import Paged
    from pyvelo.core.envelopes import ApiFilterTree
    from pyvelo.core.filters import Filter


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


class _Row(RootModel[dict[str, Any]]):
    """One object as the JSON object it came as."""


def _row_json(row: _Row) -> dict[str, Any]:
    return row.root


@final
class EnterpriseGroup(Group):
    """The enterprise operations."""

    get_enterprise_edges = PagedRead(
        attributes=read("inventory"),
        method="enterprise/getEnterpriseEdges",
        request=GetEnterpriseEdges,
        item=GetEnterpriseEdgesItem,
        prepare=_edge_request,
    )
    """List the enterprise's Edge appliances with optional detail includes.

    Each Edge record holds identification, activation state, software version,
    HA configuration and operational state; ``with_`` on the request adds site,
    WAN links, licenses or the assigned profile. Without an ``edge_state``
    condition the read skips never-activated edges; pass ``EVERY_EDGE_STATE`` to
    read them all. The VCO applies what it can of *filters* and *sort*; pyvelo
    applies the rest and records the split as the read's ``filter_report``, with
    *quick_search*, which is matched literally."""

    _edge_rows = PagedRead(
        attributes=read("inventory"),
        method="enterprise/getEnterpriseEdges",
        request=GetEnterpriseEdges,
        item=_Row,
    )

    @helper(_edge_rows.attributes)
    def get_enterprise_edge_rows(
        self, request: GetEnterpriseEdges, filters: Filter | None = None
    ) -> Paged[dict[str, Any]]:
        """The ``get_enterprise_edges`` read, each edge as the JSON object it came as.

        The VCO has to apply all of *filters*, as it does ``EVERY_EDGE_STATE``.
        """
        return self._edge_rows.where(filters).send(request).map(_row_json)

    get_enterprise_edge_links = ExpandedRead(
        attributes=read("inventory"),
        method="enterprise/getEnterpriseEdges",
        request=GetEnterpriseEdges,
        row=GetEnterpriseEdgesItem,
        expand=EnterpriseEdgeLink.of_edge,
        adjust=_with_links,
        spec=_link_filters,
        prepare=_edge_request,
    )
    """The WAN links of the enterprise's edges, one item per link with its edge.

    Reads ``enterprise/getEnterpriseEdges`` with ``links`` added to ``with_``;
    edges without links yield nothing. ``scanned`` counts edges, ``matched``
    links, and ``collect`` cut inside an edge's links reports truncation.
    *filters* and *sort* on edge fields split as in the edge read, ``edge_state``
    default included; those on link fields are applied to each link here."""

    get_enterprise_edge_list = CountedRead(
        attributes=read("inventory"),
        method="enterprise/getEnterpriseEdgeList",
        request=GetEnterpriseEdgeList,
        item=GetEnterpriseEdgeListItem,
        count=COUNT_RESULT,
    )
    """List Edge appliances using the UI-oriented edge-list endpoint.

    This endpoint supports a broader ``with_`` enum than
    ``enterprise/getEnterpriseEdges`` and returns pruned edge objects intended
    for inventory-style lists. The VCO applies what it can of *filters* and
    *sort*, ``id`` breaking ties; pyvelo applies the rest and records the split as
    the read's ``filter_report``, with *quick_search*, which is matched literally."""

    _edge_list_rows = PagedRead(
        attributes=read("inventory"),
        method="enterprise/getEnterpriseEdgeList",
        request=GetEnterpriseEdgeList,
        item=_Row,
    )

    @helper(_edge_list_rows.attributes)
    def get_enterprise_edge_list_rows(
        self, request: GetEnterpriseEdgeList
    ) -> Paged[dict[str, Any]]:
        """The edge-list read, each edge as the JSON object it came as."""
        return self._edge_list_rows.send(request).map(_row_json)

    get_enterprise_configurations = ListCall(
        method="enterprise/getEnterpriseConfigurations",
        request=GetEnterpriseConfigurations,
        attributes=read("configuration"),
        item=EnterpriseConfigurationProfile,
    )
    """List all configuration profiles in an enterprise."""

    _configuration_rows = ListCall(
        method="enterprise/getEnterpriseConfigurations",
        request=GetEnterpriseConfigurations,
        attributes=read("configuration"),
        item=_Row,
    )

    @helper(_configuration_rows.attributes)
    async def get_enterprise_configuration_rows(
        self, request: GetEnterpriseConfigurations
    ) -> list[dict[str, Any]]:
        """List the configuration profiles, each as the JSON object it came as."""
        return [row.root for row in await self._configuration_rows.send(request)]

    get_enterprise_services = ListCall(
        method="enterprise/getEnterpriseServices",
        request=GetEnterpriseServices,
        attributes=read("configuration"),
        item=cast("type[AnyEnterpriseService]", AnyEnterpriseService),
    )
    """List enterprise network services.

    These include cloud security, DNS, and data centers."""

    get_enterprise_service_summaries = ListCall(
        method="enterprise/getEnterpriseServices",
        request=GetEnterpriseServices,
        attributes=read("configuration"),
        item=EnterpriseServiceSummary,
    )
    """List enterprise network services by ID, logical ID, name and type only.

    ``get_enterprise_services`` parses each service by its type and refuses
    one of a type the models do not list. This lists them all."""

    _service_rows = ListCall(
        method="enterprise/getEnterpriseServices",
        request=GetEnterpriseServices,
        attributes=read("configuration"),
        item=_Row,
    )

    @helper(_service_rows.attributes)
    async def get_enterprise_service_rows(
        self, request: GetEnterpriseServices
    ) -> list[dict[str, Any]]:
        """List enterprise network services, each as the JSON object it came as."""
        return [row.root for row in await self._service_rows.send(request)]

    insert_enterprise_service = Call(
        method="enterprise/insertEnterpriseService",
        request=InsertEnterpriseService,
        attributes=OperationAttributes(kind="configuration", effect="create"),
        result=InsertionConfirmation,
    )
    """Create a new enterprise service.

    The service may be DNS, authentication, syslog, netflow, cloud security, etc."""

    delete_enterprise_service = Call(
        method="enterprise/deleteEnterpriseService",
        request=DeleteEnterpriseService,
        attributes=OperationAttributes(kind="configuration", effect="delete"),
        result=RowsModifiedConfirmation,
    )
    """Delete an enterprise service by ID or logical ID."""

    get_nsd_configuration = Call(
        method="enterprise/getNSDConfiguration",
        request=GetNsdConfiguration,
        attributes=read("configuration"),
        result=GetEnterpriseNsdConfigurationResult,
    )
    """Retrieve the NSD BGP configurations for an enterprise."""

    get_enterprise_private_networks = ListCall(
        method="enterprise/getEnterprisePrivateNetworks",
        request=GetEnterprisePrivateNetworks,
        attributes=read("configuration"),
        item=PrivateNetwork,
    )
    """List private network names in an enterprise.

    These objects are referenced within WAN configuration modules."""

    get_object_groups = ListCall(
        method="enterprise/getObjectGroups",
        request=GetObjectGroups,
        attributes=read("configuration"),
        item=cast("type[AnyObjectGroup]", AnyObjectGroup),
    )
    """List object groups used in firewall and business policies.

    Object groups are address groups and port groups."""

    _object_group_rows = ListCall(
        method="enterprise/getObjectGroups",
        request=GetObjectGroups,
        attributes=read("configuration"),
        item=_Row,
    )

    @helper(_object_group_rows.attributes)
    async def get_object_group_rows(
        self, request: GetObjectGroups
    ) -> list[dict[str, Any]]:
        """List object groups of one type, each as the JSON object it came as."""
        return [row.root for row in await self._object_group_rows.send(request)]

    insert_object_group = Call(
        method="enterprise/insertObjectGroup",
        request=InsertObjectGroup,
        attributes=OperationAttributes(kind="configuration", effect="create"),
        result=InsertionConfirmation,
    )
    """Create a new object group for use in firewall and business policies.

    An object group is an address group or a port group."""

    update_object_group = Call(
        method="enterprise/updateObjectGroup",
        request=UpdateObjectGroup,
        attributes=OperationAttributes(kind="configuration", effect="update"),
        result=RowsModifiedConfirmation,
    )
    """Update an existing object group's name, description, or data entries."""

    delete_object_group = Call(
        method="enterprise/deleteObjectGroup",
        request=DeleteObjectGroup,
        attributes=OperationAttributes(kind="configuration", effect="delete"),
        result=RowsModifiedConfirmation,
    )
    """Delete an object group.

    Fails if the object group is still referenced by profiles or edges."""

    get_enterprise_network_segments = ListCall(
        method="enterprise/getEnterpriseNetworkSegments",
        request=GetEnterpriseNetworkSegments,
        attributes=read("configuration"),
        item=NetworkSegment,
    )
    """List enterprise network segments with IDs and definitions. Segment 0 is the
    default.
    """

    insert_enterprise_network_segment = Call(
        method="enterprise/insertEnterpriseNetworkSegment",
        request=InsertEnterpriseNetworkSegment,
        attributes=OperationAttributes(kind="configuration", effect="create"),
        result=NetworkSegment,
    )
    """Create a new network segment (VRF) in the enterprise."""

    delete_enterprise_network_segment = Call(
        method="enterprise/deleteEnterpriseNetworkSegment",
        request=DeleteEnterpriseNetworkSegment,
        attributes=OperationAttributes(kind="configuration", effect="delete"),
        result=RowsModifiedConfirmation,
    )
    """Delete a network segment from the enterprise."""

    get_enterprise_custom_apps = ListCall(
        method="enterprise/getEnterpriseCustomApps",
        request=GetEnterpriseCustomApps,
        attributes=read("catalog"),
        item=CustomApp,
    )
    """List custom application definitions and their traffic matching criteria."""

    get_enterprise = Call(
        enterprise_selectors=frozenset({"id_", "enterprise_logical_id"}),
        method="enterprise/getEnterprise",
        request=GetEnterprise,
        attributes=read("inventory"),
        result=EnterpriseResult,
    )
    """Read enterprise identifiers, account details and service settings. Include
    enterpriseProxy in with_ for the associated partner.
    """

    get_enterprise_users = ListCall(
        enterprise_selectors=frozenset({"id_"}),
        method="enterprise/getEnterpriseUsers",
        request=GetEnterpriseUsers,
        attributes=read("access"),
        item=EnterpriseUser,
    )
    """List enterprise users with identities, roles and account status."""

    get_enterprise_gateway_handoff = Call(
        method="enterprise/getEnterpriseGatewayHandoff",
        request=GetEnterpriseGatewayHandoff,
        attributes=read("configuration"),
        result=EnterpriseGatewayHandoffResult,
    )
    """Inspect enterprise gateway handoff settings, including VLAN, QoS and NAT
    configuration.
    """

    get_enterprise_capabilities = Call(
        method="enterprise/getEnterpriseCapabilities",
        request=GetEnterpriseCapabilities,
        attributes=read("inventory"),
        result=EnterpriseCapabilitiesResult,
    )
    """Check which capabilities are enabled for an enterprise by capability name."""

    get_enterprise_addresses = ListCall(
        method="enterprise/getEnterpriseAddresses",
        request=GetEnterpriseAddresses,
        attributes=read("inventory"),
        item=EnterpriseAddressResult,
    )
    """List the IP addresses associated with the enterprise's Orchestrators, gateways
    and data centers.
    """

    get_enterprise_all_alerts_recipients = Call(
        method="enterprise/getEnterpriseAllAlertsRecipients",
        request=GetEnterpriseAllAlertsRecipients,
        attributes=read("configuration"),
        result=EnterpriseAllAlertsRecipientsResult,
    )
    """List enterprise alert recipients with their notification settings and email
    addresses.
    """

    get_enterprise_rate_limits = Call(
        method="enterprise/getEnterpriseRateLimits",
        request=GetEnterpriseRateLimits,
        attributes=read("inventory"),
        result=EnterpriseRateLimitsResult,
    )
    """Read enterprise API limits on concurrent requests and requests per time
    window.
    """

    get_enterprise_property = Call(
        method="enterprise/getEnterpriseProperty",
        request=GetEnterpriseProperty,
        attributes=read("configuration"),
        result=EnterprisePropertyResult,
    )
    """Look up an enterprise property by name, including its value, type and
    metadata.
    """

    get_enterprise_default_operator_configuration = Call(
        method="enterprise/getEnterpriseDefaultOperatorConfiguration",
        request=GetEnterpriseDefaultOperatorConfiguration,
        attributes=read("configuration"),
        result=EnterpriseDefaultOperatorConfigurationResult,
    )
    """Read the default operator profile that supplies base settings for the
    enterprise, including modules and version information.
    """

    get_enterprise_distributed_cost_calculation = Call(
        method="enterprise/getEnterpriseDistributedCostCalculation",
        request=GetEnterpriseDistributedCostCalculation,
        attributes=read("inventory"),
        result=EnterpriseDistributedCostCalculationResult,
    )
    """Check whether Edges participate in distributed route cost calculation."""

    get_enterprise_maximum_segments = Call(
        method="enterprise/getEnterpriseMaximumSegments",
        request=GetEnterpriseMaximumSegments,
        attributes=read("inventory"),
        result=EnterpriseMaximumSegmentsResult,
    )
    """Read the maximum number of network segments the enterprise may define."""

    get_enterprise_operator_configuration = Call(
        method="enterprise/getEnterpriseOperatorConfiguration",
        request=GetEnterpriseOperatorConfiguration,
        attributes=read("configuration"),
        result=EnterpriseOperatorConfigurationResult,
    )
    """Read the enterprise's assigned operator profile and software image, optionally
    including its modules.
    """

    get_enterprise_specific_operator_configurations = ListCall(
        method="enterprise/getEnterpriseSpecificOperatorConfigurations",
        request=GetEnterpriseSpecificOperatorConfigurations,
        attributes=read("configuration"),
        item=EnterpriseSpecificOperatorConfigurationsResult,
    )
    """List the additional operator profiles available to the enterprise for Edge
    configuration.
    """

    get_enterprises_missing_gateway = ListCall(
        method="enterprise/getEnterprisesMissingGateway",
        request=GetEnterprisesMissingGateway,
        attributes=read("inventory"),
        item=EnterprisesMissingGatewayResult,
    )
    """Find enterprises missing a gateway assignment of the requested type."""

    get_enterprises_with_property = ListCall(
        method="enterprise/getEnterprisesWithProperty",
        request=GetEnterprisesWithProperty,
        attributes=read("configuration"),
        item=EnterprisesWithPropertyResult,
    )
    """Find enterprises with the specified property."""

    get_auth_migration_status = Call(
        method="enterprise/getAuthMigrationStatus",
        request=GetAuthMigrationStatus,
        attributes=read("status"),
        result=AuthMigrationStatusResult,
    )
    """Check authentication migration progress and status for each selected
    enterprise.
    """

    get_enterprise_api_tokens = ListCall(
        method="enterprise/getApiTokens",
        request=GetEnterpriseApiTokens,
        attributes=read("access"),
        item=EnterpriseApiTokenResult,
    )
    """List enterprise API token names and lifetimes. The token value is available only
    at creation.
    """

    create_enterprise_api_token = Call(
        method="enterprise/createApiToken",
        request=CreateUserApiToken,
        attributes=OperationAttributes(kind="access", effect="create"),
        result=CreatedApiToken,
    )
    """Create an API token for an enterprise user and return its ID. The VCO refuses a
    name it has used before at this level, even for a revoked token.
    """

    download_enterprise_api_token = Call(
        method="enterprise/downloadApiToken",
        request=ApiTokenId,
        attributes=OperationAttributes(kind="access", effect="action"),
        result=ApiTokenValue,
    )
    """Fetch the value of a newly created API token. The VCO gives it only once."""

    revoke_enterprise_api_token = Call(
        method="enterprise/revokeApiToken",
        request=ApiTokenId,
        attributes=OperationAttributes(kind="access", effect="delete"),
        result=RowsModifiedConfirmation,
    )
    """Revoke an API token by ID. It stops working at once."""

    refresh_enterprise_api_token = Call(
        method="enterprise/refreshApiToken",
        request=RefreshApiToken,
        attributes=OperationAttributes(kind="access", effect="action"),
        result=ApiTokenValue,
    )
    """Replace the value of an enterprise user's or a partner user's API token and start
    its lifetime again. The old value stops working at once.
    """

    get_security_objects = ListCall(
        method="enterprise/getSecurityObjects",
        request=GetEnterpriseSecurityObjects,
        attributes=read("configuration"),
        item=EnterpriseSecurityObjectResult,
    )
    """List enterprise security objects, including address and service groups used by
    firewall rules.
    """

    get_enterprise_alert_configurations = ListCall(
        method="enterprise/getEnterpriseAlertConfigurations",
        request=GetEnterpriseAlertConfigurations,
        attributes=read("configuration"),
        item=EnterpriseAlertConfigurationResult,
    )
    """List alert rules with their event types, severity, notification recipients and
    thresholds.
    """

    _get_enterprise_route_table = Call(
        method="enterprise/getEnterpriseRouteTable",
        request=GetEnterpriseRouteTable,
        attributes=read("status"),
        result=EnterpriseRouteTableResult,
    )

    @helper(_get_enterprise_route_table.attributes)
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
        attributes=read("configuration"),
        result=EnterpriseRouteConfigurationResult,
    )
    """Read global route advertisement preferences and routing configuration for the
    enterprise.
    """

    get_enterprise_use_nsd_policy = Call(
        method="enterprise/getEnterpriseUseNSDPolicy",
        request=GetEnterpriseUseNsdPolicy,
        attributes=read("configuration"),
        result=EnterpriseUseNsdPolicyResult,
    )
    """Check whether enterprise policies can steer traffic through non-SD-WAN
    destinations.
    """

    get_enterprise_alerts = PagedRead(
        method="enterprise/getEnterpriseAlertsList",
        request=GetEnterpriseAlertsList,
        attributes=read("events"),
        item=EnterpriseAlertItem,
    )
    """Read an enterprise's alerts in *interval*, built-in and configured alike.

    Newest first unless *sort* says otherwise. The VCO applies what it can of
    *filters* and *sort*; pyvelo applies the rest and records the split as the
    read's ``filter_report``."""

    enable_cluster_hub = Call(
        method="enterprise/enableClusterForEdgeHub",
        request=EnableClusterHub,
        attributes=OperationAttributes(kind="configuration", effect="update"),
        result=EnterpriseServiceBase,
    )
    """Designate a cluster as a VPN hub on a profile segment."""

    enable_cluster_to_edge_bridge = Call(
        method="enterprise/enableClusterForEdgeToEdgeBridge",
        request=EnableClusterToEdgeBridge,
        attributes=OperationAttributes(kind="configuration", effect="update"),
        result=EnterpriseServiceBase,
    )
    """Designate a cluster hub as a site-to-site bridge on a profile segment."""

    enable_cluster_backhaul = Call(
        method="enterprise/enableClusterForBackHaul",
        request=EnableClusterBackHaul,
        attributes=OperationAttributes(kind="configuration", effect="update"),
        result=EnterpriseServiceBase,
    )
    """Designate a cluster hub for backhaul on a profile segment."""

    disable_cluster_hub = Call(
        method="enterprise/disableClusterForEdgeHub",
        request=DisableClusterHub,
        attributes=OperationAttributes(kind="configuration", effect="update"),
        result=EnterpriseServiceBase,
    )
    """Remove VPN hub designation from a cluster on a profile segment."""

    disable_cluster_to_edge_bridge = Call(
        method="enterprise/disableClusterForEdgeToEdgeBridge",
        request=DisableClusterToEdgeBridge,
        attributes=OperationAttributes(kind="configuration", effect="update"),
        result=EnterpriseServiceBase,
    )
    """Remove a cluster's site-to-site bridge designation on a profile segment."""

    disable_cluster_backhaul = Call(
        method="enterprise/disableClusterForBackHaul",
        request=DisableClusterBackHaul,
        attributes=OperationAttributes(kind="configuration", effect="update"),
        result=EnterpriseServiceBase,
    )
    """Remove backhaul designation from a cluster on a profile segment."""


async def enterprise_identity(
    group: EnterpriseGroup, enterprise_id: int | None
) -> EnterpriseIdentity:
    """The identity of the enterprise *enterprise_id*, or of the session's own."""
    request = GetEnterprise()
    if enterprise_id is not None:
        request.enterprise_id = enterprise_id
    enterprise = await group.get_enterprise.send(request)
    logical_id = enterprise.logical_id
    if logical_id is None or logical_id is MISSING:
        raise VcoOperationError(
            "enterprise/getEnterprise",
            f"enterprise {enterprise.name!r} has no logical ID",
        )
    return EnterpriseIdentity(enterprise.id_, logical_id, enterprise.name)
