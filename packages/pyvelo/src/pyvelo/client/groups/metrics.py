"""The metrics group as endpoint declarations, one per VCO method."""

from typing import Any, final

from pyvelo.client.endpoints import (
    Call,
    FilteredList,
    Group,
    ListCall,
    PagedRead,
    SortedList,
)
from pyvelo.client.filters.spec import FilterSpec
from pyvelo.client.operations._tagging import PM_FLOW, PM_HEALTH, PM_QOE, SECURITY
from pyvelo.client.operations.metrics import (
    RELEASE_6_0,
    RELEASE_6_4,
)
from pyvelo.client.paged import Paged
from pyvelo.client.schemas.metrics import (
    EdgeAppLinkMetricsItem,
    EdgeAppLinkSeriesItem,
    EdgeAppMetricsItem,
    EdgeAppSeriesItem,
    EdgeCategoryMetricsItem,
    EdgeCategorySeriesItem,
    EdgeDestMetricsItem,
    EdgeDestSeriesItem,
    EdgeDeviceMetricsItem,
    EdgeDeviceSeriesItem,
    EdgeLinkMetricsItem,
    EdgeLinkSeriesItem,
    EdgeNetworkInterfaceMetricsItem,
    EdgeNetworkInterfaceSeriesItem,
    EdgeSegmentMetricsItem,
    EdgeSegmentSeriesItem,
    EdgeStatusMetricsResult,
    EdgeStatusSeriesResult,
    EnterpriseFirewallEdgeCountMetricsResult,
    EnterpriseFlowMetricsItem,
    FirewallEdgeSummaryMetricsItem,
    FirewallIdpsMetricsItem,
    FirewallIdpsSeriesItem,
    FirewallMaliciousIpMetricsItem,
    FirewallUrlCategoryMetricsItem,
    FirewallUrlReputationMetricsItem,
    FlowVisibilityItem,
    GatewayStatusMetricsResult,
    GatewayStatusSeriesResult,
    GetEdgeAppLinkMetrics,
    GetEdgeAppLinkSeries,
    GetEdgeAppMetrics,
    GetEdgeAppSeries,
    GetEdgeCategoryMetrics,
    GetEdgeCategorySeries,
    GetEdgeDestMetrics,
    GetEdgeDestSeries,
    GetEdgeDeviceMetrics,
    GetEdgeDeviceSeries,
    GetEdgeFirewallIdpsMetrics,
    GetEdgeFirewallIdpsSeries,
    GetEdgeFirewallMaliciousIpMetrics,
    GetEdgeFirewallUrlCategoryMetrics,
    GetEdgeFirewallUrlReputationMetrics,
    GetEdgeFlowVisibilityMetrics,
    GetEdgeLinkMetrics,
    GetEdgeLinkSeries,
    GetEdgeNetworkInterfaceMetrics,
    GetEdgeNetworkInterfaceSeries,
    GetEdgeSdwanPeerPathMetrics,
    GetEdgeSdwanPeerPathSeries,
    GetEdgeSegmentMetrics,
    GetEdgeSegmentSeries,
    GetEdgeStatusMetrics,
    GetEdgeStatusSeries,
    GetEnterpriseFirewallEdgeCountMetrics,
    GetEnterpriseFirewallEdgeSummaryMetrics,
    GetEnterpriseFirewallIdpsMetrics,
    GetEnterpriseFirewallMaliciousIpMetrics,
    GetEnterpriseFirewallUrlCategoryMetrics,
    GetEnterpriseFirewallUrlReputationMetrics,
    GetEnterpriseFlowMetrics,
    GetGatewayStatusMetrics,
    GetGatewayStatusSeries,
    GetNsdEdgeTunnelStats,
    GetNsdTunnelStats,
    NsdEdgeTunnelStatsResultItem,
    NsdTunnelStatsResultItem,
    SdwanEdgePeerPathMetricsItem,
    SdwanEdgePeerPathSeriesItem,
    dest_filterable,
)
from pyvelo.core.versions import Availability


def _drop_summary_rows(read: Paged[FlowVisibilityItem]) -> Paged[FlowVisibilityItem]:
    return read.filter(lambda item: not item.is_summary_row(), budgeted=False)


def _dest_spec(request: GetEdgeDestMetrics | GetEdgeDestSeries) -> FilterSpec[Any]:
    return dest_filterable(request.attribute)


@final
class MetricsGroup(Group):
    """The VCO's ``metrics/`` methods."""

    get_edge_sdwan_peer_path_metrics = ListCall(
        method="metrics/getEdgeSDWANPeerPathMetrics",
        request=GetEdgeSdwanPeerPathMetrics,
        item=SdwanEdgePeerPathMetricsItem,
        tags=frozenset({PM_QOE}),
    )
    """Retrieve aggregated SD-WAN peer path quality metrics for an edge."""

    get_edge_sdwan_peer_path_series = ListCall(
        method="metrics/getEdgeSDWANPeerPathSeries",
        request=GetEdgeSdwanPeerPathSeries,
        item=SdwanEdgePeerPathSeriesItem,
        tags=frozenset({PM_QOE}),
    )
    """Retrieve time-series SD-WAN peer path quality metrics for an edge."""

    get_enterprise_flow_metrics = FilteredList(
        method="metrics/getEnterpriseFlowMetrics",
        request=GetEnterpriseFlowMetrics,
        item=EnterpriseFlowMetricsItem,
        tags=frozenset({PM_FLOW}),
    )
    """Retrieve flow-level traffic metrics for an enterprise over a time interval."""

    get_edge_app_metrics = FilteredList(
        method="metrics/getEdgeAppMetrics",
        request=GetEdgeAppMetrics,
        item=EdgeAppMetricsItem,
        tags=frozenset({PM_FLOW}),
    )
    """Get flow metric aggregate data by application for an edge."""

    get_edge_device_metrics = FilteredList(
        method="metrics/getEdgeDeviceMetrics",
        request=GetEdgeDeviceMetrics,
        item=EdgeDeviceMetricsItem,
        tags=frozenset({PM_FLOW}),
    )
    """Get flow metric aggregate data by client device for an edge."""

    get_edge_status_metrics = Call(
        method="metrics/getEdgeStatusMetrics",
        request=GetEdgeStatusMetrics,
        result=EdgeStatusMetricsResult,
        tags=frozenset({PM_HEALTH}),
    )
    """Get edge healthStats metric summaries for an interval."""

    get_edge_link_metrics = ListCall(
        method="metrics/getEdgeLinkMetrics",
        request=GetEdgeLinkMetrics,
        item=EdgeLinkMetricsItem,
        tags=frozenset({PM_QOE}),
    )
    """Get summary transport metrics by WAN link for an edge."""

    get_edge_flow_visibility_metrics = PagedRead(
        method="metrics/getEdgeFlowVisibilityMetrics",
        request=GetEdgeFlowVisibilityMetrics,
        item=FlowVisibilityItem,
        finish=_drop_summary_rows,
        tags=frozenset({PM_FLOW}),
    )
    """Get individual flow stats for an edge."""

    get_edge_link_series = ListCall(
        method="metrics/getEdgeLinkSeries",
        request=GetEdgeLinkSeries,
        item=EdgeLinkSeriesItem,
        tags=frozenset({PM_QOE}),
    )
    """Get WAN link transport metric time series for an edge."""

    get_edge_status_series = Call(
        method="metrics/getEdgeStatusSeries",
        request=GetEdgeStatusSeries,
        result=EdgeStatusSeriesResult,
        tags=frozenset({PM_HEALTH}),
    )
    """Get edge healthStats time series for an interval."""

    get_edge_app_series = FilteredList(
        method="metrics/getEdgeAppSeries",
        request=GetEdgeAppSeries,
        item=EdgeAppSeriesItem,
        series=True,
        tags=frozenset({PM_FLOW}),
    )
    """Get flow metric time series data by application for an edge."""

    get_edge_category_metrics = FilteredList(
        method="metrics/getEdgeCategoryMetrics",
        request=GetEdgeCategoryMetrics,
        item=EdgeCategoryMetricsItem,
        tags=frozenset({PM_FLOW}),
    )
    """Get flow metric aggregate data by application category for an edge."""

    get_edge_dest_metrics = FilteredList(
        method="metrics/getEdgeDestMetrics",
        request=GetEdgeDestMetrics,
        item=EdgeDestMetricsItem,
        spec=_dest_spec,
        tags=frozenset({PM_FLOW}),
    )
    """Get flow metric aggregate data by destination for an edge."""

    get_edge_segment_metrics = FilteredList(
        method="metrics/getEdgeSegmentMetrics",
        request=GetEdgeSegmentMetrics,
        item=EdgeSegmentMetricsItem,
        tags=frozenset({PM_FLOW}),
    )
    """Get flow metric aggregate data by network segment for an edge."""

    get_edge_network_interface_metrics = ListCall(
        method="metrics/getEdgeNetworkInterfaceMetrics",
        request=GetEdgeNetworkInterfaceMetrics,
        item=EdgeNetworkInterfaceMetricsItem,
        tags=frozenset({PM_HEALTH}),
        availability=Availability(RELEASE_6_4),
    )
    """Get network interface stats summaries for an edge."""

    get_edge_network_interface_series = ListCall(
        method="metrics/getEdgeNetworkInterfaceSeries",
        request=GetEdgeNetworkInterfaceSeries,
        item=EdgeNetworkInterfaceSeriesItem,
        tags=frozenset({PM_HEALTH}),
        availability=Availability(RELEASE_6_4),
    )
    """Get network interface stats time series for an edge."""

    get_edge_app_link_metrics = FilteredList(
        method="metrics/getEdgeAppLinkMetrics",
        request=GetEdgeAppLinkMetrics,
        item=EdgeAppLinkMetricsItem,
        tags=frozenset({PM_FLOW}),
    )
    """Get flow metric aggregate data by WAN link for an edge."""

    get_edge_app_link_series = FilteredList(
        method="metrics/getEdgeAppLinkSeries",
        request=GetEdgeAppLinkSeries,
        item=EdgeAppLinkSeriesItem,
        series=True,
        tags=frozenset({PM_FLOW}),
    )
    """Get flow metric time series data by WAN link for an edge."""

    get_edge_category_series = FilteredList(
        method="metrics/getEdgeCategorySeries",
        request=GetEdgeCategorySeries,
        item=EdgeCategorySeriesItem,
        series=True,
        tags=frozenset({PM_FLOW}),
    )
    """Get flow metric time series data by application category for an edge."""

    get_edge_dest_series = FilteredList(
        method="metrics/getEdgeDestSeries",
        request=GetEdgeDestSeries,
        item=EdgeDestSeriesItem,
        series=True,
        spec=_dest_spec,
        tags=frozenset({PM_FLOW}),
    )
    """Get flow metric time series data by destination for an edge."""

    get_edge_device_series = FilteredList(
        method="metrics/getEdgeDeviceSeries",
        request=GetEdgeDeviceSeries,
        item=EdgeDeviceSeriesItem,
        series=True,
        tags=frozenset({PM_FLOW}),
    )
    """Get flow metric time series data by client device for an edge."""

    get_edge_segment_series = FilteredList(
        method="metrics/getEdgeSegmentSeries",
        request=GetEdgeSegmentSeries,
        item=EdgeSegmentSeriesItem,
        series=True,
        tags=frozenset({PM_FLOW}),
    )
    """Get flow metric time series data by network segment for an edge."""

    get_gateway_status_metrics = Call(
        method="metrics/getGatewayStatusMetrics",
        request=GetGatewayStatusMetrics,
        result=GatewayStatusMetricsResult,
        tags=frozenset({PM_HEALTH}),
    )
    """Get Gateway health metric summaries (min, max, average) for a time interval."""

    get_gateway_status_series = Call(
        method="metrics/getGatewayStatusSeries",
        request=GetGatewayStatusSeries,
        result=GatewayStatusSeriesResult,
        tags=frozenset({PM_HEALTH}),
    )
    """Get Gateway health metric time series data for a time interval."""

    get_edge_firewall_idps_metrics = SortedList(
        method="metrics/getEdgeFirewallIdpsMetrics",
        request=GetEdgeFirewallIdpsMetrics,
        item=FirewallIdpsMetricsItem,
        tags=frozenset({SECURITY}),
    )
    """Get an edge's Firewall IDPS (Intrusion Detection and Prevention) metrics."""

    get_edge_firewall_idps_series = ListCall(
        method="metrics/getEdgeFirewallIdpsSeries",
        request=GetEdgeFirewallIdpsSeries,
        item=FirewallIdpsSeriesItem,
        tags=frozenset({SECURITY}),
    )
    """Get Firewall IDPS time series data for a specific edge by dimension."""

    get_edge_firewall_malicious_ip_metrics = SortedList(
        method="metrics/getEdgeFirewallMaliciousIpMetrics",
        request=GetEdgeFirewallMaliciousIpMetrics,
        item=FirewallMaliciousIpMetricsItem,
        tags=frozenset({SECURITY}),
        availability=Availability(RELEASE_6_0),
    )
    """Get an edge's Firewall Malicious IP metrics."""

    get_edge_firewall_url_category_metrics = FilteredList(
        method="metrics/getEdgeFirewallUrlCategoryMetrics",
        request=GetEdgeFirewallUrlCategoryMetrics,
        item=FirewallUrlCategoryMetricsItem,
        tags=frozenset({SECURITY}),
        availability=Availability(RELEASE_6_0),
    )
    """Get aggregate URL category filtering metrics for a specific edge."""

    get_edge_firewall_url_reputation_metrics = SortedList(
        method="metrics/getEdgeFirewallUrlReputationMetrics",
        request=GetEdgeFirewallUrlReputationMetrics,
        item=FirewallUrlReputationMetricsItem,
        tags=frozenset({SECURITY}),
        availability=Availability(RELEASE_6_0),
    )
    """Get an edge's URL reputation metrics."""

    get_enterprise_firewall_idps_metrics = FilteredList(
        method="metrics/getEnterpriseFirewallIdpsMetrics",
        request=GetEnterpriseFirewallIdpsMetrics,
        item=FirewallIdpsMetricsItem,
        tags=frozenset({SECURITY}),
    )
    """Get aggregate Firewall IDPS metrics across all edges in the enterprise."""

    get_enterprise_firewall_edge_count_metrics = Call(
        method="metrics/getEnterpriseFirewallEdgeCountMetrics",
        request=GetEnterpriseFirewallEdgeCountMetrics,
        result=EnterpriseFirewallEdgeCountMetricsResult,
        tags=frozenset({SECURITY}),
        availability=Availability(RELEASE_6_0),
    )
    """Get total and impacted Edge counts for an enterprise."""

    get_enterprise_firewall_edge_summary_metrics = SortedList(
        method="metrics/getEnterpriseFirewallEdgeSummaryMetrics",
        request=GetEnterpriseFirewallEdgeSummaryMetrics,
        item=FirewallEdgeSummaryMetricsItem,
        tags=frozenset({SECURITY}),
        availability=Availability(RELEASE_6_0),
    )
    """Get each edge's firewall action counts per security engine."""

    get_enterprise_firewall_malicious_ip_metrics = SortedList(
        method="metrics/getEnterpriseFirewallMaliciousIpMetrics",
        request=GetEnterpriseFirewallMaliciousIpMetrics,
        item=FirewallMaliciousIpMetricsItem,
        tags=frozenset({SECURITY}),
        availability=Availability(RELEASE_6_0),
    )
    """Get Firewall Malicious IP metrics across the enterprise's edges."""

    get_enterprise_firewall_url_category_metrics = FilteredList(
        method="metrics/getEnterpriseFirewallUrlCategoryMetrics",
        request=GetEnterpriseFirewallUrlCategoryMetrics,
        item=FirewallUrlCategoryMetricsItem,
        tags=frozenset({SECURITY}),
        availability=Availability(RELEASE_6_0),
    )
    """Get aggregate URL category filtering metrics across all enterprise edges."""

    get_enterprise_firewall_url_reputation_metrics = SortedList(
        method="metrics/getEnterpriseFirewallUrlReputationMetrics",
        request=GetEnterpriseFirewallUrlReputationMetrics,
        item=FirewallUrlReputationMetricsItem,
        tags=frozenset({SECURITY}),
        availability=Availability(RELEASE_6_0),
    )
    """Get URL reputation metrics across the enterprise's edges."""

    get_nsd_tunnel_stats = ListCall(
        method="metrics/getNSDTunnelStats",
        request=GetNsdTunnelStats,
        item=NsdTunnelStatsResultItem,
        tags=frozenset({PM_HEALTH}),
        availability=Availability(RELEASE_6_0),
    )
    """Get NSD Gateway tunnel stats metric time series for a time interval."""

    get_nsd_edge_tunnel_stats = ListCall(
        method="metrics/getNSDEdgeTunnelStats",
        request=GetNsdEdgeTunnelStats,
        item=NsdEdgeTunnelStatsResultItem,
        tags=frozenset({PM_HEALTH}),
        availability=Availability(RELEASE_6_4),
    )
    """Get NSD Edge tunnel stats metric time series for a time interval."""
