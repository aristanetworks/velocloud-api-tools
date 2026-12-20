"""The metrics group as endpoint declarations, one per VCO method."""

from typing import Final, final

from pyvelo.client.attributes import LINK_SERIES_READ, read
from pyvelo.client.endpoints import (
    Call,
    FilteredList,
    Group,
    ListCall,
    PagedRead,
    SortedList,
)
from pyvelo.client.filters.spec import FilterSpec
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
    EdgeFlowFilter,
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
from pyvelo.client.tags import PM_FLOW, PM_HEALTH, PM_QOE, SECURITY
from pyvelo.core.versions import Availability, FeatureRelease

_RELEASE_6_0: Final = FeatureRelease(6, 0)
_RELEASE_6_4: Final = FeatureRelease(6, 4)


def _drop_summary_rows(read: Paged[FlowVisibilityItem]) -> Paged[FlowVisibilityItem]:
    return read.filter(lambda item: not item.is_summary_row(), budgeted=False)


def _dest_spec(
    request: GetEdgeDestMetrics | GetEdgeDestSeries,
) -> FilterSpec[list[EdgeFlowFilter]]:
    return dest_filterable(request.attribute)


_FLOW_METRICS_READ = read("flow", "metrics", "applications")
_FIREWALL_IDPS_METRICS_READ = read("firewall_idps", "metrics", "security")
_FIREWALL_MALICIOUS_IP_METRICS_READ = read(
    "firewall_malicious_ip", "metrics", "security"
)
_FIREWALL_URL_CATEGORY_METRICS_READ = read(
    "firewall_url_category", "metrics", "security"
)
_FIREWALL_URL_REPUTATION_METRICS_READ = read(
    "firewall_url_reputation", "metrics", "security"
)
_EDGE_METRICS_READ = read("edge", "metrics", "security", summary=True)
_NSD_TUNNEL_METRICS_READ = read("nsd_tunnel", "metrics", "services")


@final
class MetricsGroup(Group):
    """The VCO's ``metrics/`` methods."""

    get_edge_sdwan_peer_path_metrics = ListCall(
        attributes=read("path", "metrics", "overlay"),
        method="metrics/getEdgeSDWANPeerPathMetrics",
        request=GetEdgeSdwanPeerPathMetrics,
        item=SdwanEdgePeerPathMetricsItem,
        tags=frozenset({PM_QOE}),
    )
    """Summarize traffic and performance over the selected interval for each SD-WAN
    peer and path.
    """

    get_edge_sdwan_peer_path_series = ListCall(
        attributes=read("path", "series", "overlay"),
        method="metrics/getEdgeSDWANPeerPathSeries",
        request=GetEdgeSdwanPeerPathSeries,
        item=SdwanEdgePeerPathSeriesItem,
        tags=frozenset({PM_QOE}),
    )
    """Read per-path metric series for SD-WAN peers, with timestamps and sampling
    intervals.
    """

    get_enterprise_flow_metrics = FilteredList(
        attributes=_FLOW_METRICS_READ,
        method="metrics/getEnterpriseFlowMetrics",
        request=GetEnterpriseFlowMetrics,
        item=EnterpriseFlowMetricsItem,
        tags=frozenset({PM_FLOW}),
    )
    """Summarize enterprise traffic by the selected flow dimension. Rows include flow
    classification, traffic totals and the applicable business policy action.
    """

    get_edge_app_metrics = FilteredList(
        attributes=read("app", "metrics", "applications"),
        method="metrics/getEdgeAppMetrics",
        request=GetEdgeAppMetrics,
        item=EdgeAppMetricsItem,
        tags=frozenset({PM_FLOW}),
    )
    """Summarize Edge traffic in bytes, packets and duration by application."""

    get_edge_device_metrics = FilteredList(
        attributes=read("device", "metrics", "applications"),
        method="metrics/getEdgeDeviceMetrics",
        request=GetEdgeDeviceMetrics,
        item=EdgeDeviceMetricsItem,
        tags=frozenset({PM_FLOW}),
    )
    """Summarize Edge traffic by client device over the selected interval."""

    get_edge_status_metrics = Call(
        attributes=read("edge", "metrics", "platform"),
        method="metrics/getEdgeStatusMetrics",
        request=GetEdgeStatusMetrics,
        result=EdgeStatusMetricsResult,
        tags=frozenset({PM_HEALTH}),
    )
    """Read minimum, maximum and average Edge health metrics such as CPU, memory, flow
    and tunnel counts.
    """

    get_edge_link_metrics = ListCall(
        attributes=read("link", "metrics", "overlay"),
        method="metrics/getEdgeLinkMetrics",
        request=GetEdgeLinkMetrics,
        item=EdgeLinkMetricsItem,
        tags=frozenset({PM_QOE}),
    )
    """Summarize traffic and performance for each WAN link on the Edge."""

    get_edge_flow_visibility_metrics = PagedRead(
        attributes=_FLOW_METRICS_READ,
        method="metrics/getEdgeFlowVisibilityMetrics",
        request=GetEdgeFlowVisibilityMetrics,
        item=FlowVisibilityItem,
        finish=_drop_summary_rows,
        tags=frozenset({PM_FLOW}),
    )
    """Get individual flow stats for an edge.

    Returns detailed per-flow statistics showing individual network flows
    (connections) traversing the edge. Each entry corresponds to a single flow with
    source/destination, application, bytes transferred, and routing information.
    Useful for deep traffic inspection and troubleshooting specific connections.

    The VCO's per-page "other" summary row is dropped. The VCO applies what it can
    of *filters* and *sort*; pyvelo applies the rest and records the split as the
    read's ``filter_report``, with *quick_search*, which is matched literally."""

    get_edge_link_series = ListCall(
        attributes=LINK_SERIES_READ,
        method="metrics/getEdgeLinkSeries",
        request=GetEdgeLinkSeries,
        item=EdgeLinkSeriesItem,
        tags=frozenset({PM_QOE}),
    )
    """Read a time series of traffic and performance metrics for each WAN link on the
    Edge.
    """

    get_edge_status_series = Call(
        attributes=read("edge", "series", "platform"),
        method="metrics/getEdgeStatusSeries",
        request=GetEdgeStatusSeries,
        result=EdgeStatusSeriesResult,
        tags=frozenset({PM_HEALTH}),
    )
    """Read time-stamped Edge health samples for the requested metrics."""

    get_edge_app_series = FilteredList(
        attributes=read("app", "series", "applications"),
        method="metrics/getEdgeAppSeries",
        request=GetEdgeAppSeries,
        item=EdgeAppSeriesItem,
        tags=frozenset({PM_FLOW}),
    )
    """Read Edge traffic samples grouped by application, including byte and packet
    counts.
    """

    get_edge_category_metrics = FilteredList(
        attributes=read("app_category", "metrics", "applications"),
        method="metrics/getEdgeCategoryMetrics",
        request=GetEdgeCategoryMetrics,
        item=EdgeCategoryMetricsItem,
        tags=frozenset({PM_FLOW}),
    )
    """Summarize Edge traffic by application category over the selected interval."""

    get_edge_dest_metrics = FilteredList(
        attributes=read("destination", "metrics", "applications"),
        method="metrics/getEdgeDestMetrics",
        request=GetEdgeDestMetrics,
        item=EdgeDestMetricsItem,
        spec=_dest_spec,
        tags=frozenset({PM_FLOW}),
    )
    """Summarize Edge traffic by destination, using the selected destination attribute
    for grouping.
    """

    get_edge_segment_metrics = FilteredList(
        attributes=read("segment", "metrics", "platform"),
        method="metrics/getEdgeSegmentMetrics",
        request=GetEdgeSegmentMetrics,
        item=EdgeSegmentMetricsItem,
        tags=frozenset({PM_FLOW}),
    )
    """Summarize Edge traffic for each network segment."""

    get_edge_network_interface_metrics = ListCall(
        attributes=read("interface", "metrics", "overlay"),
        method="metrics/getEdgeNetworkInterfaceMetrics",
        request=GetEdgeNetworkInterfaceMetrics,
        item=EdgeNetworkInterfaceMetricsItem,
        tags=frozenset({PM_HEALTH}),
        availability=Availability(_RELEASE_6_4),
    )
    """Summarize traffic and performance for each network interface on the Edge."""

    get_edge_network_interface_series = ListCall(
        attributes=read("interface", "series", "overlay"),
        method="metrics/getEdgeNetworkInterfaceSeries",
        request=GetEdgeNetworkInterfaceSeries,
        item=EdgeNetworkInterfaceSeriesItem,
        tags=frozenset({PM_HEALTH}),
        availability=Availability(_RELEASE_6_4),
    )
    """Read time-stamped traffic samples for each network interface on the Edge."""

    get_edge_app_link_metrics = FilteredList(
        attributes=read("app", "metrics", "applications", anchor="edge"),
        method="metrics/getEdgeAppLinkMetrics",
        request=GetEdgeAppLinkMetrics,
        item=EdgeAppLinkMetricsItem,
        tags=frozenset({PM_FLOW}),
    )
    """Summarize application traffic on each WAN link of the Edge."""

    get_edge_app_link_series = FilteredList(
        attributes=read("app", "series", "applications", anchor="edge"),
        method="metrics/getEdgeAppLinkSeries",
        request=GetEdgeAppLinkSeries,
        item=EdgeAppLinkSeriesItem,
        tags=frozenset({PM_FLOW}),
    )
    """Read a time series of application traffic for each WAN link of the Edge."""

    get_edge_category_series = FilteredList(
        attributes=read("app_category", "series", "applications"),
        method="metrics/getEdgeCategorySeries",
        request=GetEdgeCategorySeries,
        item=EdgeCategorySeriesItem,
        tags=frozenset({PM_FLOW}),
    )
    """Read Edge traffic samples grouped by application category."""

    get_edge_dest_series = FilteredList(
        attributes=read("destination", "series", "applications"),
        method="metrics/getEdgeDestSeries",
        request=GetEdgeDestSeries,
        item=EdgeDestSeriesItem,
        spec=_dest_spec,
        tags=frozenset({PM_FLOW}),
    )
    """Read Edge traffic samples grouped by the selected destination attribute."""

    get_edge_device_series = FilteredList(
        attributes=read("device", "series", "applications"),
        method="metrics/getEdgeDeviceSeries",
        request=GetEdgeDeviceSeries,
        item=EdgeDeviceSeriesItem,
        tags=frozenset({PM_FLOW}),
    )
    """Read Edge traffic samples for each client device."""

    get_edge_segment_series = FilteredList(
        attributes=read("segment", "series", "platform"),
        method="metrics/getEdgeSegmentSeries",
        request=GetEdgeSegmentSeries,
        item=EdgeSegmentSeriesItem,
        tags=frozenset({PM_FLOW}),
    )
    """Read Edge traffic samples for each network segment."""

    get_gateway_status_metrics = Call(
        attributes=read("gateway", "metrics", "platform"),
        method="metrics/getGatewayStatusMetrics",
        request=GetGatewayStatusMetrics,
        result=GatewayStatusMetricsResult,
        tags=frozenset({PM_HEALTH}),
    )
    """Read minimum, maximum and average gateway health metrics, including CPU, memory,
    tunnel counts, connected Edges and handoff queue drops.
    """

    get_gateway_status_series = Call(
        attributes=read("gateway", "series", "platform"),
        method="metrics/getGatewayStatusSeries",
        request=GetGatewayStatusSeries,
        result=GatewayStatusSeriesResult,
        tags=frozenset({PM_HEALTH}),
    )
    """Read gateway health series. Each requested metric has a start time, sampling
    interval and sequence of values.
    """

    get_edge_firewall_idps_metrics = SortedList(
        attributes=_FIREWALL_IDPS_METRICS_READ,
        method="metrics/getEdgeFirewallIdpsMetrics",
        request=GetEdgeFirewallIdpsMetrics,
        item=FirewallIdpsMetricsItem,
        tags=frozenset({SECURITY}),
    )
    """Get an edge's Firewall IDPS (Intrusion Detection and Prevention) metrics.

    One entry per value of the request's dimension (e.g., signatureName,
    threatImpact, threatSourceIp), with threat counts, severity, signature IDs and
    categories (e.g., "trojan-activity") over the interval. The VCO ranks by
    *sort*, threats count unless told, and keeps its top rows; the
    ``filter_report`` beside them records the rank sent."""

    get_edge_firewall_idps_series = ListCall(
        attributes=read("firewall_idps", "series", "security"),
        method="metrics/getEdgeFirewallIdpsSeries",
        request=GetEdgeFirewallIdpsSeries,
        item=FirewallIdpsSeriesItem,
        tags=frozenset({SECURITY}),
    )
    """Read Edge firewall IDPS threat counts over time. Each series represents one
    value of the selected dimension, such as threat impact.
    """

    get_edge_firewall_malicious_ip_metrics = SortedList(
        attributes=_FIREWALL_MALICIOUS_IP_METRICS_READ,
        method="metrics/getEdgeFirewallMaliciousIpMetrics",
        request=GetEdgeFirewallMaliciousIpMetrics,
        item=FirewallMaliciousIpMetricsItem,
        tags=frozenset({SECURITY}),
        availability=Availability(_RELEASE_6_0),
    )
    """Get an edge's Firewall Malicious IP metrics.

    One entry per value of the request's dimension (e.g., IP address, action,
    category, country), with threatsCount, monitoredThreatsCount and
    blockedThreatsCount over the interval. The VCO ranks by *sort*, threats count
    unless told, and keeps its top rows; the ``filter_report`` beside them
    records the rank sent."""

    get_edge_firewall_url_category_metrics = FilteredList(
        attributes=_FIREWALL_URL_CATEGORY_METRICS_READ,
        method="metrics/getEdgeFirewallUrlCategoryMetrics",
        request=GetEdgeFirewallUrlCategoryMetrics,
        item=FirewallUrlCategoryMetricsItem,
        tags=frozenset({SECURITY}),
        availability=Availability(_RELEASE_6_0),
    )
    """Summarize threats and blocked, monitored and allowed URLs by category for an
    Edge.
    """

    get_edge_firewall_url_reputation_metrics = SortedList(
        attributes=_FIREWALL_URL_REPUTATION_METRICS_READ,
        method="metrics/getEdgeFirewallUrlReputationMetrics",
        request=GetEdgeFirewallUrlReputationMetrics,
        item=FirewallUrlReputationMetricsItem,
        tags=frozenset({SECURITY}),
        availability=Availability(_RELEASE_6_0),
    )
    """Get an edge's URL reputation metrics.

    One entry per value of the request's dimension (e.g., domain, source IP,
    action), with counts per risk level (high, medium, low, trustworthy,
    suspicious) and per action over the interval. The VCO ranks by *sort*,
    threats count unless told, and keeps its top rows; the ``filter_report``
    beside them records the rank sent."""

    get_enterprise_firewall_idps_metrics = FilteredList(
        attributes=_FIREWALL_IDPS_METRICS_READ,
        method="metrics/getEnterpriseFirewallIdpsMetrics",
        request=GetEnterpriseFirewallIdpsMetrics,
        item=FirewallIdpsMetricsItem,
        tags=frozenset({SECURITY}),
    )
    """Summarize enterprise IDPS threat counts by the selected dimension, such as
    signature, impact, source, target or Edge.
    """

    get_enterprise_firewall_edge_count_metrics = Call(
        attributes=_EDGE_METRICS_READ,
        method="metrics/getEnterpriseFirewallEdgeCountMetrics",
        request=GetEnterpriseFirewallEdgeCountMetrics,
        result=EnterpriseFirewallEdgeCountMetricsResult,
        tags=frozenset({SECURITY}),
        availability=Availability(_RELEASE_6_0),
    )
    """Compare the enterprise's total Edge count with the number of Edges affected by
    enhanced firewall security events.
    """

    get_enterprise_firewall_edge_summary_metrics = SortedList(
        attributes=_EDGE_METRICS_READ,
        method="metrics/getEnterpriseFirewallEdgeSummaryMetrics",
        request=GetEnterpriseFirewallEdgeSummaryMetrics,
        item=FirewallEdgeSummaryMetricsItem,
        tags=frozenset({SECURITY}),
        availability=Availability(_RELEASE_6_0),
    )
    """Get each edge's firewall action counts per security engine.

    One entry per edge, with the actions (allow, monitor, block) each engine
    took: idpsActions, urlCatActions, urlRepActions and malIpActions. The VCO
    ranks by *sort*, total threats count unless told, and keeps its top rows;
    the ``filter_report`` beside them records the rank sent."""

    get_enterprise_firewall_malicious_ip_metrics = SortedList(
        attributes=_FIREWALL_MALICIOUS_IP_METRICS_READ,
        method="metrics/getEnterpriseFirewallMaliciousIpMetrics",
        request=GetEnterpriseFirewallMaliciousIpMetrics,
        item=FirewallMaliciousIpMetricsItem,
        tags=frozenset({SECURITY}),
        availability=Availability(_RELEASE_6_0),
    )
    """Get Firewall Malicious IP metrics across the enterprise's edges.

    One entry per value of the request's dimension (e.g., IP address, edge,
    country), with threatsCount, monitoredThreatsCount and blockedThreatsCount
    over the interval. The VCO ranks by *sort*, threats count unless told, and
    keeps its top rows; the ``filter_report`` beside them records the rank sent."""

    get_enterprise_firewall_url_category_metrics = FilteredList(
        attributes=_FIREWALL_URL_CATEGORY_METRICS_READ,
        method="metrics/getEnterpriseFirewallUrlCategoryMetrics",
        request=GetEnterpriseFirewallUrlCategoryMetrics,
        item=FirewallUrlCategoryMetricsItem,
        tags=frozenset({SECURITY}),
        availability=Availability(_RELEASE_6_0),
    )
    """Summarize threats and blocked, monitored and allowed URLs by category across the
    enterprise.
    """

    get_enterprise_firewall_url_reputation_metrics = SortedList(
        attributes=_FIREWALL_URL_REPUTATION_METRICS_READ,
        method="metrics/getEnterpriseFirewallUrlReputationMetrics",
        request=GetEnterpriseFirewallUrlReputationMetrics,
        item=FirewallUrlReputationMetricsItem,
        tags=frozenset({SECURITY}),
        availability=Availability(_RELEASE_6_0),
    )
    """Get URL reputation metrics across the enterprise's edges.

    One entry per value of the request's dimension (e.g., domain, edge, source
    IP), with counts per risk level over the interval. The VCO ranks by *sort*,
    threats count unless told, and keeps its top rows; the ``filter_report``
    beside them records the rank sent."""

    get_nsd_tunnel_stats = ListCall(
        attributes=_NSD_TUNNEL_METRICS_READ,
        method="metrics/getNSDTunnelStats",
        request=GetNsdTunnelStats,
        item=NsdTunnelStatsResultItem,
        tags=frozenset({PM_HEALTH}),
        availability=Availability(_RELEASE_6_0),
    )
    """Read non-SD-WAN tunnel statistics for a data center. The result includes its
    public IP and each metric's start time, sampling interval and values.
    """

    get_nsd_edge_tunnel_stats = ListCall(
        attributes=_NSD_TUNNEL_METRICS_READ,
        method="metrics/getNSDEdgeTunnelStats",
        request=GetNsdEdgeTunnelStats,
        item=NsdEdgeTunnelStatsResultItem,
        tags=frozenset({PM_HEALTH}),
        availability=Availability(_RELEASE_6_4),
    )
    """Read Edge tunnel statistics for a non-SD-WAN site. The result includes the
    site's public IP and each metric's start time, sampling interval and values.
    """
