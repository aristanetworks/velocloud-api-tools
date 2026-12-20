"""The metrics group as endpoint declarations, one per VCO method."""

from typing import Final, final

from pyvelo.client.attributes import OperationAttributes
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

RELEASE_6_0: Final = FeatureRelease(6, 0)
RELEASE_6_4: Final = FeatureRelease(6, 4)


def _drop_summary_rows(read: Paged[FlowVisibilityItem]) -> Paged[FlowVisibilityItem]:
    return read.filter(lambda item: not item.is_summary_row(), budgeted=False)


def _dest_spec(
    request: GetEdgeDestMetrics | GetEdgeDestSeries,
) -> FilterSpec[list[EdgeFlowFilter]]:
    return dest_filterable(request.attribute)


@final
class MetricsGroup(Group):
    """The VCO's ``metrics/`` methods."""

    get_edge_sdwan_peer_path_metrics = ListCall(
        attributes=OperationAttributes(
            entity="path", kind="metrics", effect="read", topics=frozenset({"overlay"})
        ),
        method="metrics/getEdgeSDWANPeerPathMetrics",
        request=GetEdgeSdwanPeerPathMetrics,
        item=SdwanEdgePeerPathMetricsItem,
        tags=frozenset({PM_QOE}),
    )
    """Retrieve aggregated SD-WAN peer path quality metrics for an edge.

    Returns aggregate statistics (min, max, average, count) for path quality
    metrics between an Edge and its SD-WAN peers (branch-to-branch or branch-to-hub)
    over a time interval. Metrics include latency, jitter, packet loss, and
    throughput per peer path. In VeloCloud DMPO (Dynamic Multi-Path Optimization),
    these paths are continuously measured and traffic is steered based on quality.
    Useful for identifying degraded peer paths and understanding overlay path
    performance between sites.

    Returns:
        Array of peer path metric summaries grouped by peer and path"""

    get_edge_sdwan_peer_path_series = ListCall(
        attributes=OperationAttributes(
            entity="path", kind="series", effect="read", topics=frozenset({"overlay"})
        ),
        method="metrics/getEdgeSDWANPeerPathSeries",
        request=GetEdgeSdwanPeerPathSeries,
        item=SdwanEdgePeerPathSeriesItem,
        tags=frozenset({PM_QOE}),
    )
    """Retrieve time-series SD-WAN peer path quality metrics for an edge.

    Returns time-bucketed quality measurements for SD-WAN peer paths over a
    specified interval. Each series entry contains arrays of metric values at
    regular tick intervals, enabling trend analysis and visualization of path
    quality changes over time. Complements the aggregate metrics endpoint by
    providing temporal resolution for latency, jitter, and loss per peer path.

    Returns:
        Array of time-series entries per peer path, each containing metric
        data arrays with timestamps and tick intervals"""

    get_enterprise_flow_metrics = FilteredList(
        attributes=OperationAttributes(
            entity="flow",
            kind="metrics",
            effect="read",
            topics=frozenset({"applications"}),
        ),
        method="metrics/getEnterpriseFlowMetrics",
        request=GetEnterpriseFlowMetrics,
        item=EnterpriseFlowMetricsItem,
        tags=frozenset({PM_FLOW}),
    )
    """Retrieve flow-level traffic metrics for an enterprise over a time interval.

    Returns per-flow traffic statistics aggregated across the enterprise's Edge
    fleet. Flow metrics capture application-level traffic details including source
    and destination, bytes/packets transferred, and the business policy action
    applied. In VeloCloud SD-WAN, flows are classified by the DPI engine and
    matched against business policy rules for steering, QoS, and firewall
    decisions. Useful for traffic analysis, capacity planning, and validating
    that business policies are classifying and steering traffic as expected.

    The VCO applies *filters* and ranks by *sort* before it keeps its top
    rows; the ``filter_report`` beside the rows records them.

    Returns:
        Array of flow metric entries with traffic statistics and classification info"""

    get_edge_app_metrics = FilteredList(
        attributes=OperationAttributes(
            entity="app",
            kind="metrics",
            effect="read",
            topics=frozenset({"applications"}),
        ),
        method="metrics/getEdgeAppMetrics",
        request=GetEdgeAppMetrics,
        item=EdgeAppMetricsItem,
        tags=frozenset({PM_FLOW}),
    )
    """Get flow metric aggregate data by application for an edge.

    Returns flow metric summaries (bytes, packets, duration) for the specified edge
    over the given time interval, grouped by application (e.g., HTTP, Office365,
    Zoom). Each entry in the result corresponds to a single application.

    The VCO applies *filters* and ranks by *sort* before it keeps its top
    rows; the ``filter_report`` beside the rows records them.

    Returns:
        Array of flow data objects, one per application, with traffic metrics"""

    get_edge_device_metrics = FilteredList(
        attributes=OperationAttributes(
            entity="device",
            kind="metrics",
            effect="read",
            topics=frozenset({"applications"}),
        ),
        method="metrics/getEdgeDeviceMetrics",
        request=GetEdgeDeviceMetrics,
        item=EdgeDeviceMetricsItem,
        tags=frozenset({PM_FLOW}),
    )
    """Get flow metric aggregate data by client device for an edge.

    Returns flow metric summaries for the specified edge and time interval,
    grouped by client device. Each entry corresponds to a distinct client device
    (identified by IP/MAC) that generated traffic for the specified application.

    The VCO applies *filters* and ranks by *sort* before it keeps its top
    rows; the ``filter_report`` beside the rows records them.

    Returns:
        Array of flow data objects, one per client device"""

    get_edge_status_metrics = Call(
        attributes=OperationAttributes(
            entity="edge", kind="metrics", effect="read", topics=frozenset({"platform"})
        ),
        method="metrics/getEdgeStatusMetrics",
        request=GetEdgeStatusMetrics,
        result=EdgeStatusMetricsResult,
        tags=frozenset({PM_HEALTH}),
    )
    """Get edge healthStats metric summaries for an interval.

    Returns min, max, and average values of edge health metrics over the given time
    interval. Metrics include tunnel count, CPU usage, memory usage, flow count,
    handoff queue drops, route count, NAT count, and utilization percentages.

    Returns:
        Object with min/max/avg values for each requested metric (e.g., tunnelCount,
        cpuPct, memoryPct, flowCount)"""

    get_edge_link_metrics = ListCall(
        attributes=OperationAttributes(
            entity="link", kind="metrics", effect="read", topics=frozenset({"overlay"})
        ),
        method="metrics/getEdgeLinkMetrics",
        request=GetEdgeLinkMetrics,
        item=EdgeLinkMetricsItem,
        tags=frozenset({PM_QOE}),
    )
    """Get summary transport metrics by WAN link for an edge.

    Returns aggregate transport metrics (bytesRx, bytesTx, latencyMs, jitterMs,
    lostPct) for each WAN link on the specified edge over the given time interval.
    Each entry corresponds to a WAN link that reported activity during the period.

    Returns:
        Array of link metrics objects, one per WAN link"""

    get_edge_flow_visibility_metrics = PagedRead(
        attributes=OperationAttributes(
            entity="flow",
            kind="metrics",
            effect="read",
            topics=frozenset({"applications"}),
        ),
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
        attributes=OperationAttributes(
            entity="link", kind="series", effect="read", topics=frozenset({"overlay"})
        ),
        method="metrics/getEdgeLinkSeries",
        request=GetEdgeLinkSeries,
        item=EdgeLinkSeriesItem,
        tags=frozenset({PM_QOE}),
    )
    """Get WAN link transport metric time series for an edge.

    Returns timestamped transport metrics (throughput, latency, jitter, packet loss)
    for each WAN link on the specified edge over the given interval. Each entry
    corresponds to a link, containing an array of time-series data points.

    Returns:
        Array of link time-series objects, one per WAN link"""

    get_edge_status_series = Call(
        attributes=OperationAttributes(
            entity="edge", kind="series", effect="read", topics=frozenset({"platform"})
        ),
        method="metrics/getEdgeStatusSeries",
        request=GetEdgeStatusSeries,
        result=EdgeStatusSeriesResult,
        tags=frozenset({PM_HEALTH}),
    )
    """Get edge healthStats time series for an interval.

    Returns timestamped health statistics (CPU, memory, tunnel count, flow count,
    handoff queue drops, route count) as time series data. Similar to
    get_edge_status_metrics but returns individual data points over time instead
    of min/max/avg summaries.

    Returns:
        Array of healthStats time series data points"""

    get_edge_app_series = FilteredList(
        attributes=OperationAttributes(
            entity="app",
            kind="series",
            effect="read",
            topics=frozenset({"applications"}),
        ),
        method="metrics/getEdgeAppSeries",
        request=GetEdgeAppSeries,
        item=EdgeAppSeriesItem,
        series=True,
        tags=frozenset({PM_FLOW}),
    )
    """Get flow metric time series data by application for an edge.

    Returns timestamped flow metrics (bytes, packets) grouped by application
    (e.g., HTTP, Office365, Zoom) over the given time interval. Each entry
    corresponds to a single application with its time series data.

    The VCO applies *filters* and ranks by *sort* before it keeps its top
    rows; the ``filter_report`` beside the rows records them.

    Returns:
        Array of per-application time series flow data"""

    get_edge_category_metrics = FilteredList(
        attributes=OperationAttributes(
            entity="app_category",
            kind="metrics",
            effect="read",
            topics=frozenset({"applications"}),
        ),
        method="metrics/getEdgeCategoryMetrics",
        request=GetEdgeCategoryMetrics,
        item=EdgeCategoryMetricsItem,
        tags=frozenset({PM_FLOW}),
    )
    """Get flow metric aggregate data by application category for an edge.

    Returns flow metric summaries grouped by application category (e.g., "Voice &
    Video", "Cloud Services", "Social Networking", "Web"). Categories are logical
    groupings of applications defined in the VCO. Each entry corresponds to a
    category of application traffic that has traversed the edge.

    The VCO applies *filters* and ranks by *sort* before it keeps its top
    rows; the ``filter_report`` beside the rows records them.

    Returns:
        Array of flow data objects, one per application category"""

    get_edge_dest_metrics = FilteredList(
        attributes=OperationAttributes(
            entity="destination",
            kind="metrics",
            effect="read",
            topics=frozenset({"applications"}),
        ),
        method="metrics/getEdgeDestMetrics",
        request=GetEdgeDestMetrics,
        item=EdgeDestMetricsItem,
        spec=_dest_spec,
        tags=frozenset({PM_FLOW}),
    )
    """Get flow metric aggregate data by destination for an edge.

    Returns flow metric summaries grouped by traffic destination (domain/IP). Each
    entry corresponds to a distinct destination that the edge sent traffic to.
    Useful for identifying top bandwidth consumers and traffic patterns by
    destination.

    The VCO applies *filters* and ranks by *sort* before it keeps its top
    rows; the ``filter_report`` beside the rows records them.

    Returns:
        Array of flow data objects, one per traffic destination"""

    get_edge_segment_metrics = FilteredList(
        attributes=OperationAttributes(
            entity="segment",
            kind="metrics",
            effect="read",
            topics=frozenset({"platform"}),
        ),
        method="metrics/getEdgeSegmentMetrics",
        request=GetEdgeSegmentMetrics,
        item=EdgeSegmentMetricsItem,
        tags=frozenset({PM_FLOW}),
    )
    """Get flow metric aggregate data by network segment for an edge.

    Returns flow metric summaries grouped by segment ID. Segments are isolated
    virtual network partitions within SD-WAN (similar to VRFs/VLANs) used to
    separate traffic for different business units or security zones. Each entry
    corresponds to a segment that carried traffic on the edge.

    The VCO applies *filters* and ranks by *sort* before it keeps its top
    rows; the ``filter_report`` beside the rows records them.

    Returns:
        Array of flow data objects, one per network segment"""

    get_edge_network_interface_metrics = ListCall(
        attributes=OperationAttributes(
            entity="interface",
            kind="metrics",
            effect="read",
            topics=frozenset({"overlay"}),
        ),
        method="metrics/getEdgeNetworkInterfaceMetrics",
        request=GetEdgeNetworkInterfaceMetrics,
        item=EdgeNetworkInterfaceMetricsItem,
        tags=frozenset({PM_HEALTH}),
        availability=Availability(RELEASE_6_4),
    )
    """Get network interface stats summaries for an edge.

    Returns aggregate metrics for the edge's physical and logical network interfaces
    (e.g., GE1, GE2, SFP1) over the given interval. Includes per-interface counters
    such as bytes/packets in/out, errors, drops, and link speed.

    Returns:
        Array of network interface metric objects"""

    get_edge_network_interface_series = ListCall(
        attributes=OperationAttributes(
            entity="interface",
            kind="series",
            effect="read",
            topics=frozenset({"overlay"}),
        ),
        method="metrics/getEdgeNetworkInterfaceSeries",
        request=GetEdgeNetworkInterfaceSeries,
        item=EdgeNetworkInterfaceSeriesItem,
        tags=frozenset({PM_HEALTH}),
        availability=Availability(RELEASE_6_4),
    )
    """Get network interface stats time series for an edge.

    Returns timestamped network interface statistics for each physical/logical
    interface on the edge. Each item corresponds to a distinct interface (e.g., GE1,
    GE2) with time series data for bytes/packets in/out, errors, and drops.

    Returns:
        Array of per-interface time series objects"""

    get_edge_app_link_metrics = FilteredList(
        attributes=OperationAttributes(
            anchor="edge",
            entity="app",
            kind="metrics",
            effect="read",
            topics=frozenset({"applications"}),
        ),
        method="metrics/getEdgeAppLinkMetrics",
        request=GetEdgeAppLinkMetrics,
        item=EdgeAppLinkMetricsItem,
        tags=frozenset({PM_FLOW}),
    )
    """Get flow metric aggregate data by WAN link for an edge.

    Returns flow metric summaries (bytes, packets, duration) grouped by WAN link.
    Each entry corresponds to a link on the edge, showing how application traffic
    was distributed across WAN links. Useful for understanding link utilization
    at the application flow level.

    The VCO applies *filters*; the ``filter_report`` beside the rows records them.

    Returns:
        Array of flow data objects, one per WAN link"""

    get_edge_app_link_series = FilteredList(
        attributes=OperationAttributes(
            anchor="edge",
            entity="app",
            kind="series",
            effect="read",
            topics=frozenset({"applications"}),
        ),
        method="metrics/getEdgeAppLinkSeries",
        request=GetEdgeAppLinkSeries,
        item=EdgeAppLinkSeriesItem,
        series=True,
        tags=frozenset({PM_FLOW}),
    )
    """Get flow metric time series data by WAN link for an edge.

    Returns timestamped flow metrics grouped by WAN link over the given interval.
    Each entry corresponds to a link on the edge with its time series data, showing
    how application traffic distribution across links changed over time.

    The VCO applies *filters*; the ``filter_report`` beside the rows records them.

    Returns:
        Array of per-link time series flow data"""

    get_edge_category_series = FilteredList(
        attributes=OperationAttributes(
            entity="app_category",
            kind="series",
            effect="read",
            topics=frozenset({"applications"}),
        ),
        method="metrics/getEdgeCategorySeries",
        request=GetEdgeCategorySeries,
        item=EdgeCategorySeriesItem,
        series=True,
        tags=frozenset({PM_FLOW}),
    )
    """Get flow metric time series data by application category for an edge.

    Returns timestamped flow metrics grouped by application category (e.g., "Voice &
    Video", "Cloud Services", "Social Networking", "Web") over the given interval.
    Each entry corresponds to a category of application traffic with its time series
    data.

    The VCO applies *filters* and ranks by *sort* before it keeps its top
    rows; the ``filter_report`` beside the rows records them.

    Returns:
        Array of per-category time series flow data"""

    get_edge_dest_series = FilteredList(
        attributes=OperationAttributes(
            entity="destination",
            kind="series",
            effect="read",
            topics=frozenset({"applications"}),
        ),
        method="metrics/getEdgeDestSeries",
        request=GetEdgeDestSeries,
        item=EdgeDestSeriesItem,
        series=True,
        spec=_dest_spec,
        tags=frozenset({PM_FLOW}),
    )
    """Get flow metric time series data by destination for an edge.

    Returns timestamped flow metrics grouped by traffic destination (domain/IP) over
    the given interval. Each entry corresponds to a distinct destination with its
    time series data.

    The VCO applies *filters* and ranks by *sort* before it keeps its top
    rows; the ``filter_report`` beside the rows records them.

    Returns:
        Array of per-destination time series flow data"""

    get_edge_device_series = FilteredList(
        attributes=OperationAttributes(
            entity="device",
            kind="series",
            effect="read",
            topics=frozenset({"applications"}),
        ),
        method="metrics/getEdgeDeviceSeries",
        request=GetEdgeDeviceSeries,
        item=EdgeDeviceSeriesItem,
        series=True,
        tags=frozenset({PM_FLOW}),
    )
    """Get flow metric time series data by client device for an edge.

    Returns timestamped flow metrics grouped by client device (identified by IP/MAC)
    over the given interval. Each entry corresponds to a distinct client device
    with its time series data.

    The VCO applies *filters* and ranks by *sort* before it keeps its top
    rows; the ``filter_report`` beside the rows records them.

    Returns:
        Array of per-device time series flow data"""

    get_edge_segment_series = FilteredList(
        attributes=OperationAttributes(
            entity="segment",
            kind="series",
            effect="read",
            topics=frozenset({"platform"}),
        ),
        method="metrics/getEdgeSegmentSeries",
        request=GetEdgeSegmentSeries,
        item=EdgeSegmentSeriesItem,
        series=True,
        tags=frozenset({PM_FLOW}),
    )
    """Get flow metric time series data by network segment for an edge.

    Returns timestamped flow metrics grouped by segment ID over the given interval.
    Segments are isolated virtual network partitions within SD-WAN (similar to
    VRFs/VLANs). Each entry corresponds to a segment with its time series data.

    The VCO applies *filters* and ranks by *sort* before it keeps its top
    rows; the ``filter_report`` beside the rows records them.

    Returns:
        Array of per-segment time series flow data"""

    get_gateway_status_metrics = Call(
        attributes=OperationAttributes(
            entity="gateway",
            kind="metrics",
            effect="read",
            topics=frozenset({"platform"}),
        ),
        method="metrics/getGatewayStatusMetrics",
        request=GetGatewayStatusMetrics,
        result=GatewayStatusMetricsResult,
        tags=frozenset({PM_HEALTH}),
    )
    """Get Gateway health metric summaries (min, max, average) for a time interval.

    Fetches health metric summaries for a target gateway over the specified time
    interval. Gateways in VeloCloud SD-WAN serve as regional hub nodes that handle
    VCMP tunnel termination, multi-path optimization, and traffic routing between
    edges and the network backbone. Monitoring gateway health is critical for
    ensuring optimal SD-WAN performance. Available metrics include: tunnelCount
    (active VCMP tunnels), tunnelCountV6 (IPv6 tunnels), cpuPct (CPU utilization
    percentage), memoryPct (memory utilization percentage), flowCount (active flow
    count), handoffQueueDrops (packets dropped in handoff queues), and
    connectedEdges (number of edges connected to this gateway).

    Returns:
        Object containing min, max, and average values for each requested metric
        (tunnelCount, memoryPct, flowCount, cpuPct, handoffQueueDrops,
        connectedEdges, tunnelCountV6)"""

    get_gateway_status_series = Call(
        attributes=OperationAttributes(
            entity="gateway",
            kind="series",
            effect="read",
            topics=frozenset({"platform"}),
        ),
        method="metrics/getGatewayStatusSeries",
        request=GetGatewayStatusSeries,
        result=GatewayStatusSeriesResult,
        tags=frozenset({PM_HEALTH}),
    )
    """Get Gateway health metric time series data for a time interval.

    Fetches health metric time series for a target gateway over the specified time
    interval. Unlike the summary endpoint (get_gateway_status_metrics) which returns
    min/max/average aggregates, this returns data points over time, enabling trend
    analysis and visualization of gateway health. Each metric produces its own time
    series with regular tick intervals. Use this to chart gateway CPU, memory,
    tunnel count, flow count, or handoff queue drops over time to identify
    performance degradation, capacity issues, or correlate gateway health with
    network events.

    Returns:
        Object with a "series" array containing one time series per metric, each
        with metric name, start time, tick interval, and an array of data points"""

    get_edge_firewall_idps_metrics = SortedList(
        attributes=OperationAttributes(
            entity="firewall_idps",
            kind="metrics",
            effect="read",
            topics=frozenset({"security"}),
        ),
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
        attributes=OperationAttributes(
            entity="firewall_idps",
            kind="series",
            effect="read",
            topics=frozenset({"security"}),
        ),
        method="metrics/getEdgeFirewallIdpsSeries",
        request=GetEdgeFirewallIdpsSeries,
        item=FirewallIdpsSeriesItem,
        tags=frozenset({SECURITY}),
    )
    """Get Firewall IDPS time series data for a specific edge by dimension.

    Returns Firewall IDPS time series for the specified enterprise or edge over the
    given time interval, grouped by dimension (e.g., threatImpact). Each entry
    corresponds to a single dimension value and contains a time series of threat
    counts at regular tick intervals. Use this to visualize IDPS threat activity
    trends over time, broken down by severity level (HIGH, MEDIUM, LOW), to identify
    spikes or patterns in intrusion detection events on a specific edge.

    Returns:
        Array of time series objects, each with a dimension name (e.g., "HIGH",
        "MEDIUM", "LOW"), containing series data with metric name, start time, tick
        interval, data points array, total, min, and max values"""

    get_edge_firewall_malicious_ip_metrics = SortedList(
        attributes=OperationAttributes(
            entity="firewall_malicious_ip",
            kind="metrics",
            effect="read",
            topics=frozenset({"security"}),
        ),
        method="metrics/getEdgeFirewallMaliciousIpMetrics",
        request=GetEdgeFirewallMaliciousIpMetrics,
        item=FirewallMaliciousIpMetricsItem,
        tags=frozenset({SECURITY}),
        availability=Availability(RELEASE_6_0),
    )
    """Get an edge's Firewall Malicious IP metrics.

    One entry per value of the request's dimension (e.g., IP address, action,
    category, country), with threatsCount, monitoredThreatsCount and
    blockedThreatsCount over the interval. The VCO ranks by *sort*, threats count
    unless told, and keeps its top rows; the ``filter_report`` beside them
    records the rank sent."""

    get_edge_firewall_url_category_metrics = FilteredList(
        attributes=OperationAttributes(
            entity="firewall_url_category",
            kind="metrics",
            effect="read",
            topics=frozenset({"security"}),
        ),
        method="metrics/getEdgeFirewallUrlCategoryMetrics",
        request=GetEdgeFirewallUrlCategoryMetrics,
        item=FirewallUrlCategoryMetricsItem,
        tags=frozenset({SECURITY}),
        availability=Availability(RELEASE_6_0),
    )
    """Get aggregate URL category filtering metrics for a specific edge.

    Returns URL category summaries for the specified enterprise and edge over the
    given time interval, grouped by dimension (e.g., urlCategory, action, sourceIp).
    Each entry corresponds to a single dimension value. The Enhanced Firewall
    Service (EFS) URL filtering engine categorizes web traffic into content
    categories (e.g., "Gambling", "News", "Social Networking") and can allow,
    monitor, or block access. Use this to understand web browsing patterns by
    category on a specific edge and to see which categories are being blocked or
    monitored by URL filtering policies.

    The VCO applies *filters* and ranks by *sort* before it keeps its top
    rows; the ``filter_report`` beside the rows records them.

    Returns:
        Array of aggregate URL category data objects with counts per category
        (threatsCount, urlsBlockedCount, urlsMonitoredCount, urlsAllowedCount)"""

    get_edge_firewall_url_reputation_metrics = SortedList(
        attributes=OperationAttributes(
            entity="firewall_url_reputation",
            kind="metrics",
            effect="read",
            topics=frozenset({"security"}),
        ),
        method="metrics/getEdgeFirewallUrlReputationMetrics",
        request=GetEdgeFirewallUrlReputationMetrics,
        item=FirewallUrlReputationMetricsItem,
        tags=frozenset({SECURITY}),
        availability=Availability(RELEASE_6_0),
    )
    """Get an edge's URL reputation metrics.

    One entry per value of the request's dimension (e.g., domain, source IP,
    action), with counts per risk level (high, medium, low, trustworthy,
    suspicious) and per action over the interval. The VCO ranks by *sort*,
    threats count unless told, and keeps its top rows; the ``filter_report``
    beside them records the rank sent."""

    get_enterprise_firewall_idps_metrics = FilteredList(
        attributes=OperationAttributes(
            entity="firewall_idps",
            kind="metrics",
            effect="read",
            topics=frozenset({"security"}),
        ),
        method="metrics/getEnterpriseFirewallIdpsMetrics",
        request=GetEnterpriseFirewallIdpsMetrics,
        item=FirewallIdpsMetricsItem,
        tags=frozenset({SECURITY}),
    )
    """Get aggregate Firewall IDPS metrics across all edges in the enterprise.

    Returns Firewall IDPS summaries for the entire enterprise over the specified
    time interval, grouped by dimension (e.g., signatureName, threatImpact, alert,
    threatSourceIp, threatSourceGeoCountry, threatTargetIp, edgeLogicalId). Each
    entry corresponds to a single dimension value. Unlike the edge-level IDPS
    metrics, this provides a consolidated view of intrusion detection events across
    all edges in the enterprise. Use this to get an enterprise-wide security
    posture, identify the most common threat signatures, or find which edges are
    seeing the most IDPS activity.

    The VCO applies *filters* and ranks by *sort* before it keeps its top
    rows; the ``filter_report`` beside the rows records them.

    Returns:
        Array of aggregate IDPS data objects, each containing threat counts,
        signature IDs, threat impact levels (HIGH/MEDIUM/LOW), and signature
        categories (e.g., "command-and-control", "trojan-activity")"""

    get_enterprise_firewall_edge_count_metrics = Call(
        attributes=OperationAttributes(
            entity="edge",
            kind="metrics",
            effect="read",
            topics=frozenset({"security"}),
            summary=True,
        ),
        method="metrics/getEnterpriseFirewallEdgeCountMetrics",
        request=GetEnterpriseFirewallEdgeCountMetrics,
        result=EnterpriseFirewallEdgeCountMetricsResult,
        tags=frozenset({SECURITY}),
        availability=Availability(RELEASE_6_0),
    )
    """Get total and impacted Edge counts for an enterprise.

    The counts are based on Enhanced Firewall Service (EFS) records.

    Returns the total number of edges in the enterprise as well as the number of
    edges that are protected by the Enhanced Firewall Service (EFS). This provides a
    quick overview of EFS deployment coverage across the enterprise. Use this to
    determine how many edges have EFS enabled and how many have been impacted by
    security events (IDPS detections, malicious IP blocks, URL filtering hits)
    during the specified time interval.

    Returns:
        Object with totalEdgesCount (total edges in enterprise) and
        impactedEdgesCount (edges with EFS security events)"""

    get_enterprise_firewall_edge_summary_metrics = SortedList(
        attributes=OperationAttributes(
            entity="edge",
            kind="metrics",
            effect="read",
            topics=frozenset({"security"}),
            summary=True,
        ),
        method="metrics/getEnterpriseFirewallEdgeSummaryMetrics",
        request=GetEnterpriseFirewallEdgeSummaryMetrics,
        item=FirewallEdgeSummaryMetricsItem,
        tags=frozenset({SECURITY}),
        availability=Availability(RELEASE_6_0),
    )
    """Get each edge's firewall action counts per security engine.

    One entry per edge, with the actions (allow, monitor, block) each engine
    took: idpsActions, urlCatActions, urlRepActions and malIpActions. The VCO
    ranks by *sort*, total threats count unless told, and keeps its top rows;
    the ``filter_report`` beside them records the rank sent."""

    get_enterprise_firewall_malicious_ip_metrics = SortedList(
        attributes=OperationAttributes(
            entity="firewall_malicious_ip",
            kind="metrics",
            effect="read",
            topics=frozenset({"security"}),
        ),
        method="metrics/getEnterpriseFirewallMaliciousIpMetrics",
        request=GetEnterpriseFirewallMaliciousIpMetrics,
        item=FirewallMaliciousIpMetricsItem,
        tags=frozenset({SECURITY}),
        availability=Availability(RELEASE_6_0),
    )
    """Get Firewall Malicious IP metrics across the enterprise's edges.

    One entry per value of the request's dimension (e.g., IP address, edge,
    country), with threatsCount, monitoredThreatsCount and blockedThreatsCount
    over the interval. The VCO ranks by *sort*, threats count unless told, and
    keeps its top rows; the ``filter_report`` beside them records the rank sent."""

    get_enterprise_firewall_url_category_metrics = FilteredList(
        attributes=OperationAttributes(
            entity="firewall_url_category",
            kind="metrics",
            effect="read",
            topics=frozenset({"security"}),
        ),
        method="metrics/getEnterpriseFirewallUrlCategoryMetrics",
        request=GetEnterpriseFirewallUrlCategoryMetrics,
        item=FirewallUrlCategoryMetricsItem,
        tags=frozenset({SECURITY}),
        availability=Availability(RELEASE_6_0),
    )
    """Get aggregate URL category filtering metrics across all enterprise edges.

    Returns URL category summaries for the entire enterprise over the specified time
    interval, grouped by dimension (e.g., urlCategory, action, sourceIp,
    edgeLogicalId). Each entry corresponds to a single dimension value. Unlike the
    edge-level URL category metrics, this provides a consolidated view across all
    edges. Use this to understand enterprise-wide web browsing patterns by content
    category, identify which URL categories are most frequently blocked or
    monitored, and see which edges or source IPs generate the most URL filtering
    events.

    The VCO applies *filters* and ranks by *sort* before it keeps its top
    rows; the ``filter_report`` beside the rows records them.

    Returns:
        Array of aggregate URL category data objects with counts per dimension
        (threatsCount, urlsBlockedCount, urlsAllowedCount, urlsMonitoredCount)"""

    get_enterprise_firewall_url_reputation_metrics = SortedList(
        attributes=OperationAttributes(
            entity="firewall_url_reputation",
            kind="metrics",
            effect="read",
            topics=frozenset({"security"}),
        ),
        method="metrics/getEnterpriseFirewallUrlReputationMetrics",
        request=GetEnterpriseFirewallUrlReputationMetrics,
        item=FirewallUrlReputationMetricsItem,
        tags=frozenset({SECURITY}),
        availability=Availability(RELEASE_6_0),
    )
    """Get URL reputation metrics across the enterprise's edges.

    One entry per value of the request's dimension (e.g., domain, edge, source
    IP), with counts per risk level over the interval. The VCO ranks by *sort*,
    threats count unless told, and keeps its top rows; the ``filter_report``
    beside them records the rank sent."""

    get_nsd_tunnel_stats = ListCall(
        attributes=OperationAttributes(
            entity="nsd_tunnel",
            kind="metrics",
            effect="read",
            topics=frozenset({"services"}),
        ),
        method="metrics/getNSDTunnelStats",
        request=GetNsdTunnelStats,
        item=NsdTunnelStatsResultItem,
        tags=frozenset({PM_HEALTH}),
        availability=Availability(RELEASE_6_0),
    )
    """Get NSD Gateway tunnel stats metric time series for a time interval.

    Fetches stats metric time series for a target Non SD-WAN Destination (NSD) via
    Gateway over the specified time interval. NSDs are external endpoints (e.g.,
    cloud security services, third-party data centers) that are connected to the
    VeloCloud SD-WAN fabric via IPsec tunnels through gateways. Gateway-based NSD
    tunnels route traffic from edges through VeloCloud gateways before reaching the
    NSD. Available metrics include packetsRx, packetsTx, totalPackets, bytesRx,
    bytesTx, totalBytes, and flowCount. Use this to monitor throughput and traffic
    volume on gateway-to-NSD IPsec tunnels to ensure connectivity and performance to
    external services.

    Returns:
        Time series object with NSD tunnel stats including data center public IP and
        series data with metric name, start time, tick interval, and data points
        for each requested metric (packets, bytes, flow counts)"""

    get_nsd_edge_tunnel_stats = ListCall(
        attributes=OperationAttributes(
            entity="nsd_tunnel",
            kind="metrics",
            effect="read",
            topics=frozenset({"services"}),
        ),
        method="metrics/getNSDEdgeTunnelStats",
        request=GetNsdEdgeTunnelStats,
        item=NsdEdgeTunnelStatsResultItem,
        tags=frozenset({PM_HEALTH}),
        availability=Availability(RELEASE_6_4),
    )
    """Get NSD Edge tunnel stats metric time series for a time interval.

    Fetches stats metric time series for a target Non SD-WAN Destination (NSD) via
    Edge over the specified time interval. Edge-based NSD tunnels connect directly
    from an edge to an external endpoint (e.g., cloud security services like
    Zscaler, Palo Alto Prisma) via IPsec, bypassing the gateway. This is commonly
    used for direct cloud security insertion or branch-to-cloud connectivity.
    Available metrics include packetsRx, packetsTx, totalPackets, bytesRx, bytesTx,
    and totalBytes. Use this to monitor throughput and traffic volume on edge-to-NSD
    IPsec tunnels to verify connectivity and performance to external services from a
    specific edge.

    Returns:
        Time series object with NSD Edge tunnel stats including NVS public IP and
        series data with metric name, start time, tick interval, and data points
        for each requested metric (packets, bytes)"""
