"""Operations for monitoring."""

from __future__ import annotations

from typing import Final, final

from pydantic import RootModel

from pyvelo.client.attributes import ROUTE_CONFIGURATION_READ, read
from pyvelo.client.endpoints import (
    Call,
    Counted,
    CountedRead,
    ExpandedRead,
    FilteredCall,
    Group,
    ListCall,
)
from pyvelo.client.schemas.metrics import (
    AggregateEdgeLinkMetricsItem,
    GetAggregateEdgeLinkMetrics,
)
from pyvelo.client.schemas.monitoring import (
    DegradationDetailItem,
    EnterpriseGatewayRouteTableConfigResult,
    GetAggregateEnterpriseEvents,
    GetAggregateEnterpriseEventsResult,
    GetAggregates,
    GetAggregatesResult,
    GetEnterpriseAggregateEdgeNvsTunnelStatus,
    GetEnterpriseAggregateEdgeNvsTunnelStatusResultItem,
    GetEnterpriseBfdPeerStatus,
    GetEnterpriseBfdPeerStatusResultItem,
    GetEnterpriseBgpPeerStatus,
    GetEnterpriseBgpPeerStatusResultItem,
    GetEnterpriseEdgeBfdPeerStatus,
    GetEnterpriseEdgeBfdPeerStatusResultItem,
    GetEnterpriseEdgeBgpPeerStatus,
    GetEnterpriseEdgeBgpPeerStatusResultItem,
    GetEnterpriseEdgeClusterStatus,
    GetEnterpriseEdgeClusterStatusResultItem,
    GetEnterpriseEdgeLinkStatus,
    GetEnterpriseEdgeLinkStatusResultItem,
    GetEnterpriseEdgeNvsTunnelStatus,
    GetEnterpriseEdgeNvsTunnelStatusResultItem,
    GetEnterpriseEdgeStatus,
    GetEnterpriseEdgeStatusResultItem,
    GetEnterpriseGatewayRouteTableConfig,
    GetEnterpriseNniMetrics,
    GetEnterpriseNniMetricsResultItem,
    GetEnterpriseNniSeries,
    GetEnterpriseNniSeriesResultItem,
    GetLinkDegradationDetails,
    GetLinkDegradationDetailsResult,
    GetLinkDegradationSummary,
    GetLinkDegradationSummaryResult,
    GetLinkFlapSummary,
    GetLinkFlapSummaryResult,
    GetLinkInsightsOverview,
    GetLinkInsightsOverviewResult,
    GetNetworkGatewayStatus,
    GetNetworkGatewayStatusResultItem,
    GetVpnEdgeActionStatus,
    GetVpnEdgeActionStatusResult,
    GetVpnSiteStatus,
    GetVpnSiteStatusResultItem,
    GetWssLocationCreationStatus,
)
from pyvelo.client.tags import (
    EVENTS,
    PM_HEALTH,
    PM_QOE,
)
from pyvelo.core.base import missing_or
from pyvelo.core.versions import Availability, FeatureRelease


def _location(item: RootModel[dict[str, object]]) -> list[dict[str, object]]:
    return [item.root]


_LINK_INSIGHTS: Final = FeatureRelease(7, 0, 0)


_EDGE_STATUS_READ = read("edge", "status", "platform")
_BGP_PEER_STATUS_READ = read("bgp_peer", "status", "routing")
_BFD_PEER_STATUS_READ = read("bfd_peer", "status", "routing")
_LINK_METRICS_READ = read("link", "metrics", "overlay", summary=True)


@final
class MonitoringGroup(Group):
    """The monitoring operations."""

    get_enterprise_edge_link_status = ListCall(
        method="monitoring/getEnterpriseEdgeLinkStatus",
        request=GetEnterpriseEdgeLinkStatus,
        attributes=read("link", "status", "overlay", anchor="enterprise"),
        tags=frozenset({PM_QOE}),
        item=GetEnterpriseEdgeLinkStatusResultItem,
    )
    """Check current WAN link connectivity across the selected enterprises, including
    IP addresses, ISP and last activity for each link.
    """

    get_enterprise_edge_status = ListCall(
        method="monitoring/getEnterpriseEdgeStatus",
        request=GetEnterpriseEdgeStatus,
        attributes=_EDGE_STATUS_READ,
        tags=frozenset({PM_HEALTH}),
        item=GetEnterpriseEdgeStatusResultItem,
    )
    """Summarize Edge health across the enterprise over the selected interval."""

    get_enterprise_bgp_peer_status = ListCall(
        method="monitoring/getEnterpriseBgpPeerStatus",
        request=GetEnterpriseBgpPeerStatus,
        attributes=_BGP_PEER_STATUS_READ,
        tags=frozenset({PM_HEALTH}),
        item=GetEnterpriseBgpPeerStatusResultItem,
    )
    """Get gateway BGP peer status for all gateways serving the enterprise.

    Returns one entry per gateway BGP session. Each row is a
    ``gatewayEnterpriseRecord`` with tag ``BGP_NEIGHBOR_SUMMARY``, keyed by
    neighbor IP. The nested ``data`` object contains BGP session details
    (neighbor IP/AS, message counts, prefix counts, uptime, segment)."""

    get_enterprise_bfd_peer_status = ListCall(
        method="monitoring/getEnterpriseBfdPeerStatus",
        request=GetEnterpriseBfdPeerStatus,
        attributes=_BFD_PEER_STATUS_READ,
        tags=frozenset({PM_HEALTH}),
        item=GetEnterpriseBfdPeerStatusResultItem,
    )
    """Get gateway BFD peer status for all gateways serving the enterprise.

    Returns one entry per gateway BFD session. Each row is a
    ``gatewayEnterpriseRecord`` with tag ``BFD_NEIGHBOR_SUMMARY``, keyed by
    peer address. The nested ``data`` object contains BFD session details
    (peer/local addresses, timers, session time, segment)."""

    get_enterprise_edge_bgp_peer_status = ListCall(
        method="monitoring/getEnterpriseEdgeBgpPeerStatus",
        request=GetEnterpriseEdgeBgpPeerStatus,
        attributes=_BGP_PEER_STATUS_READ,
        tags=frozenset({PM_HEALTH}),
        item=GetEnterpriseEdgeBgpPeerStatusResultItem,
    )
    """Read BGP state changes. To find the current state of a neighbor, group by
    data_key (neighbor IP) and take the highest id_. Omit edge_id for all Edges.

    The nested data holds integer message and prefix counters. neighbor_as is a
    string because an ASN can use dotted notation.
    """

    get_enterprise_edge_bfd_peer_status = ListCall(
        method="monitoring/getEnterpriseEdgeBfdPeerStatus",
        request=GetEnterpriseEdgeBfdPeerStatus,
        attributes=_BFD_PEER_STATUS_READ,
        tags=frozenset({PM_HEALTH}),
        item=GetEnterpriseEdgeBfdPeerStatusResultItem,
    )
    """Inspect Edge BFD sessions with peer addresses, state, discriminators and
    detection timers.
    """

    get_enterprise_edge_cluster_status = ListCall(
        method="monitoring/getEnterpriseEdgeClusterStatus",
        request=GetEnterpriseEdgeClusterStatus,
        attributes=read("cluster", "status", "services"),
        tags=frozenset({PM_HEALTH}),
        item=GetEnterpriseEdgeClusterStatusResultItem,
    )
    """Inspect cluster membership, Edge roles, state and utilization."""

    get_enterprise_edge_nvs_tunnel_status = ListCall(
        method="monitoring/getEnterpriseEdgeNvsTunnelStatus",
        request=GetEnterpriseEdgeNvsTunnelStatus,
        attributes=read("tunnel", "status", "services"),
        tags=frozenset({PM_HEALTH}),
        item=GetEnterpriseEdgeNvsTunnelStatusResultItem,
    )
    """Read IPsec and GRE tunnel state changes between an Edge and non-SD-WAN sites.
    Each row represents a transition.
    """

    get_vpn_edge_action_status = Call(
        method="monitoring/getVPNEdgeActionStatus",
        request=GetVpnEdgeActionStatus,
        attributes=_EDGE_STATUS_READ,
        tags=frozenset({PM_HEALTH}),
        result=GetVpnEdgeActionStatusResult,
    )
    """Check the latest VPN Edge actions for progress, timestamps and failure
    details.
    """

    get_vpn_site_status = ListCall(
        method="monitoring/getVPNSiteStatus",
        request=GetVpnSiteStatus,
        attributes=read("site", "status", "services"),
        tags=frozenset({PM_HEALTH}),
        item=GetVpnSiteStatusResultItem,
    )
    """Look up VPN site deployment actions with numeric status, explanatory messages,
    vendor and available Edge or provider IDs.
    """

    get_aggregate_enterprise_events = Call(
        method="monitoring/getAggregateEnterpriseEvents",
        request=GetAggregateEnterpriseEvents,
        attributes=read("event", "metrics", "alerts", summary=True),
        tags=frozenset({EVENTS}),
        result=GetAggregateEnterpriseEventsResult,
    )
    """Page through events across enterprises, with severity, message, time and
    associated enterprise and Edge IDs. Partner tokens see only managed enterprises.
    """

    get_aggregates = Call(
        method="monitoring/getAggregates",
        request=GetAggregates,
        attributes=read("enterprise", "metrics", "platform", summary=True),
        tags=frozenset({PM_HEALTH}),
        result=GetAggregatesResult,
    )
    """Read the total Edge count, enterprise details and a map of Edge counts by
    enterprise.
    """

    get_enterprise_aggregate_edge_nvs_tunnel_status = ListCall(
        method="monitoring/getEnterpriseAggregateEdgeNvsTunnelStatus",
        request=GetEnterpriseAggregateEdgeNvsTunnelStatus,
        attributes=read("tunnel", "metrics", "services", summary=True),
        tags=frozenset({PM_HEALTH}),
        item=GetEnterpriseAggregateEdgeNvsTunnelStatusResultItem,
    )
    """Summarize tunnel counts by state and data center for each non-SD-WAN service
    reached through Edges.
    """

    get_enterprise_nni_metrics = ListCall(
        method="monitoring/getEnterpriseNniMetrics",
        request=GetEnterpriseNniMetrics,
        attributes=read("nni", "metrics", "overlay"),
        tags=frozenset({PM_HEALTH}),
        item=GetEnterpriseNniMetricsResultItem,
    )
    """Summarize throughput, packets, errors and utilization on each partner gateway
    NNI connection.
    """

    get_enterprise_nni_series = ListCall(
        method="monitoring/getEnterpriseNniSeries",
        request=GetEnterpriseNniSeries,
        attributes=read("nni", "series", "overlay"),
        tags=frozenset({PM_HEALTH}),
        item=GetEnterpriseNniSeriesResultItem,
    )
    """Read time-stamped throughput, packet and utilization samples for partner gateway
    NNI connections.
    """

    get_network_gateway_status = ListCall(
        method="monitoring/getNetworkGatewayStatus",
        request=GetNetworkGatewayStatus,
        attributes=read("gateway", "status", "platform"),
        tags=frozenset({PM_HEALTH}),
        item=GetNetworkGatewayStatusResultItem,
    )
    """Check gateway status at the absolute sample time supplied in time. Omit it for
    the latest available status.
    """

    get_wss_location_creation_status = ExpandedRead(
        method="monitoring/getWssLocationCreationStatus",
        request=GetWssLocationCreationStatus,
        attributes=read("network_service", "status", "services", "security"),
        tags=frozenset({PM_HEALTH}),
        row=RootModel[dict[str, object]],
        expand=_location,
    )
    """Check whether the web security service created the location for each Edge or
    site.
    """

    get_aggregate_edge_link_metrics = ListCall(
        method="monitoring/getAggregateEdgeLinkMetrics",
        request=GetAggregateEdgeLinkMetrics,
        attributes=_LINK_METRICS_READ,
        tags=frozenset({PM_QOE}),
        item=AggregateEdgeLinkMetricsItem,
    )
    """Summarize throughput, packets and latency for each active enterprise WAN link.
    The VCO treats a link as active if an Edge reported activity for it in the last
    24 hours.
    """

    get_enterprise_gateway_route_table_config = Call(
        method="monitoring/getEnterpriseGatewayRouteTableConfig",
        request=GetEnterpriseGatewayRouteTableConfig,
        attributes=ROUTE_CONFIGURATION_READ,
        tags=frozenset({PM_HEALTH}),
        result=EnterpriseGatewayRouteTableConfigResult,
    )
    """Read gateways and segments with their route table associations."""

    get_link_insights_overview = FilteredCall(
        availability=Availability(_LINK_INSIGHTS),
        method="monitoring/getLinkInsightsOverviewInfo",
        request=GetLinkInsightsOverview,
        attributes=_LINK_METRICS_READ,
        tags=frozenset({PM_QOE}),
        result=GetLinkInsightsOverviewResult,
    )
    """Retrieve an enterprise-wide link insights overview.

    Returns total link, edge, and ISP counts along with link-flapping affected
    counts and before/after SD-WAN degradation totals for the requested
    interval. *filters* must be one the VCO applies whole, and the
    ``filter_report`` beside the result records it; *ids* resolves
    ``edge_id`` and ``link_id``.
    """

    get_link_flap_summary = FilteredCall(
        availability=Availability(_LINK_INSIGHTS),
        method="monitoring/getLinkFlapSummary",
        request=GetLinkFlapSummary,
        attributes=_LINK_METRICS_READ,
        tags=frozenset({PM_QOE}),
        result=GetLinkFlapSummaryResult,
    )
    """Retrieve top links, edges, or ISPs ranked by emitted LINK_FLAPPING episodes.

    Returns the top N entities with their emitted flap episode counts and an
    optional Others Avg row; ``view_by`` picks link, edge or isp. The VCO ranks
    before pyvelo sees the rows, so *filters* must be one the VCO applies whole,
    and the ``filter_report`` beside the result records it; *ids* resolves
    ``edge_id`` and ``link_id``.
    """

    get_link_degradation_summary = FilteredCall(
        availability=Availability(_LINK_INSIGHTS),
        method="monitoring/getLinkDegradationSummary",
        request=GetLinkDegradationSummary,
        attributes=_LINK_METRICS_READ,
        tags=frozenset({PM_QOE}),
        result=GetLinkDegradationSummaryResult,
    )
    """Retrieve top links, edges, or ISPs ranked by degradation minutes.

    Returns the top N entities with their before/after SD-WAN degradation
    minutes, total degradation descending; ``view_by`` picks link, edge or isp.
    The VCO ranks before pyvelo sees the rows, so *filters* must be one the VCO
    applies whole, and the ``filter_report`` beside the result records it; *ids*
    resolves ``edge_id`` and ``link_id``.
    """

    get_link_degradation_details = CountedRead(
        attributes=read("link", "status", "overlay"),
        method="monitoring/getLinkDegradationDetails",
        request=GetLinkDegradationDetails,
        item=DegradationDetailItem,
        count=Counted(
            answer=GetLinkDegradationDetailsResult,
            total=lambda a: missing_or(a.total_count, None),
        ),
        tags=frozenset({PM_QOE}),
        availability=Availability(_LINK_INSIGHTS),
    )
    """Retrieve per-link degradation details with uptime, QoE, and flap counts.

    Returns per-link uptime, current state, before/after SD-WAN degradation, QoE
    (loss, jitter, latency) and emitted flap count. Use
    ``.resume(next_page_link)`` to continue. Count rows with
    ``get_link_degradation_details.count``. The VCO applies what it can of *filters*
    and *sort*; pyvelo applies the rest within the scan budget and records the
    split as the read's ``filter_report``. *ids* resolves ``edge_id`` and
    ``link_id``. *quick_search* is sent as given and recorded in the report."""
