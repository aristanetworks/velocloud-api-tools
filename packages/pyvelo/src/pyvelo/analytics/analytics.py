"""``Analytics``: the VCO's monitoring and metrics methods, each as a ``MetricFrame``.

Where the VCO has one method per grouping or statistic, one call here takes
the choice as a parameter (``FlowGroupBy``, ``FirewallType``,
``EnterpriseFirewallType``). A ``_metrics`` call totals the interval; a
``_series`` call gives a row per sample. Flow and QoE series and events stamp
rows in ``ts``; the other series keep ``timestamp``.
"""

from __future__ import annotations

import asyncio
import dataclasses
import typing
from enum import StrEnum
from typing import Any, ClassVar

from pydantic import MISSING

from pyvelo.analytics._collect import scan_budget_warning, truncated_warning
from pyvelo.analytics._events import events_frame
from pyvelo.analytics._firewall import (
    get_edge_firewall_metrics as _edge_fw_metrics,
)
from pyvelo.analytics._firewall import (
    get_edge_firewall_series as _edge_fw_series,
)
from pyvelo.analytics._firewall import (
    get_enterprise_firewall_metrics as _ent_fw_metrics,
)
from pyvelo.analytics._flow import (
    ENTERPRISE_NAMES,
    FLOW_NAMES,
    FlowContext,
    edge_flow_series_frame,
    edge_flow_totals_frame,
    enterprise_flow_frame,
    enterprise_vantage,
    read_edge_flow_metrics,
    read_edge_flow_series,
    read_enterprise_flow_metrics,
)
from pyvelo.analytics._health import (
    get_edge_health_metrics as _health_metrics,
)
from pyvelo.analytics._health import (
    get_edge_health_series as _health_series,
)
from pyvelo.analytics._helpers import (
    camel_to_snake,
    get_field,
    items_to_frame,
    metric_columns,
)
from pyvelo.analytics._inventory import (
    EDGE_FIELDS,
    LINK_EDGE_FIELDS,
    collect_link_rows,
    edges_frame,
    links_frame,
    snapshot_time,
)
from pyvelo.analytics._link import get_aggregate_link_metrics as _aggregate_link_metrics
from pyvelo.analytics._link_insights import (
    STAGES,
    InsightsContext,
    degradation_summary_frame,
    details_frame,
    flap_summary_frame,
    overview_frame,
)
from pyvelo.analytics._names import (
    Lazy,
    Names,
    ResolvedIds,
    load_applications,
    load_ids,
    load_segments,
    wanted,
)
from pyvelo.analytics._qoe import QoeContext, qoe_frame
from pyvelo.analytics._series import (
    denormalize_flat_series,
    denormalize_peer_path_series,
    denormalize_timeseries,
)
from pyvelo.analytics._time import align_interval
from pyvelo.analytics.frame import MetricFrame
from pyvelo.analytics.meta import AppliedFilter, Source, Vantage, source_params
from pyvelo.client.enums.edge import ActivationState, GetEdgesWith
from pyvelo.client.enums.metrics import (
    AggregateEdgeLinkMetric,
    BasicMetricViewBy,
    DestMetric,
    GatewayStatusMetric,
    LinkMetric,
    NetworkInterfaceMetric,
    NniMetric,
    NsdTunnelStatsMetric,
    PathSeriesViewBy,
    SdwanPeerPathMetric,
    StatusMetric,
)
from pyvelo.client.enums.monitoring import DegradationViewBy
from pyvelo.client.enums.profiles import GetEnterpriseConfigurationsWith
from pyvelo.client.filters.spec import IdOf
from pyvelo.client.filters.translate import split
from pyvelo.client.schemas.configuration import EnterpriseConfigurationProfile
from pyvelo.client.schemas.edge_filters import edge_filters, service_state_in
from pyvelo.client.schemas.enterprise import GetEnterpriseEdges
from pyvelo.client.schemas.event import (
    EnterpriseEventFiltersAnd,
    EnterpriseEventSeverityFilter,
    EnterpriseEventStringValueFilter,
    EnterpriseEventTypeFilter,
    EventSorting,
    GetEnterpriseEvents,
)
from pyvelo.client.schemas.link_quality import GetLinkQualityEvents
from pyvelo.client.schemas.metrics import (
    EdgeLinkMetricsItem,
    EnterpriseFlowMetricsFilter,
    GetEdgeLinkMetrics,
    GetEdgeLinkSeries,
    GetEdgeNetworkInterfaceMetrics,
    GetEdgeNetworkInterfaceSeries,
    GetEdgeSdwanPeerPathMetrics,
    GetEdgeSdwanPeerPathSeries,
    GetGatewayStatusMetrics,
    GetGatewayStatusSeries,
    GetNsdEdgeTunnelStats,
    GetNsdTunnelStats,
    LinkPair,
)
from pyvelo.client.schemas.monitoring import (
    GetEnterpriseNniMetrics,
    GetEnterpriseNniSeries,
    GetLinkDegradationDetails,
    GetLinkDegradationSummary,
    GetLinkFlapSummary,
    GetLinkInsightsOverview,
    LinkInsightsInterval,
    NniIdentifier,
)
from pyvelo.client.schemas.profiles import GetEnterpriseConfigurations
from pyvelo.core.filters import iter_conditions

if typing.TYPE_CHECKING:
    import uuid

    from pyvelo.analytics.enums import (
        EnterpriseFirewallType,
        FirewallType,
        FlowGroupBy,
        FlowMetric,
    )
    from pyvelo.analytics.meta import Stage
    from pyvelo.client.enums.edge import EdgeServiceState, EdgeState, HaState
    from pyvelo.client.enums.event import EventSeverity, EventType
    from pyvelo.client.enums.monitoring import DegradationWith
    from pyvelo.client.filters.spec import FilterSpec
    from pyvelo.client.filters.translate import FilterReport
    from pyvelo.client.paged import Collected
    from pyvelo.client.protocol import VcoClientProtocol
    from pyvelo.core import ApiInterval
    from pyvelo.core.base import ApiFilterTree
    from pyvelo.core.filters import Filter, Sort
    from pyvelo.resolvers.application import ApplicationResolver
    from pyvelo.resolvers.base import ResolverRegistry
    from pyvelo.resolvers.segment import SegmentResolver


_LINK_DEFAULT = [
    metric
    for metric in LinkMetric
    if camel_to_snake(metric.value) in EdgeLinkMetricsItem.model_fields
]


def _insights_interval(interval: ApiInterval) -> LinkInsightsInterval:
    if interval.end is MISSING:
        raise ValueError("interval: link insights need an end; give interval.end")
    return LinkInsightsInterval(start=interval.start, end=interval.end)


def _takes_ids(filters: Filter | None, spec: FilterSpec[ApiFilterTree]) -> bool:
    """Whether *filters* names an ID field; refuses an undeclared field first."""
    if filters is None:
        return False
    types = [spec.field(c.field).type for c in iter_conditions(filters)]
    return any(isinstance(type_, IdOf) for type_ in types)


def _applied[T](
    report: FilterReport, collected: Collected[T] | None = None
) -> AppliedFilter:
    """The frame's record of *report*, with how far *collected* read."""
    if collected is None:
        return AppliedFilter(sent=list(report.sent), local=list(report.local))
    return AppliedFilter(
        sent=list(report.sent),
        local=list(report.local),
        scanned=collected.scanned,
        matched=collected.matched,
        truncated_reason=collected.reason,
    )


def _ranked(
    ctx: InsightsContext,
    filters: Filter | None,
    spec: FilterSpec[ApiFilterTree],
    lookup: ResolverRegistry | None,
) -> InsightsContext:
    """*ctx* recording *filters*, which a ranked read sends whole."""
    if filters is None:
        return ctx
    return dataclasses.replace(
        ctx, filters=_applied(split(filters, spec, lookup).report)
    )


class Analytics:
    """Analytics for one enterprise, read through *client*.

    The ``collect_`` methods read every page of a list (events, edges,
    configuration profiles) into one frame.
    """

    __slots__: ClassVar[tuple[str, ...]] = (
        "_apps",
        "_client",
        "_enterprise_id",
        "_ids_cache",
        "_segments",
    )

    def __init__(
        self, client: VcoClientProtocol, *, enterprise_id: int | None = None
    ) -> None:
        """Analytics read through *client*, for the enterprise *enterprise_id*.

        *enterprise_id* is sent as ``enterpriseId`` on each request that takes one,
        and left out when it is None.
        """
        self._client: VcoClientProtocol = client
        self._enterprise_id: int | None = enterprise_id
        self._ids_cache: Lazy[ResolvedIds] = Lazy(
            lambda: load_ids(self._client, self._enterprise_id)
        )
        self._apps: Lazy[ApplicationResolver] = Lazy(
            lambda: load_applications(self._client, self._enterprise_id)
        )
        self._segments: Lazy[SegmentResolver] = Lazy(
            lambda: load_segments(self._client, self._enterprise_id)
        )

    async def _ids(self) -> ResolvedIds:
        return await self._ids_cache.get()

    async def _names(
        self, *, ids: bool = False, apps: bool = False, segments: bool = False
    ) -> Names:
        loaded_ids, loaded_apps, loaded_segments = await asyncio.gather(
            wanted(self._ids_cache, want=ids),
            wanted(self._apps, want=apps),
            wanted(self._segments, want=segments),
        )
        return Names(ids=loaded_ids, apps=loaded_apps, segments=loaded_segments)

    # -----------------------------------------------------------------------
    # Group 1: Edge Flow (14 methods → 2)
    # -----------------------------------------------------------------------

    def _flow_context(
        self, method: str, edge_id: int, interval: ApiInterval, **params: object
    ) -> FlowContext:
        source = Source(
            method=method,
            params=source_params(edge_id=edge_id, interval=interval, **params),
        )
        return FlowContext(
            enterprise_id=self._enterprise_id,
            edge_id=edge_id,
            interval=align_interval(interval),
            source=source,
            vantage=Vantage(entity="edge", id=edge_id),
        )

    async def get_edge_flow_metrics(  # noqa: PLR0913 (one argument per VCO request field)
        self,
        edge_id: int,
        interval: ApiInterval,
        group_by: FlowGroupBy,
        *,
        limit: int | None = None,
        sort: FlowMetric | None = None,
        metrics: list[FlowMetric] | None = None,
        filter_values: list[str | int] | None = None,
        filters: list[EnterpriseFlowMetricsFilter] | None = None,
    ) -> MetricFrame:
        """An edge's flow totals over *interval*, one row per group of *group_by*.

        *interval* without an end runs to now; it is widened to whole 5 minutes.
        *filter_values* narrows the groups to those named: applications, devices,
        categories, destinations or segments, by the grouping. The VCO's last "other"
        entry, which totals the groups past *limit*, goes to ``meta.others``. The
        measures are *metrics*, else every flow metric. With APP_LINK a row is a link,
        and the VCO takes no *limit*, *sort* or *filter_values*; they are refused.
        """
        ctx = self._flow_context(
            "get_edge_flow_metrics",
            edge_id,
            interval,
            group_by=group_by,
            limit=limit,
            sort=sort,
            metrics=metrics,
            filter_values=filter_values,
            filters=filters,
        )
        items = await read_edge_flow_metrics(
            self._client,
            edge_id,
            ctx.interval,
            group_by,
            enterprise_id=self._enterprise_id,
            limit=limit,
            sort=sort,
            metrics=metrics,
            filter_values=filter_values,
            filters=filters,
        )
        names = await self._names(**FLOW_NAMES.get(group_by, {}))
        return edge_flow_totals_frame(items, group_by, metrics, ctx=ctx, names=names)

    async def get_edge_flow_series(  # noqa: PLR0913 (one argument per VCO request field)
        self,
        edge_id: int,
        interval: ApiInterval,
        group_by: FlowGroupBy,
        *,
        max_samples: int | None = None,
        limit: int | None = None,
        sort: FlowMetric | None = None,
        metrics: list[FlowMetric] | None = None,
        filter_values: list[str | int] | None = None,
        filters: list[EnterpriseFlowMetricsFilter] | None = None,
    ) -> MetricFrame:
        """An edge's flow series, one row per group of *group_by* and sample.

        *interval* without an end runs to now; it is widened to whole 5 minutes.
        There are at most *max_samples* (default 1024) samples, each a whole number
        of 5-minute rollups; the start may move earlier to fit. *filter_values*
        narrows the groups as in ``get_edge_flow_metrics``. The VCO ignores *limit*
        for applications, devices and destinations, *metrics* for destinations, and
        *limit*, *sort* and *max_samples* for APP_LINK; those are refused. The VCO's
        last "other" entry is dropped.
        """
        ctx = self._flow_context(
            "get_edge_flow_series",
            edge_id,
            interval,
            group_by=group_by,
            max_samples=max_samples,
            limit=limit,
            sort=sort,
            metrics=metrics,
            filter_values=filter_values,
            filters=filters,
        )
        items, sent, steps = await read_edge_flow_series(
            self._client,
            edge_id,
            ctx.interval,
            group_by,
            enterprise_id=self._enterprise_id,
            max_samples=max_samples,
            limit=limit,
            sort=sort,
            metrics=metrics,
            filter_values=filter_values,
            filters=filters,
        )
        ctx = dataclasses.replace(ctx, interval=sent)
        names = await self._names(**FLOW_NAMES.get(group_by, {}))
        return edge_flow_series_frame(
            items, group_by, metrics, ctx=ctx, names=names, expected_steps=steps
        )

    # -----------------------------------------------------------------------
    # Group 2: Enterprise Flow
    # -----------------------------------------------------------------------

    async def get_enterprise_flow_metrics(  # noqa: PLR0913 (one argument per VCO request field)
        self,
        interval: ApiInterval,
        view_by: BasicMetricViewBy,
        *,
        filters: list[EnterpriseFlowMetricsFilter] | None = None,
        limit: int | None = None,
        sort: DestMetric | None = None,
        metrics: list[DestMetric] | None = None,
        exclude_edge_hubs: bool | None = None,
    ) -> MetricFrame:
        """The enterprise's flow totals over *interval*, one row per group of *view_by*.

        *interval* without an end runs to now; it is widened to whole 5 minutes.
        Rows by edge or link carry ``edge_id``, resolved from the VCO's logical or
        link ID; other rows are enterprise-wide. The measures are *metrics*, else
        every flow metric. *exclude_edge_hubs* leaves hub edges out.
        """
        aligned = align_interval(interval)
        ctx = FlowContext(
            enterprise_id=self._enterprise_id,
            edge_id=None,
            interval=aligned,
            source=Source(
                method="get_enterprise_flow_metrics",
                params=source_params(
                    interval=interval,
                    view_by=view_by,
                    filters=filters,
                    limit=limit,
                    sort=sort,
                    metrics=metrics,
                    exclude_edge_hubs=exclude_edge_hubs,
                ),
            ),
            vantage=enterprise_vantage(view_by, self._enterprise_id),
        )
        items = await read_enterprise_flow_metrics(
            self._client,
            aligned,
            view_by,
            enterprise_id=self._enterprise_id,
            filters=filters,
            limit=limit,
            sort=sort,
            metrics=metrics,
            exclude_edge_hubs=exclude_edge_hubs,
        )
        names = await self._names(**ENTERPRISE_NAMES.get(view_by, {}))
        return enterprise_flow_frame(items, view_by, metrics, ctx=ctx, names=names)

    # -----------------------------------------------------------------------
    # Group 3: Edge Link (keep separate)
    # -----------------------------------------------------------------------

    async def get_edge_link_metrics(  # noqa: PLR0913 (existing: split it when it next changes)
        self,
        edge_id: int,
        interval: ApiInterval,
        *,
        metrics: list[LinkMetric] | None = None,
        limit: int | None = None,
        sort: LinkMetric | None = None,
        links: list[int] | None = None,
    ) -> MetricFrame:
        """An edge's link totals over *interval*, one row per WAN link."""
        request = GetEdgeLinkMetrics(
            edge_id=edge_id,
            interval=interval,
            enterprise_id=(
                self._enterprise_id if self._enterprise_id is not None else MISSING
            ),
            metrics=metrics or MISSING,
            limit=limit if limit is not None else MISSING,
            sort=sort or MISSING,
            links=links or MISSING,
        )
        result = await self._client.get_edge_link_metrics(request)
        return items_to_frame(
            result, ["link_id", "name", *metric_columns(metrics or _LINK_DEFAULT)]
        )

    async def get_edge_link_series(  # noqa: PLR0913 (existing: split it when it next changes)
        self,
        edge_id: int,
        interval: ApiInterval,
        *,
        metrics: list[LinkMetric] | None = None,
        limit: int | None = None,
        sort: LinkMetric | None = None,
        links: list[int] | None = None,
    ) -> MetricFrame:
        """An edge's traffic series over *interval*, one row per WAN link and sample.

        ``link_name`` is the VCO's own value.
        """
        request = GetEdgeLinkSeries(
            edge_id=edge_id,
            interval=interval,
            enterprise_id=(
                self._enterprise_id if self._enterprise_id is not None else MISSING
            ),
            metrics=metrics or MISSING,
            limit=limit if limit is not None else MISSING,
            sort=sort or MISSING,
            links=links or MISSING,
        )
        result = await self._client.get_edge_link_series(request)
        items: list[dict[str, Any]] = []
        for item in result:
            link = item.link if item.link is not MISSING else None
            if link is not None:
                display = (
                    link.display_name if link.display_name is not MISSING else None
                )
                isp = link.isp if link.isp is not MISSING else None
                name = display or isp or str(item.link_id)
            else:
                name = str(item.link_id)
            entry: dict[str, Any] = {
                "name": name,
                "series": (
                    list(item.series)
                    if item.series is not MISSING and item.series
                    else []
                ),
            }
            items.append(entry)
        return denormalize_timeseries(items, "link_name")

    # -----------------------------------------------------------------------
    # Group 4: Aggregate Link (keep as-is)
    # -----------------------------------------------------------------------

    async def get_aggregate_link_metrics(
        self,
        interval: ApiInterval,
        *,
        metrics: list[AggregateEdgeLinkMetric] | None = None,
    ) -> MetricFrame:
        """The enterprise's link metrics over *interval*, one row per link.

        Each row has the link's identity fields beside its metrics, the nested link
        as ``link``, and the whole VCO item as JSON in ``details``. A link that
        belongs to another enterprise, or whose two link IDs differ, raises
        ``VcoOperationError``.
        """
        return await _aggregate_link_metrics(
            self._client,
            interval,
            enterprise_id=self._enterprise_id,
            metrics=metrics,
        )

    # -----------------------------------------------------------------------
    # Group 5: Edge Network Interface (keep separate)
    # -----------------------------------------------------------------------

    async def get_edge_interface_metrics(
        self,
        edge_id: int,
        interval: ApiInterval,
        *,
        metrics: list[NetworkInterfaceMetric] | None = None,
    ) -> MetricFrame:
        """An edge's interface counters over *interval*, one row per interface."""
        request = GetEdgeNetworkInterfaceMetrics(
            edge_id=edge_id,
            interval=interval,
            enterprise_id=(
                self._enterprise_id if self._enterprise_id is not None else MISSING
            ),
            metrics=metrics or MISSING,
        )
        result = await self._client.get_edge_network_interface_metrics(request)
        return items_to_frame(
            result,
            [
                "name",
                "interface",
                "bytes_in",
                "bytes_out",
                "packets_in",
                "packets_out",
                "errors_in",
                "errors_out",
                "drops_in",
                "drops_out",
            ],
        )

    async def get_edge_interface_series(
        self,
        edge_id: int,
        interval: ApiInterval,
        *,
        metrics: list[NetworkInterfaceMetric] | None = None,
        max_samples: int | None = None,
    ) -> MetricFrame:
        """An edge's interface counter series, one row per interface and sample."""
        request = GetEdgeNetworkInterfaceSeries(
            edge_id=edge_id,
            interval=interval,
            enterprise_id=(
                self._enterprise_id if self._enterprise_id is not None else MISSING
            ),
            metrics=metrics or MISSING,
            max_samples=max_samples if max_samples is not None else MISSING,
        )
        result = await self._client.get_edge_network_interface_series(request)
        return denormalize_timeseries(list(result), "name")

    # -----------------------------------------------------------------------
    # Group 6: Edge Peer Path (keep separate)
    # -----------------------------------------------------------------------

    async def get_edge_path_metrics(
        self,
        edge_id: int,
        interval: ApiInterval,
        peer_logical_id: uuid.UUID,
        *,
        metrics: list[SdwanPeerPathMetric] | None = None,
    ) -> MetricFrame:
        """The SD-WAN paths from an edge to the peer *peer_logical_id*, a row each.

        Each row has the path's status, its source and destination links, and a column
        per metric of *metrics* (every ``SdwanPeerPathMetric`` when it is None).
        """
        request = GetEdgeSdwanPeerPathMetrics(
            edge_id=edge_id,
            interval=interval,
            enterprise_id=(
                self._enterprise_id if self._enterprise_id is not None else MISSING
            ),
            peer_logical_id=peer_logical_id,
            metrics=metrics or list(SdwanPeerPathMetric),
        )
        result = await self._client.get_edge_sdwan_peer_path_metrics(request)
        rows: list[dict[str, Any]] = []
        for item in result:
            row: dict[str, Any] = {"status": str(item.status)}
            if item.source:
                row["src_link_logical_id"] = get_field(item.source, "link_logical_id")
                row["src_link_name"] = get_field(item.source, "link_name")
            if item.destination:
                row["dst_link_logical_id"] = get_field(
                    item.destination, "link_logical_id"
                )
                row["dst_link_name"] = get_field(item.destination, "link_name")
            if item.metrics and item.metrics is not MISSING:
                for k, v in item.metrics.items():
                    row[str(k)] = v
            rows.append(row)

        metric_cols = [m.value for m in (metrics or list(SdwanPeerPathMetric))]
        columns = [
            "status",
            "src_link_logical_id",
            "src_link_name",
            "dst_link_logical_id",
            "dst_link_name",
            *metric_cols,
        ]
        return MetricFrame(columns=columns, rows=rows)

    async def get_edge_path_series(  # noqa: PLR0913 (existing: split it when it next changes)
        self,
        edge_id: int,
        interval: ApiInterval,
        peer_logical_id: uuid.UUID,
        paths: list[LinkPair],
        *,
        view_by: PathSeriesViewBy | None = None,
        metrics: list[SdwanPeerPathMetric] | None = None,
        max_samples: int | None = None,
    ) -> MetricFrame:
        """The series of *paths* from an edge to the peer *peer_logical_id*.

        The rows are grouped by *view_by*, by path when it is None.

        The ``path`` label identifies the two endpoints using the first available
        link ID, link name, device ID, or device name for each endpoint. The
        label uses ``?`` for an unidentified endpoint and is null if both are
        unidentified.
        Link columns are ``src_link_name``, ``src_link_logical_id``,
        ``dst_link_name``, and ``dst_link_logical_id``. Device columns are
        ``src_device_name``, ``src_device_logical_id``, ``dst_device_name``, and
        ``dst_device_logical_id``. Logical IDs are UUID strings. Missing fields
        are null.
        """
        request = GetEdgeSdwanPeerPathSeries(
            edge_id=edge_id,
            interval=interval,
            enterprise_id=(
                self._enterprise_id if self._enterprise_id is not None else MISSING
            ),
            peer_logical_id=peer_logical_id,
            paths=paths,
            metrics=metrics or list(SdwanPeerPathMetric),
            view_by=view_by or PathSeriesViewBy.PATH,
            max_samples=max_samples if max_samples is not None else MISSING,
        )
        result = await self._client.get_edge_sdwan_peer_path_series(request)
        return denormalize_peer_path_series(result)

    # -----------------------------------------------------------------------
    # Group 7: NSD Tunnel (2 → 1)
    # -----------------------------------------------------------------------

    async def get_nsd_tunnel_metrics(
        self,
        nsd_logical_id: uuid.UUID,
        interval: ApiInterval,
        *,
        edge_id: int | None = None,
        metrics: list[NsdTunnelStatsMetric] | None = None,
    ) -> MetricFrame:
        """The tunnel series of the non-SD-WAN destination *nsd_logical_id*.

        With *edge_id*, only that edge's tunnels. The ``tunnel`` column is the
        tunnel's public IP; a tunnel with no series gives no rows.
        """
        metric_list = metrics or MISSING
        enterprise_id = (
            self._enterprise_id if self._enterprise_id is not None else MISSING
        )

        if edge_id is not None:
            request = GetNsdEdgeTunnelStats(
                enterprise_id=enterprise_id,
                nsd_logical_id=nsd_logical_id,
                edge_id=edge_id,
                interval=interval,
                metrics=metric_list,
            )
            result = await self._client.get_nsd_edge_tunnel_stats(request)
        else:
            request = GetNsdTunnelStats(
                enterprise_id=enterprise_id,
                nsd_logical_id=nsd_logical_id,
                interval=interval,
                metrics=metric_list,
            )
            result = await self._client.get_nsd_tunnel_stats(request)

        tunnels: list[dict[str, Any]] = []
        for item in result:
            public_ip = get_field(item, "dc_public_ip") or get_field(
                item, "nvs_public_ip"
            )
            if series := get_field(item, "series"):
                tunnels.append({"name": public_ip or "", "series": series})
        return denormalize_timeseries(tunnels, "tunnel")

    # -----------------------------------------------------------------------
    # Group 8: Edge Firewall (5 → 2)
    # -----------------------------------------------------------------------

    async def get_edge_firewall_metrics(  # noqa: PLR0913 (existing: split it when it next changes)
        self,
        edge_id: int,
        interval: ApiInterval,
        type_: FirewallType,
        view_by: str,
        *,
        limit: int | None = None,
        sort: str | None = None,
    ) -> MetricFrame:
        """An edge's firewall statistics of *type*, grouped by *view_by*.

        *view_by* and *sort* are the values of the VCO method that *type* picks.
        """
        return await _edge_fw_metrics(
            self._client,
            edge_id,
            interval,
            type_,
            view_by,
            enterprise_id=self._enterprise_id,
            limit=limit,
            sort=sort,
        )

    async def get_edge_firewall_series(
        self,
        edge_id: int,
        interval: ApiInterval,
        max_samples: int,
    ) -> MetricFrame:
        """An edge's IDPS series over *interval*, by threat impact."""
        return await _edge_fw_series(
            self._client,
            edge_id,
            interval,
            max_samples,
            enterprise_id=self._enterprise_id,
        )

    # -----------------------------------------------------------------------
    # Group 9: Enterprise Firewall (6 → 1)
    # -----------------------------------------------------------------------

    async def get_enterprise_firewall_metrics(  # noqa: PLR0913 (one argument per VCO request field)
        self,
        interval: ApiInterval,
        type_: EnterpriseFirewallType,
        view_by: str | None = None,
        *,
        limit: int | None = None,
        sort: str | None = None,
        edge_logical_ids: list[str] | None = None,
        filters: list[dict[str, Any]] | None = None,
        with_: list[str] | None = None,
    ) -> MetricFrame:
        """The enterprise's firewall statistics of *type* over *interval*.

        *view_by* groups the rows, with the VCO method's own default when it is None.
        *edge_logical_ids* limits the rows to those edges, *filters* narrows them, and
        *with_* adds a column per value (``edgeLogicalId`` gives ``edge_logical_id``).
        An argument the type's VCO method does not take is refused.
        """
        return await _ent_fw_metrics(
            self._client,
            interval,
            type_,
            view_by,
            enterprise_id=self._enterprise_id,
            limit=limit,
            sort=sort,
            edge_logical_ids=edge_logical_ids,
            filters=filters,
            with_=with_,
        )

    # -----------------------------------------------------------------------
    # Group 10: Edge Health (3 → 2)
    # -----------------------------------------------------------------------

    async def get_edge_health_metrics(
        self,
        edge_id: int,
        interval: ApiInterval,
        *,
        metrics: list[StatusMetric] | None = None,
    ) -> MetricFrame:
        """An edge's status metrics over *interval*; *metrics* picks the columns."""
        return await _health_metrics(
            self._client,
            edge_id,
            interval,
            enterprise_id=self._enterprise_id,
            metrics=metrics,
        )

    async def get_edge_health_series(
        self,
        edge_id: int,
        interval: ApiInterval,
        *,
        metrics: list[StatusMetric] | None = None,
    ) -> MetricFrame:
        """An edge's status series over *interval*; *metrics* picks the columns."""
        return await _health_series(
            self._client,
            edge_id,
            interval,
            enterprise_id=self._enterprise_id,
            metrics=metrics,
        )

    # -----------------------------------------------------------------------
    # Group 11: Gateway Health (keep as-is)
    # -----------------------------------------------------------------------

    async def get_gateway_health_metrics(
        self,
        gateway_id: int,
        interval: ApiInterval,
        *,
        metrics: list[GatewayStatusMetric] | None = None,
    ) -> MetricFrame:
        """A gateway's status metrics over *interval*, as one row.

        A metric the VCO does not give is null.
        """
        request = GetGatewayStatusMetrics(
            gateway_id=gateway_id,
            interval=interval,
            metrics=metrics or MISSING,
        )
        result = await self._client.get_gateway_status_metrics(request)
        row: dict[str, Any] = {}
        for field in (
            "tunnel_count",
            "tunnel_count_v6",
            "cpu_pct",
            "memory_pct",
            "flow_count",
            "handoff_queue_drops",
            "connected_edges",
        ):
            val = getattr(result, field, None)
            if val is not MISSING:
                row[field] = val
            else:
                row[field] = None
        columns = list(row.keys())
        return MetricFrame(columns=columns, rows=[row])

    async def get_gateway_health_series(
        self,
        gateway_id: int,
        interval: ApiInterval,
        *,
        metrics: list[GatewayStatusMetric] | None = None,
    ) -> MetricFrame:
        """A gateway's status series over *interval*, one row per sample."""
        request = GetGatewayStatusSeries(
            gateway_id=gateway_id,
            interval=interval,
            metrics=metrics or MISSING,
        )
        result = await self._client.get_gateway_status_series(request)
        points = result.series if result.series is not MISSING and result.series else []
        gw_fields = [
            "cpu_pct",
            "memory_pct",
            "flow_count",
            "tunnel_count",
            "tunnel_count_v6",
            "handoff_queue_drops",
            "connected_edges",
        ]
        return denormalize_flat_series(list(points), gw_fields)

    # -----------------------------------------------------------------------
    # Group 12: QoE
    # -----------------------------------------------------------------------

    async def get_edge_qoe_series(  # noqa: PLR0913 (one argument per VCO request field)
        self,
        edge_id: int,
        interval: ApiInterval,
        *,
        max_samples: int | None = None,
        links: list[int] | None = None,
        minutes_per_sample: int | None = None,
        individual_scores: bool | None = None,
    ) -> MetricFrame:
        """An edge's link quality (QoE), one row per link, traffic type and sample.

        *minutes_per_sample* sets the sample width. ``quality_before`` and
        ``quality_after`` hold the quality state names; ``score`` is the link's score
        for the traffic type over the interval, and ``sample_score`` the sample's,
        filled only with *individual_scores*. The VCO's ``overallLinkQuality`` is not
        a row.
        """
        request = GetLinkQualityEvents(
            edge_id=edge_id,
            interval=interval,
            enterprise_id=(
                self._enterprise_id if self._enterprise_id is not None else MISSING
            ),
            max_samples=max_samples if max_samples is not None else MISSING,
            links=links or MISSING,
            minutes_per_sample=(
                minutes_per_sample if minutes_per_sample is not None else MISSING
            ),
            individual_scores=(
                individual_scores if individual_scores is not None else MISSING
            ),
        )
        result = await self._client.get_link_quality_events(request)
        ctx = QoeContext(
            enterprise_id=self._enterprise_id,
            edge_id=edge_id,
            interval=interval,
            source=Source(
                method="get_edge_qoe_series",
                params=source_params(
                    edge_id=edge_id,
                    interval=interval,
                    max_samples=max_samples,
                    links=links,
                    minutes_per_sample=minutes_per_sample,
                    individual_scores=individual_scores,
                ),
            ),
        )
        entries = result.link_entries
        names = await self._names(ids=bool(entries))
        return qoe_frame(
            entries, ctx=ctx, names=names, individual_scores=bool(individual_scores)
        )

    # -----------------------------------------------------------------------
    # Group 13: NNI (keep as-is)
    # -----------------------------------------------------------------------

    async def get_nni_metrics(
        self,
        interval: ApiInterval,
        *,
        metrics: list[NniMetric] | None = None,
    ) -> MetricFrame:
        """The enterprise's NNI counters over *interval*, one row per gateway NNI."""
        request = GetEnterpriseNniMetrics(
            enterprise_id=(
                self._enterprise_id if self._enterprise_id is not None else MISSING
            ),
            interval=interval,
            metrics=metrics or MISSING,
        )
        result = await self._client.get_enterprise_nni_metrics(request)
        return items_to_frame(
            result,
            [
                "gateway_id",
                "gateway_name",
                "nni_id",
                "bytes_rx",
                "bytes_tx",
                "packets_rx",
                "packets_tx",
            ],
        )

    async def get_nni_series(
        self,
        interval: ApiInterval,
        *,
        metrics: list[NniMetric] | None = None,
        limit: int | None = None,
        sort: NniMetric | None = None,
        nnis: list[NniIdentifier] | None = None,
    ) -> MetricFrame:
        """The enterprise's NNI series, one row per gateway NNI and sample.

        *sort* orders the NNIs and *nnis* limits the series to those NNIs.
        """
        request = GetEnterpriseNniSeries(
            enterprise_id=(
                self._enterprise_id if self._enterprise_id is not None else MISSING
            ),
            interval=interval,
            metrics=metrics or MISSING,
            limit=limit if limit is not None else MISSING,
            sort=sort or MISSING,
            nnis=nnis or MISSING,
        )
        result = await self._client.get_enterprise_nni_series(request)

        rows: list[dict[str, Any]] = []
        for item in result:
            gw_name = get_field(item, "gateway_name")
            nni_id = get_field(item, "nni_id")
            series = get_field(item, "series")
            if not series:
                continue
            for point in series:
                row: dict[str, Any] = {
                    "gateway_name": gw_name,
                    "nni_id": nni_id,
                }
                if isinstance(point, dict):
                    row.update(point)
                rows.append(row)

        if rows:
            all_cols: dict[str, None] = {}
            for r in rows:
                for k in r:
                    all_cols[k] = None
            return MetricFrame(columns=list(all_cols), rows=rows)
        return MetricFrame(columns=["gateway_name", "nni_id"], rows=[])

    # -----------------------------------------------------------------------
    # Group 14: Event Collection
    # -----------------------------------------------------------------------

    async def collect_events(  # noqa: PLR0913 (existing: split it when it next changes)
        self,
        interval: ApiInterval,
        *,
        event_types: list[EventType] | None = None,
        severity: list[EventSeverity] | None = None,
        edge_ids: list[int] | None = None,
        string_filters: list[EnterpriseEventStringValueFilter] | None = None,
        max_items: int = 10_000,
        sort_by: list[EventSorting] | None = None,
    ) -> MetricFrame:
        """The enterprise's events over *interval*, read page by page up to *max_items*.

        *event_types* and *severity* keep the events of those types and severities,
        and *string_filters* add filters of their own; an event must match them all.
        *edge_ids* keeps the events of those edges. A read cut by *max_items* adds a
        truncation warning.
        """
        filters: list[
            EnterpriseEventTypeFilter
            | EnterpriseEventSeverityFilter
            | EnterpriseEventStringValueFilter
        ] = []
        if event_types:
            filters.append(
                EnterpriseEventTypeFilter(
                    field="event", operator="in", value=event_types
                )
            )
        if severity:
            filters.append(
                EnterpriseEventSeverityFilter(
                    field="severity", operator="in", value=severity
                )
            )
        if string_filters:
            filters.extend(string_filters)

        request = GetEnterpriseEvents(
            enterprise_id=(
                self._enterprise_id if self._enterprise_id is not None else MISSING
            ),
            interval=interval,
            edge_id=edge_ids or MISSING,
            filters=EnterpriseEventFiltersAnd(and_=filters) if filters else MISSING,
            sort_by=sort_by or MISSING,
        )
        collected = await self._client.get_enterprise_events(request).collect(max_items)
        source = Source(
            method="collect_events",
            params=source_params(
                interval=interval,
                event_types=event_types,
                severity=severity,
                edge_ids=edge_ids,
                string_filters=string_filters,
                max_items=max_items,
                sort_by=sort_by,
            ),
        )
        return events_frame(
            collected.items,
            enterprise_id=self._enterprise_id,
            interval=interval,
            source=source,
            truncated_at=max_items if collected.truncated else None,
        )

    # -----------------------------------------------------------------------
    # Group 15: Edge Collection
    # -----------------------------------------------------------------------

    async def collect_edges(  # noqa: PLR0913 (one keyword per edge filter)
        self,
        *,
        edge_state: list[EdgeState] | None = None,
        activation_state: list[ActivationState] | None = None,
        service_state: list[EdgeServiceState] | None = None,
        ha_state: list[HaState] | None = None,
        model_number: list[str] | None = None,
        name: str | None = None,
        edge_ids: list[int] | None = None,
        max_items: int = 10_000,
    ) -> MetricFrame:
        """One row per edge; one VCO call per page of edges.

        The VCO filters every argument but ``service_state``, which it cannot
        filter; those edges are dropped as pages arrive.
        """
        source = Source(
            method="collect_edges",
            params=source_params(
                edge_state=edge_state,
                activation_state=activation_state,
                service_state=service_state,
                ha_state=ha_state,
                model_number=model_number,
                name=name,
                edge_ids=edge_ids,
                max_items=max_items,
            ),
        )
        request = GetEnterpriseEdges(
            enterprise_id=(
                self._enterprise_id if self._enterprise_id is not None else MISSING
            ),
            with_=[GetEdgesWith.SITE],
            edge_ids=edge_ids or MISSING,
            fields_needed=EDGE_FIELDS,
            filters=edge_filters(
                edge_state=edge_state,
                activation_state=activation_state,
                ha_state=ha_state,
                model_number=model_number,
                name=name,
            ),
            limit=GetEnterpriseEdges.page_size_for(
                None if service_state else max_items
            ),
        )
        as_of = snapshot_time()
        if edge_ids == []:
            return edges_frame(
                [], analytics_id=self._enterprise_id, as_of=as_of, source=source
            )
        paged = self._client.get_enterprise_edges(request)
        if keep := service_state_in(service_state):
            paged = paged.filter(keep)
        collected = await paged.collect(max_items)
        items, truncated = collected.items, collected.truncated
        return edges_frame(
            items,
            analytics_id=self._enterprise_id,
            as_of=as_of,
            source=source,
            warnings=[truncated_warning(max_items)] if truncated else [],
        )

    async def collect_links(  # noqa: PLR0913 (one keyword per edge filter)
        self,
        *,
        edge_state: list[EdgeState] | None = None,
        activation_state: list[ActivationState] | None = None,
        service_state: list[EdgeServiceState] | None = None,
        ha_state: list[HaState] | None = None,
        model_number: list[str] | None = None,
        name: str | None = None,
        edge_ids: list[int] | None = None,
        max_items: int = 10_000,
    ) -> MetricFrame:
        """One row per WAN link of the edges the filters select; one VCO call per page.

        The filters are those of ``collect_edges``; by default every edge is read.
        """
        source = Source(
            method="collect_links",
            params=source_params(
                edge_state=edge_state,
                activation_state=activation_state,
                service_state=service_state,
                ha_state=ha_state,
                model_number=model_number,
                name=name,
                edge_ids=edge_ids,
                max_items=max_items,
            ),
        )
        request = GetEnterpriseEdges(
            enterprise_id=(
                self._enterprise_id if self._enterprise_id is not None else MISSING
            ),
            with_=[GetEdgesWith.LINKS],
            edge_ids=edge_ids or MISSING,
            fields_needed=LINK_EDGE_FIELDS,
            filters=edge_filters(
                edge_state=edge_state,
                activation_state=activation_state,
                ha_state=ha_state,
                model_number=model_number,
                name=name,
            ),
            limit=GetEnterpriseEdges.page_size_for(
                None if service_state else max_items
            ),
        )
        as_of = snapshot_time()
        rows: list[dict[str, object]] = []
        warnings: list[str] = []
        if edge_ids != []:
            links = self._client.get_enterprise_edge_links(request)
            if keep := service_state_in(service_state):
                links = links.filter(lambda item: keep(item.edge))
            rows, warnings = await collect_link_rows(
                links, self._enterprise_id, max_items=max_items
            )
        return links_frame(
            rows,
            analytics_id=self._enterprise_id,
            as_of=as_of,
            source=source,
            warnings=warnings,
        )

    # -----------------------------------------------------------------------
    # Group 16: Configuration Profile Collection
    # -----------------------------------------------------------------------

    _CONFIGURATION_COLUMNS: typing.ClassVar[list[str]] = [
        "id",
        "logical_id",
        "name",
        "configuration_type",
        "description",
        "edge_count",
        "version",
        "schema_version",
        "created",
        "modified",
        "effective",
        "is_staging",
        "bastion_state",
    ]

    async def collect_configurations(
        self,
        *,
        with_edge_count: bool = True,
        max_items: int | None = None,
    ) -> MetricFrame:
        """The enterprise's configuration profiles, one row each.

        With *with_edge_count*, the VCO counts each profile's edges into
        ``edge_count``. *max_items* cuts the rows after they are read.
        """
        with_: list[GetEnterpriseConfigurationsWith] = []
        if with_edge_count:
            with_.append(GetEnterpriseConfigurationsWith.EDGE_COUNT)

        request = GetEnterpriseConfigurations(
            enterprise_id=(
                self._enterprise_id if self._enterprise_id is not None else MISSING
            ),
            with_=with_ or MISSING,
        )
        items = await self._client.portal_list(
            "enterprise/getEnterpriseConfigurations",
            request,
            EnterpriseConfigurationProfile,
        )

        rows: list[dict[str, Any]] = []
        for item in items:
            row: dict[str, Any] = {}
            for col in self._CONFIGURATION_COLUMNS:
                attr = "id_" if col == "id" else col
                val = getattr(item, attr, None)
                if val is MISSING:
                    val = None
                if isinstance(val, StrEnum):
                    val = str(val.value)
                row[col] = val
            rows.append(row)
        if max_items is not None:
            rows = rows[:max_items]
        return MetricFrame(columns=self._CONFIGURATION_COLUMNS, rows=rows)

    # -----------------------------------------------------------------------
    # Group 17: Link Insights
    # -----------------------------------------------------------------------

    async def _insights(
        self,
        interval: LinkInsightsInterval,
        source: Source,
        filters: Filter | None,
        spec: FilterSpec[ApiFilterTree],
        *,
        resolve: bool,
    ) -> tuple[InsightsContext, ResolverRegistry | None]:
        takes_ids = _takes_ids(filters, spec)
        ids = await self._ids() if resolve or takes_ids else None
        ctx = InsightsContext(
            enterprise_id=self._enterprise_id,
            interval_start=interval.start,
            interval_end=interval.end,
            source=source,
            ids=ids,
        )
        return ctx, None if ids is None else ids.registry

    async def get_link_insights_overview(
        self, interval: ApiInterval, *, filters: Filter | None = None
    ) -> MetricFrame:
        """The enterprise's link insights totals over *interval*, one row.

        The interval is the one requested; the VCO does not echo it. *filters*
        must be one the VCO applies whole; ``edge_id`` and ``link_id`` take
        pyvelo IDs.
        """
        window = _insights_interval(interval)
        source = Source(
            method="get_link_insights_overview",
            params=source_params(interval=interval, filters=filters),
        )
        request = GetLinkInsightsOverview(
            enterprise_id=(
                self._enterprise_id if self._enterprise_id is not None else MISSING
            ),
            interval=window,
        )
        spec = GetLinkInsightsOverview.filterable
        ctx, lookup = await self._insights(window, source, filters, spec, resolve=False)
        result = await self._client.get_link_insights_overview(
            request, filters=filters, ids=lookup
        )
        return overview_frame(result, _ranked(ctx, filters, spec, lookup))

    async def get_link_degradation_summary(
        self,
        interval: ApiInterval,
        view_by: DegradationViewBy,
        *,
        limit: int | None = None,
        with_: list[DegradationWith] | None = None,
        filters: Filter | None = None,
    ) -> MetricFrame:
        """The VCO's degradation ranking by *view_by*, one row per item in VCO order.

        *with_* picks the stages (before remediation when not given); rows and rank
        follow the before total even when it asks for after only. The VCO
        splits an entity into rows when its recorded metadata changed in the
        interval; the Others aggregate goes to ``meta.others``, never a row.
        *filters* must be one the VCO applies whole, as it ranks first.
        """
        view_by = DegradationViewBy(view_by)
        window = _insights_interval(interval)
        source = Source(
            method="get_link_degradation_summary",
            params=source_params(
                interval=interval,
                view_by=view_by,
                limit=limit,
                with_=with_,
                filters=filters,
            ),
        )
        request = GetLinkDegradationSummary(
            enterprise_id=(
                self._enterprise_id if self._enterprise_id is not None else MISSING
            ),
            interval=window,
            view_by=view_by,
            limit=MISSING if limit is None else limit,
            with_=with_ or MISSING,
        )
        spec = GetLinkDegradationSummary.filterable
        ctx, lookup = await self._insights(
            window,
            source,
            filters,
            spec,
            resolve=view_by is not DegradationViewBy.ISP,
        )
        result = await self._client.get_link_degradation_summary(
            request, filters=filters, ids=lookup
        )
        chosen = {str(w) for w in with_ or ()} or {"before"}
        stages: list[Stage] = [stage for stage in STAGES if stage in chosen]
        return degradation_summary_frame(
            result, view_by, stages, _ranked(ctx, filters, spec, lookup)
        )

    async def get_link_flap_summary(
        self,
        interval: ApiInterval,
        view_by: DegradationViewBy,
        *,
        limit: int | None = None,
        filters: Filter | None = None,
    ) -> MetricFrame:
        """The VCO's link flap ranking by *view_by*, one row per item in VCO order.

        The VCO splits an entity into rows when its recorded metadata changed
        in the interval; the Others aggregate goes to ``meta.others``, never a row.
        *filters* must be one the VCO applies whole, as it ranks first.
        """
        view_by = DegradationViewBy(view_by)
        window = _insights_interval(interval)
        source = Source(
            method="get_link_flap_summary",
            params=source_params(
                interval=interval, view_by=view_by, limit=limit, filters=filters
            ),
        )
        request = GetLinkFlapSummary(
            enterprise_id=(
                self._enterprise_id if self._enterprise_id is not None else MISSING
            ),
            interval=window,
            view_by=view_by,
            limit=MISSING if limit is None else limit,
        )
        spec = GetLinkFlapSummary.filterable
        ctx, lookup = await self._insights(
            window,
            source,
            filters,
            spec,
            resolve=view_by is not DegradationViewBy.ISP,
        )
        result = await self._client.get_link_flap_summary(
            request, filters=filters, ids=lookup
        )
        return flap_summary_frame(result, view_by, _ranked(ctx, filters, spec, lookup))

    async def collect_link_degradation_details(
        self,
        interval: ApiInterval,
        *,
        filters: Filter | None = None,
        sort: Sort | None = None,
        quick_search: str | None = None,
        max_items: int = 10_000,
    ) -> MetricFrame:
        """Degradation and QoE per link and traffic type; one VCO call per page.

        The interval is the one requested; the VCO does not echo it. What the VCO
        cannot filter or sort pyvelo does, within the read's scan budget: a budget
        stop is a truncation in ``meta.filters``, except on a sort pyvelo applies,
        which raises ``VcoScanBudgetError`` instead of returning a partial order.
        """
        window = _insights_interval(interval)
        source = Source(
            method="collect_link_degradation_details",
            params=source_params(
                interval=interval,
                filters=filters,
                sort=sort,
                quick_search=quick_search,
                max_items=max_items,
            ),
        )
        request = GetLinkDegradationDetails(
            enterprise_id=(
                self._enterprise_id if self._enterprise_id is not None else MISSING
            ),
            interval=window,
            quick_search=MISSING if quick_search is None else quick_search,
        )
        ctx, lookup = await self._insights(
            window, source, filters, GetLinkDegradationDetails.filterable, resolve=True
        )
        paged = self._client.get_link_degradation_details(
            request, filters=filters, ids=lookup, sort=sort
        )
        collected = await paged.collect(max_items)
        report = paged.filter_report
        if filters is not None and report is not None:
            ctx = dataclasses.replace(ctx, filters=_applied(report, collected))
        warnings: list[str] = []
        if collected.reason == "max_items":
            warnings.append(truncated_warning(max_items))
        elif collected.reason == "scan_budget":
            warnings.append(scan_budget_warning(collected.scanned))
        return details_frame(collected.items, ctx, warnings=warnings)
