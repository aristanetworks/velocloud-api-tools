"""``FrameReader``: the VCO's monitoring and metrics methods, each as a ``Frame``.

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

from pyvelo.client.enums.edge import GetEdgesWith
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
from pyvelo.client.schemas.configuration import EnterpriseConfigurationProfile
from pyvelo.client.schemas.enterprise import GetEnterpriseEdges
from pyvelo.client.schemas.event import GetEnterpriseEvents
from pyvelo.client.schemas.link_quality import GetLinkQualityEvents
from pyvelo.client.schemas.metrics import (
    GetAggregateEdgeLinkMetrics,
    GetEdgeLinkMetrics,
    GetEdgeLinkSeries,
    GetEdgeNetworkInterfaceMetrics,
    GetEdgeNetworkInterfaceSeries,
    GetEdgeSdwanPeerPathMetrics,
    GetEdgeSdwanPeerPathSeries,
    GetEdgeStatusMetrics,
    GetEdgeStatusSeries,
    GetEnterpriseFlowMetrics,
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
from pyvelo.core import value_or
from pyvelo.core.base import missing_if_none
from pyvelo.core.filters import FieldRef, iter_conditions
from pyvelo.frames._buckets import bucket_grid
from pyvelo.frames._collect import cut_warnings
from pyvelo.frames._edge import EdgeReadContext, edge_cells
from pyvelo.frames._events import events_frame
from pyvelo.frames._firewall import (
    RankedRead,
    edge_count_frame,
    edge_idps_series_frame,
    edge_ranked,
    enterprise_ranked,
    refuse_unsent,
    totals,
)
from pyvelo.frames._flow import (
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
from pyvelo.frames._health import (
    EDGE_IDENTITY,
    GATEWAY_IDENTITY,
    HealthContext,
    health_series_frame,
    health_totals_frame,
)
from pyvelo.frames._helpers import (
    get_field,
    items_to_frame,
)
from pyvelo.frames._interface import interface_series_frame, interface_totals_frame
from pyvelo.frames._inventory import (
    EDGE_FIELDS,
    LINK_EDGE_FIELDS,
    collect_link_rows,
    edges_frame,
    links_frame,
    snapshot_time,
)
from pyvelo.frames._link import (
    aggregate_link_frame,
    edge_link_series_frame,
    edge_link_totals_frame,
)
from pyvelo.frames._link_insights import (
    DEGRADATION_COLUMNS,
    STAGES,
    VIEW_KEY,
    InsightsContext,
    degradation_summary_rows,
    details_frame,
    flap_summary_rows,
    overview_frame,
    summary_frame,
)
from pyvelo.frames._link_insights_series import (
    BUCKET_ROW_LIMIT,
    MAX_LIMIT,
    SERIES_IN_FLIGHT,
    chosen_items,
    series_frame,
)
from pyvelo.frames._names import (
    Lazy,
    Names,
    load_applications,
    load_ids,
    load_segments,
    wanted,
)
from pyvelo.frames._qoe import QoeContext, qoe_frame
from pyvelo.frames._series import (
    denormalize_peer_path_series,
    denormalize_timeseries,
)
from pyvelo.frames._time import align_interval, utc_now
from pyvelo.frames.enums import EnterpriseFirewallType
from pyvelo.frames.frame import Frame
from pyvelo.frames.meta import AppliedFilter, Source, Vantage, source_params

if typing.TYPE_CHECKING:
    import uuid
    from collections.abc import Awaitable, Callable
    from datetime import timedelta

    from pyvelo.client.enums.monitoring import DegradationWith
    from pyvelo.client.filters.report import FilterReport
    from pyvelo.client.filters.spec import FilterSpec
    from pyvelo.client.paged import Collected
    from pyvelo.client.protocol import VcoClientProtocol
    from pyvelo.core import ApiInterval
    from pyvelo.core.base import ApiFilterTree
    from pyvelo.core.filters import Filter, Scalar, Sort
    from pyvelo.frames._buckets import Bucket
    from pyvelo.frames._link_insights import SummaryRows
    from pyvelo.frames.enums import FirewallType, FlowGroupBy, FlowMetric
    from pyvelo.frames.meta import Stage
    from pyvelo.resolvers.application import ApplicationResolver
    from pyvelo.resolvers.base import ResolverRegistry
    from pyvelo.resolvers.segment import SegmentResolver


def _insights_interval(interval: ApiInterval) -> LinkInsightsInterval:
    if interval.end is MISSING:
        raise ValueError("interval: link insights need an end; give interval.end")
    return LinkInsightsInterval(start=interval.start, end=interval.end)


type _RowsRead = Callable[
    [LinkInsightsInterval, int, Filter | None],
    Awaitable[tuple[SummaryRows, InsightsContext]],
]


def _stages(with_: list[DegradationWith] | None) -> list[Stage]:
    chosen = {str(w) for w in with_ or ()} or {"before"}
    return [stage for stage in STAGES if stage in chosen]


def _check_series_limit(limit: int) -> None:
    if not 1 <= limit <= MAX_LIMIT:
        msg = f"limit: {limit} is not 1 to {MAX_LIMIT}; give a limit in range"
        raise ValueError(msg)


def _takes_ids[W](filters: Filter | None, spec: FilterSpec[W]) -> bool:
    """Whether *filters* names an ID field; refuses an undeclared field first."""
    if filters is None:
        return False
    types = [spec.field(c.field).type for c in iter_conditions(filters)]
    return any(isinstance(type_, IdOf) for type_ in types)


def _applied_filter[T](
    report: FilterReport | None, collected: Collected[T] | None = None
) -> AppliedFilter | None:
    """The frame's record of *report*, with how far *collected* read."""
    if report is None:
        return None
    return AppliedFilter(
        sent=list(report.sent),
        local=list(report.local),
        sort_sent=list(report.sort_sent),
        sort_local=list(report.sort_local),
        widened=list(report.widened),
        scanned=None if collected is None else collected.scanned,
        matched=None if collected is None else collected.matched,
        truncated_reason=None if collected is None else collected.reason,
    )


class FrameReader:
    """Frames for one enterprise, read through *client*.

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
        """Frames read through *client*, for the enterprise *enterprise_id*.

        *enterprise_id* is sent as ``enterpriseId`` on each request that takes one,
        and left out when it is None.
        """
        self._client: VcoClientProtocol = client
        self._enterprise_id: int | None = enterprise_id
        self._ids_cache: Lazy[ResolverRegistry] = Lazy(
            lambda: load_ids(self._client, self._enterprise_id)
        )
        self._apps: Lazy[ApplicationResolver] = Lazy(
            lambda: load_applications(self._client, self._enterprise_id)
        )
        self._segments: Lazy[SegmentResolver] = Lazy(
            lambda: load_segments(self._client, self._enterprise_id)
        )

    @property
    def _enterprise_or_missing(self) -> int | MISSING:  # ty: ignore[invalid-type-form]
        return missing_if_none(self._enterprise_id)

    async def _ids(self) -> ResolverRegistry:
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
        sort: Sort | None = None,
        metrics: list[FlowMetric] | None = None,
        filters: Filter | None = None,
    ) -> Frame:
        """An edge's flow totals over *interval*, one row per group of *group_by*.

        *interval* without an end runs to now; it is widened to whole 5 minutes.
        *filters* tests the flows before the VCO totals them; *sort* ranks the groups
        by one metric, descending, ``total_bytes`` by default. The VCO's last "other"
        entry, which totals the groups past *limit*, goes to ``meta.others``. The
        measures are *metrics*, else every flow metric. With APP_LINK a row is a link,
        and the VCO takes no *limit* or *sort*; they are refused.
        """
        ctx = self._flow_context(
            "get_edge_flow_metrics",
            edge_id,
            interval,
            group_by=group_by,
            limit=limit,
            sort=sort,
            metrics=metrics,
            filters=filters,
        )
        read = await read_edge_flow_metrics(
            self._client,
            edge_id,
            ctx.interval,
            group_by,
            enterprise_id=self._enterprise_id,
            limit=limit,
            sort=sort,
            metrics=metrics,
            filters=filters,
        )
        ctx = dataclasses.replace(ctx, filters=_applied_filter(read.filter_report))
        names = await self._names(**FLOW_NAMES.get(group_by, {}))
        return edge_flow_totals_frame(
            read.result, group_by, metrics, ctx=ctx, names=names
        )

    async def get_edge_flow_series(  # noqa: PLR0913 (one argument per VCO request field)
        self,
        edge_id: int,
        interval: ApiInterval,
        group_by: FlowGroupBy,
        *,
        max_samples: int | None = None,
        limit: int | None = None,
        sort: Sort | None = None,
        metrics: list[FlowMetric] | None = None,
        filters: Filter | None = None,
    ) -> Frame:
        """An edge's flow series, one row per group of *group_by* and sample.

        *interval* without an end runs to now. It is widened to the grid of the
        VCO's flow data: 5 minutes, but whole UTC hours for samples of an hour or
        more or a start over 14 days ago, and whole UTC days for a start over 90
        days ago. There are at most *max_samples* (default 1024) samples, each whole
        units of that grid; the start may move earlier to fit. *filters* and *sort*
        work as in ``get_edge_flow_metrics``. The VCO keeps its top 10 groups, and
        ignores *limit*, unless *filters* names the groups with ``==`` or ``in`` on
        the grouping field; *limit* without that is refused. The VCO ignores
        *metrics* for destinations; that is refused. A group's empty last sample,
        which the VCO leaves out, comes back as nulls. The VCO's last "other" entry
        is dropped.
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
            filters=filters,
        )
        read, sent, steps = await read_edge_flow_series(
            self._client,
            edge_id,
            ctx.interval,
            group_by,
            enterprise_id=self._enterprise_id,
            max_samples=max_samples,
            limit=limit,
            sort=sort,
            metrics=metrics,
            filters=filters,
        )
        ctx = dataclasses.replace(
            ctx, interval=sent, filters=_applied_filter(read.filter_report)
        )
        names = await self._names(**FLOW_NAMES.get(group_by, {}))
        return edge_flow_series_frame(
            read.result, group_by, metrics, ctx=ctx, names=names, expected_steps=steps
        )

    # -----------------------------------------------------------------------
    # Group 2: Enterprise Flow
    # -----------------------------------------------------------------------

    async def get_enterprise_flow_metrics(  # noqa: PLR0913 (one argument per VCO request field)
        self,
        interval: ApiInterval,
        view_by: BasicMetricViewBy,
        *,
        filters: Filter | None = None,
        limit: int | None = None,
        sort: Sort | None = None,
        metrics: list[DestMetric] | None = None,
        exclude_edge_hubs: bool | None = None,
    ) -> Frame:
        """The enterprise's flow totals over *interval*, one row per group of *view_by*.

        *interval* without an end runs to now; it is widened to whole 5 minutes.
        Rows by edge or link carry ``edge_id``, resolved from the VCO's logical or
        link ID; other rows are enterprise-wide. *filters* and *sort* work as in
        ``get_edge_flow_metrics``. The measures are *metrics*, else every flow metric.
        *exclude_edge_hubs* leaves hub edges out.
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
        read = await read_enterprise_flow_metrics(
            self._client,
            aligned,
            view_by,
            enterprise_id=self._enterprise_id,
            filters=filters,
            ids=await self._ids()
            if _takes_ids(filters, GetEnterpriseFlowMetrics.filterable)
            else None,
            limit=limit,
            sort=sort,
            metrics=metrics,
            exclude_edge_hubs=exclude_edge_hubs,
        )
        ctx = dataclasses.replace(ctx, filters=_applied_filter(read.filter_report))
        names = await self._names(**ENTERPRISE_NAMES.get(view_by, {}))
        return enterprise_flow_frame(
            read.result, view_by, metrics, ctx=ctx, names=names
        )

    # -----------------------------------------------------------------------
    # Group 3: Edge Link (keep separate)
    # -----------------------------------------------------------------------

    async def get_edge_link_metrics(
        self,
        edge_id: int,
        interval: ApiInterval,
        *,
        metrics: list[LinkMetric] | None = None,
        links: list[int] | None = None,
    ) -> Frame:
        """An edge's link totals over *interval*, one row per WAN link."""
        request = GetEdgeLinkMetrics(
            edge_id=edge_id,
            interval=interval,
            enterprise_id=self._enterprise_or_missing,
            metrics=metrics or MISSING,
            links=links or MISSING,
        )
        result = await self._client.get_edge_link_metrics(request)
        ctx = self._edge_context(
            "get_edge_link_metrics",
            edge_id,
            interval,
            metrics=metrics,
            links=links,
        )
        return edge_link_totals_frame(
            result, metrics, ctx=ctx, names=await self._names(ids=bool(result))
        )

    async def get_edge_link_series(
        self,
        edge_id: int,
        interval: ApiInterval,
        *,
        metrics: list[LinkMetric] | None = None,
        links: list[int] | None = None,
    ) -> Frame:
        """An edge's link series over *interval*, one row per WAN link and sample."""
        request = GetEdgeLinkSeries(
            edge_id=edge_id,
            interval=interval,
            enterprise_id=self._enterprise_or_missing,
            metrics=metrics or MISSING,
            links=links or MISSING,
        )
        result = await self._client.get_edge_link_series(request)
        ctx = self._edge_context(
            "get_edge_link_series",
            edge_id,
            interval,
            metrics=metrics,
            links=links,
        )
        return edge_link_series_frame(
            result, metrics, ctx=ctx, names=await self._names(ids=bool(result))
        )

    def _edge_context(
        self, method: str, edge_id: int, interval: ApiInterval, **params: object
    ) -> EdgeReadContext:
        return EdgeReadContext(
            enterprise_id=self._enterprise_id,
            edge_id=edge_id,
            interval=interval,
            source=Source(
                method=method,
                params=source_params(edge_id=edge_id, interval=interval, **params),
            ),
        )

    # -----------------------------------------------------------------------
    # Group 4: Aggregate Link
    # -----------------------------------------------------------------------

    async def get_aggregate_link_metrics(
        self,
        interval: ApiInterval,
        *,
        metrics: list[AggregateEdgeLinkMetric] | None = None,
    ) -> Frame:
        """The enterprise's link metrics over *interval*, one row per link.

        Each row carries the link's identity and listed states beside its metrics. A
        link that belongs to another enterprise, or whose two link IDs differ,
        raises ``VcoOperationError``.
        """
        request = GetAggregateEdgeLinkMetrics(
            enterprises=(
                [self._enterprise_id] if self._enterprise_id is not None else MISSING
            ),
            interval=interval,
            metrics=metrics or MISSING,
        )
        items = await self._client.get_aggregate_edge_link_metrics(request)
        return aggregate_link_frame(
            items,
            metrics,
            enterprise_id=self._enterprise_id,
            interval=interval,
            source=Source(
                method="get_aggregate_link_metrics",
                params=source_params(interval=interval, metrics=metrics),
            ),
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
    ) -> Frame:
        """An edge's interface counters over *interval*, one row per interface."""
        request = GetEdgeNetworkInterfaceMetrics(
            edge_id=edge_id,
            interval=interval,
            enterprise_id=self._enterprise_or_missing,
            metrics=metrics or MISSING,
        )
        result = await self._client.get_edge_network_interface_metrics(request)
        ctx = self._edge_context(
            "get_edge_interface_metrics", edge_id, interval, metrics=metrics
        )
        return interface_totals_frame(
            result, metrics, ctx=ctx, names=await self._names(ids=bool(result))
        )

    async def get_edge_interface_series(
        self,
        edge_id: int,
        interval: ApiInterval,
        *,
        metrics: list[NetworkInterfaceMetric] | None = None,
        max_samples: int | None = None,
    ) -> Frame:
        """An edge's interface counter series, one row per interface and sample."""
        request = GetEdgeNetworkInterfaceSeries(
            edge_id=edge_id,
            interval=interval,
            enterprise_id=self._enterprise_or_missing,
            metrics=metrics or MISSING,
            max_samples=missing_if_none(max_samples),
        )
        result = await self._client.get_edge_network_interface_series(request)
        ctx = self._edge_context(
            "get_edge_interface_series",
            edge_id,
            interval,
            metrics=metrics,
            max_samples=max_samples,
        )
        return interface_series_frame(
            result, metrics, ctx=ctx, names=await self._names(ids=bool(result))
        )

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
    ) -> Frame:
        """The SD-WAN paths from an edge to the peer *peer_logical_id*, a row each.

        Each row has the path's status, its source and destination links, and a column
        per metric of *metrics* (every ``SdwanPeerPathMetric`` when it is None).
        """
        request = GetEdgeSdwanPeerPathMetrics(
            edge_id=edge_id,
            interval=interval,
            enterprise_id=self._enterprise_or_missing,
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
        return Frame(columns=columns, rows=rows)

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
    ) -> Frame:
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
            enterprise_id=self._enterprise_or_missing,
            peer_logical_id=peer_logical_id,
            paths=paths,
            metrics=metrics or list(SdwanPeerPathMetric),
            view_by=view_by or PathSeriesViewBy.PATH,
            max_samples=missing_if_none(max_samples),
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
    ) -> Frame:
        """The tunnel series of the non-SD-WAN destination *nsd_logical_id*.

        With *edge_id*, only that edge's tunnels. The ``tunnel`` column is the
        tunnel's public IP; a tunnel with no series gives no rows.
        """
        metric_list = metrics or MISSING
        enterprise_id = self._enterprise_or_missing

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

    async def get_edge_firewall_metrics(  # noqa: PLR0913 (one argument per VCO request field)
        self,
        edge_id: int,
        interval: ApiInterval,
        type_: FirewallType,
        view_by: str,
        *,
        filters: Filter | None = None,
        limit: int | None = None,
        sort: Sort | None = None,
    ) -> Frame:
        """An edge's firewall statistics of *type*, grouped by *view_by*.

        *view_by* is a value of the VCO method that *type* picks. The VCO ranks by
        *sort* (``[S.<rank>.desc()]``, threats count unless told) and keeps its top
        rows, after filtering on URL category, the only type that takes *filters*;
        the frame reports both.
        """
        refuse_unsent(type_, filters=filters)
        source = Source(
            method="get_edge_firewall_metrics",
            params=source_params(
                edge_id=edge_id,
                interval=interval,
                type_=type_,
                view_by=view_by,
                filters=filters,
                limit=limit,
                sort=sort,
            ),
        )
        ranked = edge_ranked(
            type_,
            edge_id,
            interval,
            view_by,
            enterprise_id=self._enterprise_id,
            limit=limit,
        )
        return await self._ranked_firewall(ranked, interval, source, filters, sort)

    async def _ranked_firewall(
        self,
        ranked: RankedRead,
        interval: ApiInterval,
        source: Source,
        filters: Filter | None,
        sort: Sort | None,
    ) -> Frame:
        ids = (
            await self._ids()
            if _takes_ids(filters, ranked.request.filterable)
            else None
        )
        sent_at = utc_now()
        read = await ranked.read(self._client, filters=filters, ids=ids, sort=sort)
        applied = _applied_filter(read.filter_report)
        meta = totals(self._enterprise_id, interval, sent_at, source, applied)
        return ranked.frame(read.result, meta)

    async def get_edge_firewall_series(
        self,
        edge_id: int,
        interval: ApiInterval,
        max_samples: int,
    ) -> Frame:
        """An edge's IDPS series over *interval*, by threat impact."""
        source = Source(
            method="get_edge_firewall_series",
            params=source_params(
                edge_id=edge_id, interval=interval, max_samples=max_samples
            ),
        )
        return await edge_idps_series_frame(
            self._client,
            edge_id,
            interval,
            max_samples,
            enterprise_id=self._enterprise_id,
            source=source,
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
        filters: Filter | None = None,
        limit: int | None = None,
        sort: Sort | None = None,
        edge_logical_ids: list[str] | None = None,
        with_: list[str] | None = None,
    ) -> Frame:
        """The enterprise's firewall statistics of *type* over *interval*.

        *view_by* groups the rows, with the VCO method's own default when it is None;
        edge count and edge summary take none. Every type but edge count ranks by
        *sort* (``[S.<rank>.desc()]``) and the VCO keeps its top rows: threats count
        unless told, total threats count for edge summary. IDPS and URL category
        take *filters* (an edge is ``F.edge_id``); the other types take
        *edge_logical_ids* to limit their rows to those edges. *with_* adds a column
        per value (``edgeLogicalId`` gives ``edge_logical_id``).
        """
        refuse_unsent(
            type_,
            edge_logical_ids=edge_logical_ids,
            filters=filters,
            with_=with_,
            sort=sort,
            view_by=view_by,
            limit=limit,
        )
        source = Source(
            method="get_enterprise_firewall_metrics",
            params=source_params(
                interval=interval,
                type_=type_,
                view_by=view_by,
                filters=filters,
                limit=limit,
                sort=sort,
                edge_logical_ids=edge_logical_ids,
                with_=with_,
            ),
        )
        if type_ is EnterpriseFirewallType.EDGE_COUNT:
            return await edge_count_frame(
                self._client,
                interval,
                enterprise_id=self._enterprise_id,
                source=source,
            )
        ranked = enterprise_ranked(
            type_,
            interval,
            view_by,
            enterprise_id=self._enterprise_id,
            limit=limit,
            with_=with_,
            edge_logical_ids=edge_logical_ids,
        )
        return await self._ranked_firewall(ranked, interval, source, filters, sort)

    # -----------------------------------------------------------------------
    # Group 10: Edge Health (3 → 2)
    # -----------------------------------------------------------------------

    async def _edge_health_context(
        self,
        method: str,
        edge_id: int,
        interval: ApiInterval,
        *,
        ids: bool = True,
        **params: object,
    ) -> HealthContext:
        names = await self._names(ids=ids)
        return HealthContext(
            entity="edge",
            identity=EDGE_IDENTITY,
            cells=edge_cells(self._enterprise_id, edge_id, names),
            enterprise_id=self._enterprise_id,
            interval=interval,
            source=Source(
                method=method,
                params=source_params(edge_id=edge_id, interval=interval, **params),
            ),
            warnings=names.warnings,
        )

    async def get_edge_health_metrics(
        self,
        edge_id: int,
        interval: ApiInterval,
        *,
        metrics: list[StatusMetric] | None = None,
    ) -> Frame:
        """An edge's min, max and mean per health metric over *interval*, one row."""
        requested = metrics or list(StatusMetric)
        request = GetEdgeStatusMetrics(
            edge_id=edge_id,
            interval=interval,
            enterprise_id=self._enterprise_or_missing,
            metrics=requested,
        )
        result = await self._client.get_edge_status_metrics(request)
        ctx = await self._edge_health_context(
            "get_edge_health_metrics", edge_id, interval, metrics=metrics
        )
        return health_totals_frame(result, requested, ctx)

    async def get_edge_health_series(
        self,
        edge_id: int,
        interval: ApiInterval,
        *,
        metrics: list[StatusMetric] | None = None,
    ) -> Frame:
        """An edge's health samples over *interval*, one row per stored sample."""
        requested = metrics or list(StatusMetric)
        request = GetEdgeStatusSeries(
            edge_id=edge_id,
            interval=interval,
            enterprise_id=self._enterprise_or_missing,
            metrics=requested,
        )
        result = await self._client.get_edge_status_series(request)
        ctx = await self._edge_health_context(
            "get_edge_health_series",
            edge_id,
            interval,
            ids=bool(value_or(result.series, [])),
            metrics=metrics,
        )
        return health_series_frame(value_or(result.series, []), requested, ctx)

    # -----------------------------------------------------------------------
    # Group 11: Gateway Health
    # -----------------------------------------------------------------------

    @staticmethod
    def _gateway_health_context(
        method: str, gateway_id: int, interval: ApiInterval, **params: object
    ) -> HealthContext:
        return HealthContext(
            entity="gateway",
            identity=GATEWAY_IDENTITY,
            cells={"gateway_id": gateway_id},
            enterprise_id=None,
            interval=interval,
            source=Source(
                method=method,
                params=source_params(
                    gateway_id=gateway_id, interval=interval, **params
                ),
            ),
        )

    async def get_gateway_health_metrics(
        self,
        gateway_id: int,
        interval: ApiInterval,
        *,
        metrics: list[GatewayStatusMetric] | None = None,
    ) -> Frame:
        """A gateway's min, max and mean per health metric over *interval*, one row."""
        requested = metrics or list(GatewayStatusMetric)
        request = GetGatewayStatusMetrics(
            gateway_id=gateway_id,
            interval=interval,
            metrics=requested,
        )
        result = await self._client.get_gateway_status_metrics(request)
        ctx = self._gateway_health_context(
            "get_gateway_health_metrics", gateway_id, interval, metrics=metrics
        )
        return health_totals_frame(result, requested, ctx)

    async def get_gateway_health_series(
        self,
        gateway_id: int,
        interval: ApiInterval,
        *,
        metrics: list[GatewayStatusMetric] | None = None,
    ) -> Frame:
        """A gateway's health samples over *interval*, one row per stored sample."""
        requested = metrics or list(GatewayStatusMetric)
        request = GetGatewayStatusSeries(
            gateway_id=gateway_id,
            interval=interval,
            metrics=requested,
        )
        result = await self._client.get_gateway_status_series(request)
        ctx = self._gateway_health_context(
            "get_gateway_health_series", gateway_id, interval, metrics=metrics
        )
        return health_series_frame(value_or(result.series, []), requested, ctx)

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
    ) -> Frame:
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
            enterprise_id=self._enterprise_or_missing,
            max_samples=missing_if_none(max_samples),
            links=links or MISSING,
            minutes_per_sample=(missing_if_none(minutes_per_sample)),
            individual_scores=(missing_if_none(individual_scores)),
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
    ) -> Frame:
        """The enterprise's NNI counters over *interval*, one row per gateway NNI."""
        request = GetEnterpriseNniMetrics(
            enterprise_id=self._enterprise_or_missing,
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
    ) -> Frame:
        """The enterprise's NNI series, one row per gateway NNI and sample.

        *sort* orders the NNIs and *nnis* limits the series to those NNIs.
        """
        request = GetEnterpriseNniSeries(
            enterprise_id=self._enterprise_or_missing,
            interval=interval,
            metrics=metrics or MISSING,
            limit=missing_if_none(limit),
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
            return Frame(columns=list(all_cols), rows=rows)
        return Frame(columns=["gateway_name", "nni_id"], rows=[])

    # -----------------------------------------------------------------------
    # Group 14: Event Collection
    # -----------------------------------------------------------------------

    async def collect_events(
        self,
        interval: ApiInterval,
        *,
        filters: Filter | None = None,
        sort: Sort | None = None,
        max_items: int = 10_000,
    ) -> Frame:
        """The enterprise's events over *interval*, newest first, up to *max_items*.

        What the VCO cannot filter or sort pyvelo does here, within the read's scan
        budget. A read cut by *max_items* or the scan budget adds a warning.
        """
        source = Source(
            method="collect_events",
            params=source_params(
                interval=interval, filters=filters, sort=sort, max_items=max_items
            ),
        )
        request = GetEnterpriseEvents(
            enterprise_id=self._enterprise_or_missing,
            interval=interval,
        )
        paged = self._client.get_enterprise_events(request, filters=filters, sort=sort)
        collected = await paged.collect(max_items)
        return events_frame(
            collected.items,
            enterprise_id=self._enterprise_id,
            interval=interval,
            source=source,
            warnings=cut_warnings(collected, max_items),
            filters=_applied_filter(paged.filter_report, collected),
        )

    # -----------------------------------------------------------------------
    # Group 15: Edge Collection
    # -----------------------------------------------------------------------

    async def collect_edges(
        self,
        *,
        filters: Filter | None = None,
        sort: Sort | None = None,
        max_items: int = 10_000,
    ) -> Frame:
        """One row per edge; one VCO call per page of edges.

        Never-activated edges are skipped unless *filters* names ``edge_state``.
        What the VCO cannot filter or sort pyvelo does here, within the read's scan
        budget; a sort pyvelo applies raises ``VcoScanBudgetError`` on a budget stop.
        """
        source = Source(
            method="collect_edges",
            params=source_params(filters=filters, sort=sort, max_items=max_items),
        )
        request = GetEnterpriseEdges(
            enterprise_id=self._enterprise_or_missing,
            with_=[GetEdgesWith.SITE],
            fields_needed=EDGE_FIELDS,
        )
        as_of = snapshot_time()
        paged = self._client.get_enterprise_edges(request, filters=filters, sort=sort)
        collected = await paged.collect(max_items)
        return edges_frame(
            collected.items,
            reader_enterprise_id=self._enterprise_id,
            as_of=as_of,
            source=source,
            warnings=cut_warnings(collected, max_items),
            filters=_applied_filter(paged.filter_report, collected),
        )

    async def collect_links(
        self,
        *,
        filters: Filter | None = None,
        sort: Sort | None = None,
        max_items: int = 10_000,
    ) -> Frame:
        """One row per WAN link of the edges the filters select; one VCO call per page.

        The filters and sorts are those of ``collect_edges``, plus the link fields.
        """
        source = Source(
            method="collect_links",
            params=source_params(filters=filters, sort=sort, max_items=max_items),
        )
        request = GetEnterpriseEdges(
            enterprise_id=self._enterprise_or_missing,
            with_=[GetEdgesWith.LINKS],
            fields_needed=LINK_EDGE_FIELDS,
        )
        as_of = snapshot_time()
        links = self._client.get_enterprise_edge_links(
            request, filters=filters, sort=sort
        )
        read = await collect_link_rows(links, self._enterprise_id, max_items=max_items)
        return links_frame(
            read.rows,
            reader_enterprise_id=self._enterprise_id,
            as_of=as_of,
            source=source,
            warnings=read.warnings,
            filters=_applied_filter(links.filter_report, read.collected),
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
    ) -> Frame:
        """The enterprise's configuration profiles, one row each.

        With *with_edge_count*, the VCO counts each profile's edges into
        ``edge_count``. *max_items* cuts the rows after they are read.
        """
        with_: list[GetEnterpriseConfigurationsWith] = []
        if with_edge_count:
            with_.append(GetEnterpriseConfigurationsWith.EDGE_COUNT)

        request = GetEnterpriseConfigurations(
            enterprise_id=self._enterprise_or_missing,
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
        return Frame(columns=self._CONFIGURATION_COLUMNS, rows=rows)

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
        return ctx, ids

    async def get_link_insights_overview(
        self, interval: ApiInterval, *, filters: Filter | None = None
    ) -> Frame:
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
            enterprise_id=self._enterprise_or_missing,
            interval=window,
        )
        spec = GetLinkInsightsOverview.filterable
        ctx, lookup = await self._insights(window, source, filters, spec, resolve=False)
        read = await self._client.get_link_insights_overview(
            request, filters=filters, ids=lookup
        )
        ctx = dataclasses.replace(ctx, filters=_applied_filter(read.filter_report))
        return overview_frame(read.result, ctx)

    async def _degradation_rows(  # noqa: PLR0913 (the summary request)
        self,
        window: LinkInsightsInterval,
        view_by: DegradationViewBy,
        *,
        limit: int | None,
        with_: list[DegradationWith] | None,
        filters: Filter | None,
        source: Source,
    ) -> tuple[SummaryRows, InsightsContext]:
        request = GetLinkDegradationSummary(
            enterprise_id=self._enterprise_or_missing,
            interval=window,
            view_by=view_by,
            limit=MISSING if limit is None else limit,
            with_=with_ or MISSING,
        )
        ctx, lookup = await self._insights(
            window,
            source,
            filters,
            GetLinkDegradationSummary.filterable,
            resolve=view_by is not DegradationViewBy.ISP,
        )
        read = await self._client.get_link_degradation_summary(
            request, filters=filters, ids=lookup
        )
        ctx = dataclasses.replace(ctx, filters=_applied_filter(read.filter_report))
        rows = degradation_summary_rows(read.result, view_by, _stages(with_), ctx)
        return rows, ctx

    async def _flap_rows(
        self,
        window: LinkInsightsInterval,
        view_by: DegradationViewBy,
        *,
        limit: int | None,
        filters: Filter | None,
        source: Source,
    ) -> tuple[SummaryRows, InsightsContext]:
        request = GetLinkFlapSummary(
            enterprise_id=self._enterprise_or_missing,
            interval=window,
            view_by=view_by,
            limit=MISSING if limit is None else limit,
        )
        ctx, lookup = await self._insights(
            window,
            source,
            filters,
            GetLinkFlapSummary.filterable,
            resolve=view_by is not DegradationViewBy.ISP,
        )
        read = await self._client.get_link_flap_summary(
            request, filters=filters, ids=lookup
        )
        ctx = dataclasses.replace(ctx, filters=_applied_filter(read.filter_report))
        return flap_summary_rows(read.result, view_by, ctx), ctx

    async def get_link_degradation_summary(
        self,
        interval: ApiInterval,
        view_by: DegradationViewBy,
        *,
        limit: int | None = None,
        with_: list[DegradationWith] | None = None,
        filters: Filter | None = None,
    ) -> Frame:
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
        rows, ctx = await self._degradation_rows(
            window, view_by, limit=limit, with_=with_, filters=filters, source=source
        )
        return summary_frame(rows, view_by, ctx)

    async def get_link_flap_summary(
        self,
        interval: ApiInterval,
        view_by: DegradationViewBy,
        *,
        limit: int | None = None,
        filters: Filter | None = None,
    ) -> Frame:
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
        rows, ctx = await self._flap_rows(
            window, view_by, limit=limit, filters=filters, source=source
        )
        return summary_frame(rows, view_by, ctx)

    async def _series(  # noqa: PLR0913 (the request, the reader and the grid)
        self,
        interval: ApiInterval,
        view_by: DegradationViewBy,
        read: _RowsRead,
        *,
        bucket: timedelta,
        limit: int,
        tz: str,
        filters: Filter | None,
        zero_columns: frozenset[str],
    ) -> Frame:
        _check_series_limit(limit)
        grid = bucket_grid(interval, bucket, tz)
        whole = LinkInsightsInterval(start=grid.start, end=grid.end)
        ranking, ctx = await read(whole, limit, filters)
        chosen = chosen_items(ranking, view_by)
        keys = chosen.keys
        found: list[tuple[Bucket, SummaryRows]] = []
        if keys:
            values: list[Scalar] = [*keys]
            condition = FieldRef(VIEW_KEY[view_by]).in_(values)
            narrowed = condition if filters is None else filters & condition
            gate = asyncio.Semaphore(SERIES_IN_FLIGHT)

            async def one(span: Bucket) -> tuple[Bucket, SummaryRows]:
                async with gate:
                    window = LinkInsightsInterval(start=span.start, end=span.end)
                    rows, _ = await read(window, BUCKET_ROW_LIMIT, narrowed)
                return span, rows

            try:
                async with asyncio.TaskGroup() as group:
                    tasks = [group.create_task(one(span)) for span in grid.buckets]
            except ExceptionGroup as failed:
                raise failed.exceptions[0]  # noqa: B904 (the group stays as context)
            found = [task.result() for task in tasks]
        return series_frame(
            ranking,
            found,
            view_by,
            chosen=chosen,
            zero_columns=zero_columns,
            grid=grid,
            ctx=ctx,
        )

    async def get_link_degradation_series(  # noqa: PLR0913 (the series request)
        self,
        interval: ApiInterval,
        view_by: DegradationViewBy,
        *,
        bucket: timedelta,
        limit: int = 10,
        with_: list[DegradationWith] | None = None,
        filters: Filter | None = None,
        tz: str = "UTC",
    ) -> Frame:
        """Degradation per *bucket* of the interval's top *limit* items by *view_by*.

        One ranking call over the interval, widened and cut to whole hours, picks
        the items; one call per bucket, filtered to them, fills the rows. Buckets
        are whole days or hours dividing 24 in *tz*, at most 200. A missing item
        gets zero minutes and null counts, which are not summable over time.
        Others go to ``meta.others``. *filters* names items or a traffic type,
        never a measure. *limit* counts the VCO's rows. On the day the clocks go back,
        one bucket is an hour longer (``bucket_end``). Any failed call fails the
        whole read.
        """
        view_by = DegradationViewBy(view_by)
        source = Source(
            method="get_link_degradation_series",
            params=source_params(
                interval=interval,
                view_by=view_by,
                bucket=bucket,
                limit=limit,
                with_=with_,
                filters=filters,
                tz=tz,
            ),
        )

        async def read(
            window: LinkInsightsInterval,
            row_limit: int,
            sent: Filter | None,
        ) -> tuple[SummaryRows, InsightsContext]:
            return await self._degradation_rows(
                window,
                view_by,
                limit=row_limit,
                with_=with_,
                filters=sent,
                source=source,
            )

        zero = frozenset(
            c.name for stage in _stages(with_) for c in DEGRADATION_COLUMNS[stage]
        )
        return await self._series(
            interval,
            view_by,
            read,
            bucket=bucket,
            limit=limit,
            tz=tz,
            filters=filters,
            zero_columns=zero,
        )

    async def get_link_flap_series(  # noqa: PLR0913 (the series request)
        self,
        interval: ApiInterval,
        view_by: DegradationViewBy,
        *,
        bucket: timedelta,
        limit: int = 10,
        filters: Filter | None = None,
        tz: str = "UTC",
    ) -> Frame:
        """Link flaps per *bucket* of the interval's top *limit* items by *view_by*.

        One ranking call over the interval, widened and cut to whole hours, picks
        the items; one call per bucket, filtered to them, fills the rows. Buckets
        are whole days or hours dividing 24 in *tz*, at most 200. A missing item
        gets zero flaps and null counts, which are not summable over time. Others
        go to ``meta.others``. *filters* names items only. *limit* counts the
        VCO's rows. On the day the clocks go back, one bucket is an hour longer
        (``bucket_end``). Any failed call fails the whole read.
        """
        view_by = DegradationViewBy(view_by)
        source = Source(
            method="get_link_flap_series",
            params=source_params(
                interval=interval,
                view_by=view_by,
                bucket=bucket,
                limit=limit,
                filters=filters,
                tz=tz,
            ),
        )

        async def read(
            window: LinkInsightsInterval,
            row_limit: int,
            sent: Filter | None,
        ) -> tuple[SummaryRows, InsightsContext]:
            return await self._flap_rows(
                window, view_by, limit=row_limit, filters=sent, source=source
            )

        return await self._series(
            interval,
            view_by,
            read,
            bucket=bucket,
            limit=limit,
            tz=tz,
            filters=filters,
            zero_columns=frozenset({"total_flaps"}),
        )

    async def collect_link_degradation_details(
        self,
        interval: ApiInterval,
        *,
        filters: Filter | None = None,
        sort: Sort | None = None,
        quick_search: str | None = None,
        max_items: int = 10_000,
    ) -> Frame:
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
            enterprise_id=self._enterprise_or_missing,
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
        ctx = dataclasses.replace(
            ctx, filters=_applied_filter(paged.filter_report, collected)
        )
        return details_frame(
            collected.items, ctx, warnings=cut_warnings(collected, max_items)
        )
