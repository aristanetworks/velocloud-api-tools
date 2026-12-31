"""``FrameReader``: the VCO's monitoring and metrics methods, each as a ``Frame``.

Where the VCO has one method per grouping or statistic, one call here takes
the choice as a parameter (``FlowGroupBy``, ``FirewallType``,
``EnterpriseFirewallType``). A ``_metrics`` call totals the interval; a
``_series`` call, and ``get_nsd_tunnel_metrics``, give a row per sample, stamped
in ``ts``.
"""

from __future__ import annotations

# ruff: noqa: TC001, TC003  # get_type_hints on the reads resolves every annotation name
import dataclasses
import inspect
import typing
from collections.abc import Awaitable, Callable, Mapping, Sequence
from datetime import timedelta
from enum import StrEnum
from typing import Any, ClassVar, Final

from anyio import Semaphore, amap, gather
from pydantic import MISSING

from pyvelo._concurrency import unwrap_task_errors
from pyvelo.client.endpoints import refuse_other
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
from pyvelo.client.enums.monitoring import DegradationViewBy, DegradationWith
from pyvelo.client.enums.profiles import GetEnterpriseConfigurationsWith
from pyvelo.client.exceptions import NotForOneEnterpriseError
from pyvelo.client.filters.report import report_or_none
from pyvelo.client.filters.spec import FilterSpec, IdOf
from pyvelo.client.groups.metrics import MetricsGroup
from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.client.schemas.enterprise import GetEnterpriseEdges
from pyvelo.client.schemas.event import EventTypeInput, event_type_set
from pyvelo.client.schemas.firewall_log import GetFirewallLogs
from pyvelo.client.schemas.link_quality import GetLinkQualityEvents
from pyvelo.client.schemas.metrics import (
    AggregateEdgeLinkMetricsItem,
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
    NsdEdgeTunnelStatsResultItem,
    NsdTunnelStatsResultItem,
)
from pyvelo.client.schemas.monitoring import (
    GetEnterpriseNniMetrics,
    GetEnterpriseNniSeries,
    GetLinkDegradationDetails,
    GetLinkDegradationSummary,
    GetLinkFlapSummary,
    GetLinkInsightsOverview,
    LinkInsightsInterval,
)
from pyvelo.client.schemas.profiles import GetEnterpriseConfigurations
from pyvelo.core import ApiInterval, utc_now, value_or
from pyvelo.core.base import missing_if_none
from pyvelo.core.envelopes import ApiFilterTree
from pyvelo.core.filters import FieldRef, Filter, Scalar, Sort, iter_conditions
from pyvelo.core.identity import ProfileIdentity
from pyvelo.frames._buckets import SERIES_IN_FLIGHT, Bucket, BucketGrid, bucket_grid
from pyvelo.frames._collect import applied_filter, collected_filter, cut_warnings
from pyvelo.frames._edge import EdgeReadContext, edge_cells
from pyvelo.frames._events import event_read_filter, event_read_warnings, events_frame
from pyvelo.frames._firewall import (
    RankedRead,
    edge_count_frame,
    edge_idps_series_frame,
    edge_ranked,
    enterprise_ranked,
    refuse_unsent,
    totals,
)
from pyvelo.frames._firewall_log import (
    OLDEST_KEPT,
    firewall_log_frame,
    reply_form,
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
    EDGE_HEALTH,
    GATEWAY_HEALTH,
    HealthContext,
    health_series_frame,
    health_totals_frame,
)
from pyvelo.frames._interface import interface_series_frame, interface_totals_frame
from pyvelo.frames._inventory import (
    EDGE_FIELDS,
    LINK_EDGE_FIELDS,
    collect_link_rows,
    edges_frame,
    links_frame,
    read_edge_profiles,
    snapshot_time,
)
from pyvelo.frames._link import (
    aggregate_link_frame,
    aggregate_link_series_frame,
    edge_link_series_frame,
    edge_link_totals_frame,
)
from pyvelo.frames._link_insights import (
    DEGRADATION_COLUMNS,
    STAGES,
    VIEWS,
    InsightsContext,
    SummaryRows,
    degradation_summary_rows,
    details_frame,
    flap_summary_rows,
    overview_frame,
    resolves_ids,
    summary_frame,
)
from pyvelo.frames._link_insights_series import (
    BUCKET_ROW_LIMIT,
    MAX_LIMIT,
    chosen_items,
    series_frame,
)
from pyvelo.frames._names import (
    Lazy,
    NameLookup,
    Names,
    load_applications,
    load_ids,
    load_segments,
    wanted,
)
from pyvelo.frames._nni import nni_series_frame, nni_totals_frame
from pyvelo.frames._nsd import nsd_metrics, nsd_series_frame
from pyvelo.frames._path import (
    path_series_frame,
    path_totals_frame,
    refuse_too_many_path_samples,
)
from pyvelo.frames._qoe import QoeContext, qoe_frame
from pyvelo.frames._time import align_interval, five_minute_grid
from pyvelo.frames.declarations import (
    AGGREGATE_LINK_METRICS,
    AGGREGATE_LINK_SERIES,
    COLLECT_EDGES,
    COLLECT_EVENTS,
    COLLECT_FIREWALL_LOGS,
    COLLECT_LINK_DEGRADATION_DETAILS,
    COLLECT_LINKS,
    EDGE_FIREWALL_METRICS,
    EDGE_FIREWALL_SERIES,
    EDGE_FLOW_METRICS,
    EDGE_FLOW_SERIES,
    EDGE_HEALTH_METRICS,
    EDGE_HEALTH_SERIES,
    EDGE_INTERFACE_METRICS,
    EDGE_INTERFACE_SERIES,
    EDGE_LINK_METRICS,
    EDGE_LINK_SERIES,
    EDGE_PATH_METRICS,
    EDGE_PATH_SERIES,
    EDGE_QOE_SERIES,
    ENTERPRISE_FIREWALL_METRICS,
    ENTERPRISE_FLOW_METRICS,
    GATEWAY_HEALTH_METRICS,
    GATEWAY_HEALTH_SERIES,
    LINK_DEGRADATION_SERIES,
    LINK_DEGRADATION_SUMMARY,
    LINK_FLAP_SERIES,
    LINK_FLAP_SUMMARY,
    LINK_INSIGHTS_OVERVIEW,
    NNI_METRICS,
    NNI_SERIES,
    NSD_TUNNEL_METRICS,
    AnyReadDecl,
    declaration_of,
    declared,
)
from pyvelo.frames.enums import (
    EnterpriseFirewallType,
    FirewallType,
    FlowGroupBy,
    FlowMetric,
)
from pyvelo.frames.frame import Frame
from pyvelo.frames.id_columns import GATEWAY_ID
from pyvelo.frames.meta import (
    Source,
    Stage,
    Vantage,
    source_params,
)
from pyvelo.frames.refs import (
    EdgeLogicalIdRef,
    EdgeRef,
    GatewayRef,
    LinkRef,
    NniRef,
    NsdRef,
    PathRef,
    PeerRef,
)
from pyvelo.resolvers.application import ApplicationResolver
from pyvelo.resolvers.base import ResolverRegistry
from pyvelo.resolvers.segment import SegmentResolver


def _source(method: str, **params: object) -> Source:
    return Source(method=method, params=source_params(**params))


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


async def _read_buckets[T](
    grid: BucketGrid, read: Callable[[Bucket], Awaitable[T]]
) -> list[tuple[Bucket, T]]:
    """Each bucket of *grid* with what *read* returned for it, in bucket order."""
    gate = Semaphore(SERIES_IN_FLIGHT)

    async def one(span: Bucket) -> tuple[Bucket, T]:
        async with gate:
            return span, await read(span)

    return await unwrap_task_errors(amap(one, grid.buckets))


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
        and left out when it is None. A client that ``for_enterprise`` gave brings its
        own enterprise, and another *enterprise_id* is refused.
        """
        if enterprise_id is None:
            enterprise_id = client.own_enterprise
        else:
            refuse_other(client.own_enterprise, enterprise_id)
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

    async def _names(self, *lookups: NameLookup, when: bool = True) -> Names:
        chosen = frozenset(lookups) if when else frozenset[NameLookup]()
        loaded_ids, loaded_apps, loaded_segments = await unwrap_task_errors(
            gather(
                wanted(self._ids_cache, want="edges_links" in chosen),
                wanted(self._apps, want="apps" in chosen),
                wanted(self._segments, want="segments" in chosen),
            )
        )
        return Names(ids=loaded_ids, apps=loaded_apps, segments=loaded_segments)

    def refresh_names(self) -> None:
        """Drop the loaded edge, link, application and segment names.

        The next lookup loads them again. A load already in progress is kept.
        """
        for cache in (self._ids_cache, self._apps, self._segments):
            cache.reset()

    # -----------------------------------------------------------------------
    # Group 1: Edge Flow (14 methods → 2)
    # -----------------------------------------------------------------------

    def _flow_context(
        self, method: str, edge_id: EdgeRef, interval: ApiInterval, **params: object
    ) -> FlowContext:
        source = _source(method, edge_id=edge_id, interval=interval, **params)
        return FlowContext(
            enterprise_id=self._enterprise_id,
            edge_id=edge_id,
            interval=align_interval(interval),
            source=source,
            vantage=Vantage(entity="edge", id=edge_id),
        )

    @declared(EDGE_FLOW_METRICS)
    async def get_edge_flow_metrics(  # noqa: PLR0913 (one argument per VCO request field)
        self,
        edge_id: EdgeRef,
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
        ctx = dataclasses.replace(ctx, filters=applied_filter(read.filter_report))
        names = await self._names(*FLOW_NAMES.get(group_by, ()))
        return edge_flow_totals_frame(
            read.result, group_by, metrics, ctx=ctx, names=names
        )

    @declared(EDGE_FLOW_SERIES)
    async def get_edge_flow_series(  # noqa: PLR0913 (one argument per VCO request field)
        self,
        edge_id: EdgeRef,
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
        read, grid = await read_edge_flow_series(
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
            ctx, interval=grid.interval, filters=applied_filter(read.filter_report)
        )
        names = await self._names(*FLOW_NAMES.get(group_by, ()))
        return edge_flow_series_frame(
            read.result,
            group_by,
            metrics,
            ctx=ctx,
            names=names,
            expected_steps=grid.steps,
        )

    # -----------------------------------------------------------------------
    # Group 2: Enterprise Flow
    # -----------------------------------------------------------------------

    @declared(ENTERPRISE_FLOW_METRICS)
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
            source=_source(
                "get_enterprise_flow_metrics",
                interval=interval,
                view_by=view_by,
                filters=filters,
                limit=limit,
                sort=sort,
                metrics=metrics,
                exclude_edge_hubs=exclude_edge_hubs,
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
        ctx = dataclasses.replace(ctx, filters=applied_filter(read.filter_report))
        names = await self._names(*ENTERPRISE_NAMES.get(view_by, ()))
        return enterprise_flow_frame(
            read.result, view_by, metrics, ctx=ctx, names=names
        )

    # -----------------------------------------------------------------------
    # Group 3: Edge Link (keep separate)
    # -----------------------------------------------------------------------

    @declared(EDGE_LINK_METRICS)
    async def get_edge_link_metrics(
        self,
        edge_id: EdgeRef,
        interval: ApiInterval,
        *,
        metrics: list[LinkMetric] | None = None,
        links: list[LinkRef] | None = None,
    ) -> Frame:
        """An edge's link totals over *interval*, one row per WAN link."""
        request = GetEdgeLinkMetrics(
            edge_id=edge_id,
            interval=interval,
            enterprise_id=self._enterprise_or_missing,
            metrics=metrics or MISSING,
            links=links or MISSING,
        )
        result = await self._client.metrics.get_edge_link_metrics.send(request)
        ctx = self._edge_context(
            "get_edge_link_metrics",
            edge_id,
            interval,
            metrics=metrics,
            links=links,
        )
        return edge_link_totals_frame(
            result,
            metrics,
            ctx=ctx,
            names=await self._names("edges_links", when=bool(result)),
        )

    @declared(EDGE_LINK_SERIES)
    async def get_edge_link_series(
        self,
        edge_id: EdgeRef,
        interval: ApiInterval,
        *,
        metrics: list[LinkMetric] | None = None,
        links: list[LinkRef] | None = None,
        max_samples: int | None = None,
    ) -> Frame:
        """An edge's link series over *interval*, one row per WAN link and sample.

        *interval* without an end runs to now. It is widened to whole 5 minutes,
        and its start may move earlier so that each of at most *max_samples*
        (default 1024) samples is whole 5-minute steps. A sample the VCO has not
        published yet comes back as nulls.
        """
        grid = five_minute_grid(interval, max_samples)
        request = GetEdgeLinkSeries(
            edge_id=edge_id,
            interval=grid.interval.api,
            enterprise_id=self._enterprise_or_missing,
            metrics=metrics or MISSING,
            links=links or MISSING,
            max_samples=grid.max_samples,
        )
        result = await self._client.metrics.get_edge_link_series.send(request)
        ctx = self._edge_context(
            "get_edge_link_series",
            edge_id,
            interval,
            metrics=metrics,
            links=links,
            max_samples=max_samples,
        )
        return edge_link_series_frame(
            result,
            metrics,
            ctx=ctx,
            names=await self._names("edges_links", when=bool(result)),
            grid=grid,
        )

    def _edge_context(
        self, method: str, edge_id: EdgeRef, interval: ApiInterval, **params: object
    ) -> EdgeReadContext:
        return EdgeReadContext(
            enterprise_id=self._enterprise_id,
            edge_id=edge_id,
            interval=interval,
            source=_source(method, edge_id=edge_id, interval=interval, **params),
        )

    # -----------------------------------------------------------------------
    # Group 4: Aggregate Link
    # -----------------------------------------------------------------------

    @declared(AGGREGATE_LINK_METRICS)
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
        items = await self._aggregate_link_items(interval, metrics)
        return aggregate_link_frame(
            items,
            metrics,
            enterprise_id=self._enterprise_id,
            interval=interval,
            source=_source(
                "get_aggregate_link_metrics", interval=interval, metrics=metrics
            ),
        )

    @declared(AGGREGATE_LINK_SERIES)
    async def get_aggregate_link_series(
        self,
        interval: ApiInterval,
        *,
        bucket: timedelta,
        tz: str = "UTC",
        metrics: list[AggregateEdgeLinkMetric] | None = None,
    ) -> Frame:
        """Link metrics per *bucket*, one row per bucket and link, across enterprises.

        Without an enterprise the read covers every enterprise the VCO returns.
        *interval* is widened and cut to whole hours as in
        ``get_link_degradation_series``; buckets are whole days or hours dividing 24
        in *tz*, at most 200, one call each. Every link seen in any bucket gets a
        row in every bucket. The VCO sends no row for a link whose edge reported
        no samples, and that row's measures are null; a link its edge reports
        down keeps a row of zeros, with ``state`` DISCONNECTED. Any failed call
        fails the whole read.
        """
        grid = bucket_grid(interval, bucket, tz)

        async def one(span: Bucket) -> Sequence[AggregateEdgeLinkMetricsItem]:
            window = ApiInterval(start=span.start, end=span.end)
            return await self._aggregate_link_items(window, metrics)

        return aggregate_link_series_frame(
            await _read_buckets(grid, one),
            metrics,
            enterprise_id=self._enterprise_id,
            grid=grid,
            source=_source(
                "get_aggregate_link_series",
                interval=interval,
                bucket=bucket,
                tz=tz,
                metrics=metrics,
            ),
        )

    async def _aggregate_link_items(
        self, interval: ApiInterval, metrics: list[AggregateEdgeLinkMetric] | None
    ) -> Sequence[AggregateEdgeLinkMetricsItem]:
        request = GetAggregateEdgeLinkMetrics(
            enterprises=(
                [self._enterprise_id] if self._enterprise_id is not None else MISSING
            ),
            interval=interval,
            metrics=metrics or MISSING,
        )
        return await self._client.monitoring.get_aggregate_edge_link_metrics.send(
            request
        )

    # -----------------------------------------------------------------------
    # Group 5: Edge Network Interface (keep separate)
    # -----------------------------------------------------------------------

    @declared(EDGE_INTERFACE_METRICS)
    async def get_edge_interface_metrics(
        self,
        edge_id: EdgeRef,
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
        result = await self._client.metrics.get_edge_network_interface_metrics.send(
            request
        )
        ctx = self._edge_context(
            "get_edge_interface_metrics", edge_id, interval, metrics=metrics
        )
        return interface_totals_frame(
            result,
            metrics,
            ctx=ctx,
            names=await self._names("edges_links", when=bool(result)),
        )

    @declared(EDGE_INTERFACE_SERIES)
    async def get_edge_interface_series(
        self,
        edge_id: EdgeRef,
        interval: ApiInterval,
        *,
        metrics: list[NetworkInterfaceMetric] | None = None,
        max_samples: int | None = None,
    ) -> Frame:
        """An edge's interface counter series, one row per interface and sample.

        *interval* is sent on whole 5-minute samples as in ``get_edge_link_series``.
        """
        grid = five_minute_grid(interval, max_samples)
        request = GetEdgeNetworkInterfaceSeries(
            edge_id=edge_id,
            interval=grid.interval.api,
            enterprise_id=self._enterprise_or_missing,
            metrics=metrics or MISSING,
            max_samples=grid.max_samples,
        )
        result = await self._client.metrics.get_edge_network_interface_series.send(
            request
        )
        ctx = self._edge_context(
            "get_edge_interface_series",
            edge_id,
            interval,
            metrics=metrics,
            max_samples=max_samples,
        )
        return interface_series_frame(
            result,
            metrics,
            ctx=ctx,
            names=await self._names("edges_links", when=bool(result)),
            grid=grid,
        )

    # -----------------------------------------------------------------------
    # Group 6: Edge Peer Path (keep separate)
    # -----------------------------------------------------------------------

    @declared(EDGE_PATH_METRICS)
    async def get_edge_path_metrics(
        self,
        edge_id: EdgeRef,
        interval: ApiInterval,
        peer_logical_id: PeerRef,
        *,
        metrics: list[SdwanPeerPathMetric] | None = None,
    ) -> Frame:
        """An edge's SD-WAN paths to the peer *peer_logical_id*, a row per path."""
        requested = metrics or list(SdwanPeerPathMetric)
        request = GetEdgeSdwanPeerPathMetrics(
            edge_id=edge_id,
            interval=interval,
            enterprise_id=self._enterprise_or_missing,
            peer_logical_id=peer_logical_id,
            metrics=requested,
        )
        result = await self._client.metrics.get_edge_sdwan_peer_path_metrics.send(
            request
        )
        ctx = self._edge_context(
            "get_edge_path_metrics",
            edge_id,
            interval,
            peer_logical_id=peer_logical_id,
            metrics=metrics,
        )
        return path_totals_frame(
            result,
            requested,
            peer_logical_id=peer_logical_id,
            ctx=ctx,
            names=await self._names("edges_links", when=bool(result)),
        )

    @declared(EDGE_PATH_SERIES)
    async def get_edge_path_series(  # noqa: PLR0913 (one argument per VCO request field)
        self,
        edge_id: EdgeRef,
        interval: ApiInterval,
        peer_logical_id: PeerRef,
        paths: list[PathRef],
        *,
        view_by: PathSeriesViewBy | None = None,
        metrics: list[SdwanPeerPathMetric] | None = None,
        max_samples: int | None = None,
    ) -> Frame:
        """Series of *paths* to a peer, a row per path (or per peer) and sample.

        *interval* is sent on whole 5-minute samples as in ``get_edge_link_series``.
        The VCO returns at most 1024 path samples, so a larger *max_samples* is
        refused.
        """
        refuse_too_many_path_samples(max_samples)
        grid = five_minute_grid(interval, max_samples)
        view = view_by or PathSeriesViewBy.PATH
        requested = metrics or list(SdwanPeerPathMetric)
        request = GetEdgeSdwanPeerPathSeries(
            edge_id=edge_id,
            interval=grid.interval.api,
            enterprise_id=self._enterprise_or_missing,
            peer_logical_id=peer_logical_id,
            paths=paths,
            metrics=requested,
            view_by=view,
            max_samples=grid.max_samples,
        )
        result = await self._client.metrics.get_edge_sdwan_peer_path_series.send(
            request
        )
        ctx = self._edge_context(
            "get_edge_path_series",
            edge_id,
            interval,
            peer_logical_id=peer_logical_id,
            paths=paths,
            view_by=view_by,
            metrics=metrics,
            max_samples=max_samples,
        )
        return path_series_frame(
            result,
            requested,
            view,
            peer_logical_id=peer_logical_id,
            ctx=ctx,
            names=await self._names("edges_links", when=bool(result)),
            grid=grid,
        )

    # -----------------------------------------------------------------------
    # Group 7: NSD Tunnel (2 → 1)
    # -----------------------------------------------------------------------

    @declared(NSD_TUNNEL_METRICS)
    async def get_nsd_tunnel_metrics(
        self,
        nsd_logical_id: NsdRef,
        interval: ApiInterval,
        *,
        edge_id: EdgeRef | None = None,
        metrics: list[NsdTunnelStatsMetric] | None = None,
    ) -> Frame:
        """NSD *nsd_logical_id*'s tunnel series, from its gateways or edge *edge_id*."""
        sent = nsd_metrics(metrics, edge=edge_id is not None)
        result: Sequence[NsdTunnelStatsResultItem | NsdEdgeTunnelStatsResultItem]
        if edge_id is not None:
            result = await self._client.metrics.get_nsd_edge_tunnel_stats.send(
                GetNsdEdgeTunnelStats(
                    enterprise_id=self._enterprise_or_missing,
                    nsd_logical_id=nsd_logical_id,
                    edge_id=edge_id,
                    interval=interval,
                    metrics=sent,
                )
            )
        else:
            result = await self._client.metrics.get_nsd_tunnel_stats.send(
                GetNsdTunnelStats(
                    enterprise_id=self._enterprise_or_missing,
                    nsd_logical_id=nsd_logical_id,
                    interval=interval,
                    metrics=sent,
                )
            )
        return nsd_series_frame(
            result,
            sent,
            nsd_logical_id=nsd_logical_id,
            edge_id=edge_id,
            enterprise_id=self._enterprise_id,
            interval=interval,
            source=_source(
                "get_nsd_tunnel_metrics",
                nsd_logical_id=nsd_logical_id,
                interval=interval,
                edge_id=edge_id,
                metrics=metrics,
            ),
            names=await self._names(
                "edges_links", when=edge_id is not None and bool(result)
            ),
        )

    # -----------------------------------------------------------------------
    # Group 8: Edge Firewall (5 → 2)
    # -----------------------------------------------------------------------

    @declared(EDGE_FIREWALL_METRICS)
    async def get_edge_firewall_metrics(  # noqa: PLR0913 (one argument per VCO request field)
        self,
        edge_id: EdgeRef,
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
        source = _source(
            "get_edge_firewall_metrics",
            edge_id=edge_id,
            interval=interval,
            type_=type_,
            view_by=view_by,
            filters=filters,
            limit=limit,
            sort=sort,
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
        applied = applied_filter(read.filter_report)
        meta = totals(self._enterprise_id, interval, sent_at, source, applied)
        return ranked.frame(read.result, meta)

    @declared(EDGE_FIREWALL_SERIES)
    async def get_edge_firewall_series(
        self,
        edge_id: EdgeRef,
        interval: ApiInterval,
        max_samples: int,
    ) -> Frame:
        """An edge's IDPS series over *interval*, by threat impact."""
        source = _source(
            "get_edge_firewall_series",
            edge_id=edge_id,
            interval=interval,
            max_samples=max_samples,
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

    @declared(ENTERPRISE_FIREWALL_METRICS)
    async def get_enterprise_firewall_metrics(  # noqa: PLR0913 (one argument per VCO request field)
        self,
        interval: ApiInterval,
        type_: EnterpriseFirewallType,
        view_by: str | None = None,
        *,
        filters: Filter | None = None,
        limit: int | None = None,
        sort: Sort | None = None,
        edge_logical_ids: list[EdgeLogicalIdRef] | None = None,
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
        source = _source(
            "get_enterprise_firewall_metrics",
            interval=interval,
            type_=type_,
            view_by=view_by,
            filters=filters,
            limit=limit,
            sort=sort,
            edge_logical_ids=edge_logical_ids,
            with_=with_,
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
        edge_id: EdgeRef,
        interval: ApiInterval,
        *,
        resolve: bool = True,
        **params: object,
    ) -> HealthContext:
        names = await self._names("edges_links", when=resolve)
        return HealthContext(
            subject=EDGE_HEALTH,
            cells=edge_cells(self._enterprise_id, edge_id, names),
            enterprise_id=self._enterprise_id,
            interval=interval,
            source=_source(method, edge_id=edge_id, interval=interval, **params),
            warnings=names.warnings,
        )

    @declared(EDGE_HEALTH_METRICS)
    async def get_edge_health_metrics(
        self,
        edge_id: EdgeRef,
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
        result = await self._client.metrics.get_edge_status_metrics.send(request)
        ctx = await self._edge_health_context(
            "get_edge_health_metrics", edge_id, interval, metrics=metrics
        )
        return health_totals_frame(result, requested, ctx)

    @declared(EDGE_HEALTH_SERIES)
    async def get_edge_health_series(
        self,
        edge_id: EdgeRef,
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
        result = await self._client.metrics.get_edge_status_series.send(request)
        ctx = await self._edge_health_context(
            "get_edge_health_series",
            edge_id,
            interval,
            resolve=bool(value_or(result.series, [])),
            metrics=metrics,
        )
        return health_series_frame(value_or(result.series, []), requested, ctx)

    # -----------------------------------------------------------------------
    # Group 11: Gateway Health
    # -----------------------------------------------------------------------

    @staticmethod
    def _gateway_health_context(
        method: str, gateway_id: GatewayRef, interval: ApiInterval, **params: object
    ) -> HealthContext:
        return HealthContext(
            subject=GATEWAY_HEALTH,
            cells={GATEWAY_ID.name: gateway_id},
            enterprise_id=None,
            interval=interval,
            source=_source(method, gateway_id=gateway_id, interval=interval, **params),
        )

    @declared(GATEWAY_HEALTH_METRICS)
    async def get_gateway_health_metrics(
        self,
        gateway_id: GatewayRef,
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
        result = await self._client.metrics.get_gateway_status_metrics.send(request)
        ctx = self._gateway_health_context(
            "get_gateway_health_metrics", gateway_id, interval, metrics=metrics
        )
        return health_totals_frame(result, requested, ctx)

    @declared(GATEWAY_HEALTH_SERIES)
    async def get_gateway_health_series(
        self,
        gateway_id: GatewayRef,
        interval: ApiInterval,
        *,
        metrics: list[GatewayStatusMetric] | None = None,
    ) -> Frame:
        """A gateway's health samples over *interval*, one row per stored sample."""
        if self._client.own_enterprise is not None:
            method = MetricsGroup.get_gateway_status_series.method
            raise NotForOneEnterpriseError(method)
        requested = metrics or list(GatewayStatusMetric)
        request = GetGatewayStatusSeries(
            gateway_id=gateway_id,
            interval=interval,
            metrics=requested,
        )
        result = await self._client.metrics.get_gateway_status_series.send(request)
        ctx = self._gateway_health_context(
            "get_gateway_health_series", gateway_id, interval, metrics=metrics
        )
        return health_series_frame(value_or(result.series, []), requested, ctx)

    # -----------------------------------------------------------------------
    # Group 12: QoE
    # -----------------------------------------------------------------------

    @declared(EDGE_QOE_SERIES)
    async def get_edge_qoe_series(  # noqa: PLR0913 (one argument per VCO request field)
        self,
        edge_id: EdgeRef,
        interval: ApiInterval,
        *,
        max_samples: int | None = None,
        links: list[LinkRef] | None = None,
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
        result = await self._client.link_quality_event.get_link_quality_events.send(
            request
        )
        ctx = QoeContext(
            enterprise_id=self._enterprise_id,
            edge_id=edge_id,
            interval=interval,
            source=_source(
                "get_edge_qoe_series",
                edge_id=edge_id,
                interval=interval,
                max_samples=max_samples,
                links=links,
                minutes_per_sample=minutes_per_sample,
                individual_scores=individual_scores,
            ),
        )
        entries = result.link_entries
        names = await self._names("edges_links", when=bool(entries))
        return qoe_frame(
            entries, ctx=ctx, names=names, individual_scores=bool(individual_scores)
        )

    # -----------------------------------------------------------------------
    # Group 13: NNI
    # -----------------------------------------------------------------------

    @declared(NNI_METRICS)
    async def get_nni_metrics(
        self,
        interval: ApiInterval,
        *,
        metrics: list[NniMetric] | None = None,
    ) -> Frame:
        """NNI counts over *interval*, one row per gateway, segment and VNI."""
        request = GetEnterpriseNniMetrics(
            enterprise_id=self._enterprise_or_missing,
            interval=interval,
            metrics=metrics or MISSING,
        )
        items = await self._client.monitoring.get_enterprise_nni_metrics.send(request)
        return nni_totals_frame(
            items,
            metrics,
            enterprise_id=self._enterprise_id,
            interval=interval,
            source=_source("get_nni_metrics", interval=interval, metrics=metrics),
            names=await self._names("segments", when=bool(items)),
        )

    @declared(NNI_SERIES)
    async def get_nni_series(
        self,
        interval: ApiInterval,
        *,
        metrics: list[NniMetric] | None = None,
        limit: int | None = None,
        sort: NniMetric | None = None,
        nnis: list[NniRef] | None = None,
    ) -> Frame:
        """NNI counts over *interval*, one row per gateway, segment and sample."""
        request = GetEnterpriseNniSeries(
            enterprise_id=self._enterprise_or_missing,
            interval=interval,
            metrics=metrics or MISSING,
            limit=missing_if_none(limit),
            sort=sort or MISSING,
            nnis=nnis or MISSING,
        )
        items = await self._client.monitoring.get_enterprise_nni_series.send(request)
        return nni_series_frame(
            items,
            metrics,
            enterprise_id=self._enterprise_id,
            interval=interval,
            source=_source(
                "get_nni_series",
                interval=interval,
                metrics=metrics,
                limit=limit,
                sort=sort,
                nnis=nnis,
            ),
            names=await self._names("segments", when=bool(items)),
        )

    # -----------------------------------------------------------------------
    # Group 14: Event Collection
    # -----------------------------------------------------------------------

    @declared(COLLECT_EVENTS)
    async def collect_events(
        self,
        interval: ApiInterval,
        *,
        event_types: EventTypeInput | None = None,
        filters: Filter | None = None,
        max_items: int | None = 10_000,
    ) -> Frame:
        """Every event of the enterprise in *interval* once, oldest first.

        The frame's interval ends no later than the moment the read starts.
        *event_types* accepts one name or an iterable. *filters* is ANDed in. An
        ``edge_id`` ``==`` or ``in`` condition ANDed in scopes it to those edges.
        *max_items* keeps the earliest events, None every one; a cut adds a warning
        naming where it stopped. A part of the interval whose events could not be
        checked complete adds a warning with its time range and the reason. Gaps as
        in ``VcoClient.event.read_enterprise_events``.
        """
        if event_types is not None:
            event_types = list(event_type_set(event_types))
        source = _source(
            "collect_events",
            interval=interval,
            event_types=event_types,
            filters=filters,
            max_items=max_items,
        )
        result = await self._client.event.read_enterprise_events(
            self._enterprise_or_missing,
            interval,
            event_types=event_types,
            filters=filters,
            max_items=max_items,
        )
        return events_frame(
            result.rows,
            enterprise_id=self._enterprise_id,
            interval=ApiInterval(start=result.start, end=result.end),
            source=source,
            warnings=event_read_warnings(result, max_items),
            filters=event_read_filter(result),
        )

    @declared(COLLECT_FIREWALL_LOGS)
    async def collect_firewall_logs(
        self,
        interval: ApiInterval,
        *,
        filters: Filter | None = None,
        max_items: int = 10_000,
    ) -> Frame:
        """Up to *max_items* firewall log entries over *interval*, newest first."""
        source = _source(
            "collect_firewall_logs",
            interval=interval,
            filters=filters,
            max_items=max_items,
        )
        request = GetFirewallLogs(
            enterprise_id=self._enterprise_or_missing, interval=interval
        )
        paged = self._client.firewall.get_firewall_logs(request, filters=filters)
        collected = await paged.collect(max_items)
        report = paged.filter_report
        warnings = cut_warnings(collected, max_items)
        cut = collected.reason in ("max_items", "scan_budget")
        if cut and reply_form(report) == "row":
            warnings.append(OLDEST_KEPT)
        bare = None if report is None else report_or_none(report._replace(notes=()))
        return firewall_log_frame(
            collected.items,
            interval=interval,
            filters=collected_filter(bare, collected),
            report=report,
            warnings=warnings,
            source=source,
            enterprise_id=self._enterprise_id,
        )

    # -----------------------------------------------------------------------
    # Group 15: Edge Collection
    # -----------------------------------------------------------------------

    @declared(COLLECT_EDGES)
    async def collect_edges(
        self,
        *,
        filters: Filter | None = None,
        sort: Sort | None = None,
        max_items: int = 10_000,
        with_profile: bool = False,
    ) -> Frame:
        """One row per edge; one VCO call per page of edges.

        Never-activated edges are skipped unless *filters* names ``edge_state``.
        What the VCO cannot filter or sort pyvelo does here, within the read's scan
        budget; a sort pyvelo applies raises ``VcoScanBudgetError`` on a budget stop.
        *with_profile* adds ``profile_id`` and ``profile_name``, read with one more
        call per 200 edges; an edge the VCO gives no profile has nulls and a warning.
        """
        source = _source(
            "collect_edges",
            filters=filters,
            sort=sort,
            max_items=max_items,
            with_profile=with_profile,
        )
        request = GetEnterpriseEdges(
            enterprise_id=self._enterprise_or_missing,
            with_=[GetEdgesWith.SITE],
            fields_needed=EDGE_FIELDS,
        )
        as_of = snapshot_time()
        paged = self._client.enterprise.get_enterprise_edges.where(
            filters=filters, sort=sort
        ).send(request)
        collected = await paged.collect(max_items)
        profiles: dict[int, ProfileIdentity] = {}
        if with_profile:
            edge_ids = [
                i for e in collected.items if (i := value_or(e.id_, None)) is not None
            ]
            profiles = await read_edge_profiles(
                self._client, self._enterprise_id, edge_ids
            )
        return edges_frame(
            collected.items,
            reader_enterprise_id=self._enterprise_id,
            as_of=as_of,
            source=source,
            warnings=cut_warnings(collected, max_items),
            filters=collected_filter(paged.filter_report, collected),
            with_profile=with_profile,
            profiles=profiles,
        )

    @declared(COLLECT_LINKS)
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
        source = _source(
            "collect_links", filters=filters, sort=sort, max_items=max_items
        )
        request = GetEnterpriseEdges(
            enterprise_id=self._enterprise_or_missing,
            with_=[GetEdgesWith.LINKS],
            fields_needed=LINK_EDGE_FIELDS,
        )
        as_of = snapshot_time()
        links = self._client.enterprise.get_enterprise_edge_links.where(
            filters=filters, sort=sort
        ).send(request)
        read = await collect_link_rows(links, self._enterprise_id, max_items=max_items)
        return links_frame(
            read.rows,
            reader_enterprise_id=self._enterprise_id,
            as_of=as_of,
            source=source,
            warnings=read.warnings,
            filters=collected_filter(links.filter_report, read.collected),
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
        items = await self._client.enterprise.get_enterprise_configurations.send(
            request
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

    @declared(LINK_INSIGHTS_OVERVIEW)
    async def get_link_insights_overview(
        self, interval: ApiInterval, *, filters: Filter | None = None
    ) -> Frame:
        """The enterprise's link insights totals over *interval*, one row.

        The interval is the one requested; the VCO does not echo it. *filters*
        must be one the VCO applies whole; ``edge_id`` and ``link_id`` take
        pyvelo IDs.
        """
        window = _insights_interval(interval)
        source = _source(
            "get_link_insights_overview", interval=interval, filters=filters
        )
        request = GetLinkInsightsOverview(
            enterprise_id=self._enterprise_or_missing,
            interval=window,
        )
        spec = GetLinkInsightsOverview.filterable
        ctx, lookup = await self._insights(window, source, filters, spec, resolve=False)
        read = await self._client.monitoring.get_link_insights_overview.where(
            filters=filters, ids=lookup
        ).send(request)
        ctx = dataclasses.replace(ctx, filters=applied_filter(read.filter_report))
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
            resolve=resolves_ids(view_by),
        )
        read = await self._client.monitoring.get_link_degradation_summary.where(
            filters=filters, ids=lookup
        ).send(request)
        ctx = dataclasses.replace(ctx, filters=applied_filter(read.filter_report))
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
            resolve=resolves_ids(view_by),
        )
        read = await self._client.monitoring.get_link_flap_summary.where(
            filters=filters, ids=lookup
        ).send(request)
        ctx = dataclasses.replace(ctx, filters=applied_filter(read.filter_report))
        return flap_summary_rows(read.result, view_by, ctx), ctx

    @declared(LINK_DEGRADATION_SUMMARY)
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
        source = _source(
            "get_link_degradation_summary",
            interval=interval,
            view_by=view_by,
            limit=limit,
            with_=with_,
            filters=filters,
        )
        rows, ctx = await self._degradation_rows(
            window, view_by, limit=limit, with_=with_, filters=filters, source=source
        )
        return summary_frame(rows, ctx)

    @declared(LINK_FLAP_SUMMARY)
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
        source = _source(
            "get_link_flap_summary",
            interval=interval,
            view_by=view_by,
            limit=limit,
            filters=filters,
        )
        rows, ctx = await self._flap_rows(
            window, view_by, limit=limit, filters=filters, source=source
        )
        return summary_frame(rows, ctx)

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
            condition = FieldRef(VIEWS[view_by].key_column).in_(values)
            narrowed = condition if filters is None else filters & condition

            async def one(span: Bucket) -> SummaryRows:
                window = LinkInsightsInterval(start=span.start, end=span.end)
                rows, _ = await read(window, BUCKET_ROW_LIMIT, narrowed)
                return rows

            found = await _read_buckets(grid, one)
        return series_frame(
            ranking,
            found,
            view_by,
            chosen=chosen,
            zero_columns=zero_columns,
            grid=grid,
            ctx=ctx,
        )

    @declared(LINK_DEGRADATION_SERIES)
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
        source = _source(
            "get_link_degradation_series",
            interval=interval,
            view_by=view_by,
            bucket=bucket,
            limit=limit,
            with_=with_,
            filters=filters,
            tz=tz,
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

    @declared(LINK_FLAP_SERIES)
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
        source = _source(
            "get_link_flap_series",
            interval=interval,
            view_by=view_by,
            bucket=bucket,
            limit=limit,
            filters=filters,
            tz=tz,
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

    @declared(COLLECT_LINK_DEGRADATION_DETAILS)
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
        source = _source(
            "collect_link_degradation_details",
            interval=interval,
            filters=filters,
            sort=sort,
            quick_search=quick_search,
            max_items=max_items,
        )
        request = GetLinkDegradationDetails(
            enterprise_id=self._enterprise_or_missing,
            interval=window,
        )
        ctx, lookup = await self._insights(
            window, source, filters, GetLinkDegradationDetails.filterable, resolve=True
        )
        paged = self._client.monitoring.get_link_degradation_details.where(
            filters=filters, ids=lookup, sort=sort, quick_search=quick_search
        ).send(request)
        collected = await paged.collect(max_items)
        ctx = dataclasses.replace(
            ctx, filters=collected_filter(paged.filter_report, collected)
        )
        return details_frame(
            collected.items, ctx, warnings=cut_warnings(collected, max_items)
        )


READS: Final[Mapping[str, AnyReadDecl]] = {
    name: decl
    for name, member in inspect.getmembers(FrameReader, inspect.isfunction)
    if (decl := declaration_of(member)) is not None
}
