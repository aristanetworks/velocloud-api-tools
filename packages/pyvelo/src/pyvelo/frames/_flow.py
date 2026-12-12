"""Flow totals and series: the VCO requests and the frames built from them."""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Final, TypedDict

from pydantic import MISSING

from pyvelo.client.enums.metrics import (
    AppLinkMetric,
    AppMetric,
    BasicMetricViewBy,
    CategoryMetric,
    DestAttribute,
    DestMetric,
    DeviceMetric,
    SegmentMetric,
)
from pyvelo.client.schemas.metrics import (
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
    GetEdgeSegmentMetrics,
    GetEdgeSegmentSeries,
    GetEnterpriseFlowMetrics,
)
from pyvelo.core import value_or
from pyvelo.frames._flow_columns import (
    EDGE_GROUPS,
    EDGE_SERIES_GROUPS,
    ENTERPRISE_GROUPS,
    MEASURES,
    TS,
)
from pyvelo.frames._helpers import (
    camel_to_snake,
    metric_columns,
    split_synthetic_other,
)
from pyvelo.frames._link_insights import INTERVAL_AS_REQUESTED
from pyvelo.frames._time import (
    INTERVAL_ALIGNED,
    IRREGULAR,
    Grid,
    bucket_steps,
    widen_to,
)
from pyvelo.frames.columns import declared_frame
from pyvelo.frames.enums import FlowGroupBy, FlowMetric
from pyvelo.frames.id_columns import EDGE_ID, ENTERPRISE_ID
from pyvelo.frames.meta import VANTAGE_UNKNOWN, Vantage

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable, Mapping, Sequence
    from enum import StrEnum

    from pyvelo.client.filters.report import ReportedRows
    from pyvelo.client.filters.request import FilterableRequest
    from pyvelo.client.filters.spec import FilterSpec
    from pyvelo.client.protocol import VcoClientProtocol
    from pyvelo.client.schemas.metrics import EnterpriseFlowMetricsItem
    from pyvelo.core import IdentityLookup
    from pyvelo.core.filters import Filter, Sort
    from pyvelo.frames._flow_columns import FlowGroup
    from pyvelo.frames._names import Names
    from pyvelo.frames._time import AlignedInterval
    from pyvelo.frames.columns import Col
    from pyvelo.frames.frame import Frame
    from pyvelo.frames.meta import AppliedFilter, Source

_METRIC_ENUM_MAP: Final[Mapping[FlowGroupBy, type[StrEnum]]] = {
    FlowGroupBy.APP: AppMetric,
    FlowGroupBy.SOURCE: DeviceMetric,
    FlowGroupBy.CATEGORY: CategoryMetric,
    FlowGroupBy.DEST_IP: DestMetric,
    FlowGroupBy.DEST_FQDN: DestMetric,
    FlowGroupBy.DEST_DOMAIN: DestMetric,
    FlowGroupBy.SEGMENT: SegmentMetric,
    FlowGroupBy.APP_LINK: AppLinkMetric,
}

_DEST_ATTR_MAP: Final[Mapping[FlowGroupBy, DestAttribute]] = {
    FlowGroupBy.DEST_IP: DestAttribute.DEST_IP,
    FlowGroupBy.DEST_FQDN: DestAttribute.DEST_FQDN,
    FlowGroupBy.DEST_DOMAIN: DestAttribute.DEST_DOMAIN,
}

FLOW_NAMES: Final[Mapping[FlowGroupBy, Mapping[str, bool]]] = {
    FlowGroupBy.APP: {"apps": True},
    FlowGroupBy.CATEGORY: {"apps": True},
    FlowGroupBy.SEGMENT: {"segments": True},
    FlowGroupBy.APP_LINK: {"ids": True},
}

ENTERPRISE_NAMES: Final[Mapping[BasicMetricViewBy, Mapping[str, bool]]] = {
    BasicMetricViewBy.APPLICATION: {"apps": True},
    BasicMetricViewBy.CATEGORY: {"apps": True},
    BasicMetricViewBy.SEGMENT_ID: {"segments": True},
    BasicMetricViewBy.EDGE_LOGICAL_ID: {"ids": True},
    BasicMetricViewBy.LINK_ID: {"ids": True},
}

_BY_EDGE: Final = frozenset(
    {BasicMetricViewBy.EDGE_LOGICAL_ID, BasicMetricViewBy.LINK_ID}
)


class FlowParams(TypedDict, total=False):
    filters: Filter
    ids: IdentityLookup
    sort: Sort


@dataclass(frozen=True)
class FlowQuery:
    """Normalized arguments whose ID lookup depends on the selected VCO request."""

    filters: Filter | None
    sort: Sort | None
    filter_ids: Callable[[Filter, FilterSpec[Any]], Awaitable[IdentityLookup | None]]

    async def params(self, request: FilterableRequest) -> FlowParams:
        """Arguments for this request, loading the lookup only if it needs IDs."""
        params: FlowParams = {}
        if self.filters is not None:
            params["filters"] = self.filters
            ids = await self.filter_ids(self.filters, type(request).filterable)
            if ids is not None:
                params["ids"] = ids
        if self.sort:
            params["sort"] = self.sort
        return params


_RANKING: Final = frozenset({"edge_id", "limit"})


@dataclass(frozen=True)
class FlowContext:
    """The request a flow frame answers; *edge_id* is None for an enterprise's."""

    enterprise_id: int | None
    edge_id: int | None
    interval: AlignedInterval
    source: Source
    vantage: Vantage | None
    filters: AppliedFilter | None = None


def _convert_metrics(
    group_by: FlowGroupBy,
    metrics: list[FlowMetric] | None,
) -> list[Any] | MISSING:
    if not metrics:
        return MISSING
    enum_cls = _METRIC_ENUM_MAP[group_by]
    return [enum_cls(m.value) for m in metrics]


def _refuse_ignored(group_by: FlowGroupBy, ignored: dict[str, object]) -> None:
    for argument, value in ignored.items():
        if value is not None and value != []:
            raise ValueError(
                f"{argument} is not sent for group_by={group_by.value}: "
                "the VCO ignores it for this grouping, "
                "so the result would not reflect it; leave it out"
            )


def measure_columns(metrics: Sequence[StrEnum] | None) -> list[Col]:
    """The measure columns of *metrics*, in order, else of every flow metric."""
    return [MEASURES[name] for name in metric_columns(metrics or list(FlowMetric))]


def _given[T](value: T | None) -> T | MISSING:
    return MISSING if value is None else value


async def _totals_items(
    client: VcoClientProtocol,
    group_by: FlowGroupBy,
    ranked: dict[str, Any],
    query: FlowQuery,
) -> ReportedRows[Any]:
    match group_by:
        case FlowGroupBy.APP:
            request = GetEdgeAppMetrics(**ranked)
            return await client.get_edge_app_metrics(
                request, **await query.params(request)
            )
        case FlowGroupBy.SOURCE:
            request = GetEdgeDeviceMetrics(**ranked)
            return await client.get_edge_device_metrics(
                request, **await query.params(request)
            )
        case FlowGroupBy.CATEGORY:
            request = GetEdgeCategoryMetrics(**ranked)
            return await client.get_edge_category_metrics(
                request, **await query.params(request)
            )
        case FlowGroupBy.DEST_IP | FlowGroupBy.DEST_FQDN | FlowGroupBy.DEST_DOMAIN:
            request = GetEdgeDestMetrics(
                **ranked,
                attribute=_DEST_ATTR_MAP[group_by],
            )
            return await client.get_edge_dest_metrics(
                request, **await query.params(request)
            )
        case FlowGroupBy.SEGMENT:
            request = GetEdgeSegmentMetrics(**ranked)
            return await client.get_edge_segment_metrics(
                request, **await query.params(request)
            )
        case FlowGroupBy.APP_LINK:
            fields = {k: v for k, v in ranked.items() if k not in _RANKING}
            request = GetEdgeAppLinkMetrics(**fields, id_=ranked["edge_id"])
            return await client.get_edge_app_link_metrics(
                request, **await query.params(request)
            )
        case _:  # pyright: ignore[reportUnnecessaryComparison]  # a caller may pass a value outside the enum
            raise ValueError(f"Unknown group_by: {group_by}")  # pyright: ignore[reportUnreachable]  # a caller may pass a value outside the enum


async def read_edge_flow_metrics(  # noqa: PLR0913 (one argument per VCO request field)
    client: VcoClientProtocol,
    edge_id: int,
    interval: AlignedInterval,
    group_by: FlowGroupBy,
    *,
    query: FlowQuery,
    enterprise_id: int | None = None,
    limit: int | None = None,
    metrics: list[FlowMetric] | None = None,
) -> ReportedRows[Any]:
    """The VCO's flow totals items for *group_by*; an empty result gives none."""
    if group_by is FlowGroupBy.APP_LINK:
        _refuse_ignored(group_by, {"limit": limit, "sort": query.sort})
    ranked: dict[str, Any] = {
        "interval": interval.api,
        "enterprise_id": _given(enterprise_id),
        "metrics": _convert_metrics(group_by, metrics),
        "edge_id": edge_id,
        "limit": _given(limit),
    }
    return await _totals_items(client, group_by, ranked, query)


def enterprise_vantage(
    view_by: BasicMetricViewBy, enterprise_id: int | None
) -> Vantage | None:
    """Each row's edge when *view_by* is by edge or link, else the enterprise."""
    if view_by in _BY_EDGE:
        return Vantage(entity="edge", column="edge_id")
    if enterprise_id is None:
        return None
    return Vantage(entity="enterprise", id=enterprise_id)


async def read_enterprise_flow_metrics(  # noqa: PLR0913 (one argument per VCO request field)
    client: VcoClientProtocol,
    interval: AlignedInterval,
    view_by: BasicMetricViewBy,
    *,
    query: FlowQuery,
    enterprise_id: int | None = None,
    limit: int | None = None,
    metrics: list[DestMetric] | None = None,
    exclude_edge_hubs: bool | None = None,
) -> ReportedRows[EnterpriseFlowMetricsItem]:
    """The VCO's enterprise flow totals items; an empty result gives none."""
    request = GetEnterpriseFlowMetrics(
        interval=interval.api,
        view_by=view_by,
        enterprise_id=_given(enterprise_id),
        limit=_given(limit),
        metrics=metrics or MISSING,
        exclude_edge_hubs=_given(exclude_edge_hubs),
    )
    return await client.get_enterprise_flow_metrics(
        request, **await query.params(request)
    )


def _refuse_series_ignored(
    group_by: FlowGroupBy,
    *,
    max_samples: int | None,
    limit: int | None,
    sort: Sort | None,
    metrics: list[FlowMetric] | None,
) -> None:
    if group_by is FlowGroupBy.APP_LINK:
        _refuse_ignored(
            group_by, {"limit": limit, "sort": sort, "max_samples": max_samples}
        )
    elif group_by in _DEST_ATTR_MAP:
        _refuse_ignored(group_by, {"limit": limit, "metrics": metrics})
    elif group_by in (FlowGroupBy.APP, FlowGroupBy.SOURCE):
        _refuse_ignored(group_by, {"limit": limit})


async def _series_items(
    client: VcoClientProtocol,
    group_by: FlowGroupBy,
    sampled: dict[str, Any],
    query: FlowQuery,
) -> ReportedRows[Any]:
    match group_by:
        case FlowGroupBy.APP:
            request = GetEdgeAppSeries(**sampled)
            return await client.get_edge_app_series(
                request, **await query.params(request)
            )
        case FlowGroupBy.SOURCE:
            request = GetEdgeDeviceSeries(**sampled)
            return await client.get_edge_device_series(
                request, **await query.params(request)
            )
        case FlowGroupBy.CATEGORY:
            request = GetEdgeCategorySeries(**sampled)
            return await client.get_edge_category_series(
                request, **await query.params(request)
            )
        case FlowGroupBy.DEST_IP | FlowGroupBy.DEST_FQDN | FlowGroupBy.DEST_DOMAIN:
            fields = {k: v for k, v in sampled.items() if k != "metrics"}
            request = GetEdgeDestSeries(
                **fields,
                attribute=_DEST_ATTR_MAP[group_by],
            )
            return await client.get_edge_dest_series(
                request, **await query.params(request)
            )
        case FlowGroupBy.SEGMENT:
            request = GetEdgeSegmentSeries(**sampled)
            return await client.get_edge_segment_series(
                request, **await query.params(request)
            )
        case FlowGroupBy.APP_LINK:
            fields = {
                k: v for k, v in sampled.items() if k not in {*_RANKING, "max_samples"}
            }
            request = GetEdgeAppLinkSeries(**fields, id_=sampled["edge_id"])
            return await client.get_edge_app_link_series(
                request, **await query.params(request)
            )
        case _:  # pyright: ignore[reportUnnecessaryComparison]  # a caller may pass a value outside the enum
            raise ValueError(f"Unknown group_by: {group_by}")  # pyright: ignore[reportUnreachable]  # a caller may pass a value outside the enum


async def read_edge_flow_series(  # noqa: PLR0913 (one argument per VCO request field)
    client: VcoClientProtocol,
    edge_id: int,
    interval: AlignedInterval,
    group_by: FlowGroupBy,
    *,
    query: FlowQuery,
    enterprise_id: int | None = None,
    max_samples: int | None = None,
    limit: int | None = None,
    metrics: list[FlowMetric] | None = None,
) -> tuple[ReportedRows[Any], AlignedInterval, int]:
    """The VCO's flow series items, the interval sent, and 5-minute steps per sample."""
    _refuse_series_ignored(
        group_by, max_samples=max_samples, limit=limit, sort=query.sort, metrics=metrics
    )
    sends_samples = group_by is not FlowGroupBy.APP_LINK
    steps = bucket_steps(interval.steps, max_samples if sends_samples else None)
    if sends_samples:
        interval = widen_to(interval, steps)
    sampled: dict[str, Any] = {
        "interval": interval.api,
        "enterprise_id": _given(enterprise_id),
        "metrics": _convert_metrics(group_by, metrics),
        "edge_id": edge_id,
        "limit": _given(limit),
        "max_samples": interval.steps // steps,
    }
    items = await _series_items(client, group_by, sampled, query)
    return items, interval, steps


def _others(other: Any) -> dict[str, object] | None:
    if other is None:
        return None
    count, metrics = _plain(other.count), _plain(other.metrics)
    found: dict[str, object] = {} if count is None else {"count": count}
    if isinstance(metrics, dict):
        found |= {camel_to_snake(str(k)): v for k, v in metrics.items()}
    return found


def _parents(ctx: FlowContext) -> list[Col]:
    return [ENTERPRISE_ID] if ctx.edge_id is None else [ENTERPRISE_ID, EDGE_ID]


def _base(ctx: FlowContext) -> dict[str, object]:
    ids = {"enterprise_id": ctx.enterprise_id, "edge_id": ctx.edge_id}
    return {c.name: ids[c.name] for c in _parents(ctx)}


def _flow_frame(  # noqa: PLR0913 (the parts of one frame)
    rows: Sequence[Mapping[str, object]],
    group: FlowGroup,
    measures: Sequence[Col],
    ctx: FlowContext,
    names: Names,
    *,
    series: bool,
    **meta: Any,
) -> Frame:
    time = [TS] if series else []
    parents = _parents(ctx)
    warnings: list[str] = meta.pop("warnings")
    if ctx.interval.changed:
        warnings.append(INTERVAL_ALIGNED)
    if ctx.vantage is None:
        warnings.append(VANTAGE_UNKNOWN)
    return declared_frame(
        rows,
        [*parents, *group.columns, *time, *measures],
        kind="series" if series else "totals",
        entity=group.entity,
        grain=[*(c.name for c in parents), *group.keys, *(c.name for c in time)],
        enterprise_id=ctx.enterprise_id,
        source=ctx.source,
        vantage=ctx.vantage,
        filters=ctx.filters,
        warnings=[*warnings, *names.warnings],
        **meta,
    )


def edge_flow_totals_frame(
    items: Sequence[Any],
    group_by: FlowGroupBy,
    metrics: Sequence[FlowMetric] | None,
    *,
    ctx: FlowContext,
    names: Names,
) -> Frame:
    """A totals frame, one row per group; the VCO's "other" goes to ``meta.others``."""
    return _totals_frame(items, EDGE_GROUPS[group_by], metrics, ctx=ctx, names=names)


def enterprise_flow_frame(
    items: Sequence[Any],
    view_by: BasicMetricViewBy,
    metrics: Sequence[DestMetric] | None,
    *,
    ctx: FlowContext,
    names: Names,
) -> Frame:
    """An enterprise totals frame, one row per group; "other" in ``meta.others``."""
    return _totals_frame(
        items, ENTERPRISE_GROUPS[view_by], metrics, ctx=ctx, names=names
    )


def _totals_frame(
    items: Sequence[Any],
    group: FlowGroup,
    metrics: Sequence[StrEnum] | None,
    *,
    ctx: FlowContext,
    names: Names,
) -> Frame:
    measures = measure_columns(metrics)
    kept, other = split_synthetic_other(items, [m.name for m in measures])
    base = _base(ctx)
    rows = [
        group.row(item, names)
        | base
        | {m.name: _plain(getattr(item, m.name, None)) for m in measures}
        for item in kept
    ]
    return _flow_frame(
        rows,
        group,
        measures,
        ctx,
        names,
        series=False,
        interval_start=ctx.interval.start,
        interval_end=ctx.interval.end,
        warnings=[INTERVAL_AS_REQUESTED],
        others=_others(other),
    )


def _plain(value: object) -> object:
    value = value_or(value, None)
    if isinstance(value, float):
        return None if math.isnan(value) else int(value)
    return value


def _grid(item: Any) -> tuple[Grid, list[Any]] | None:
    series: list[Any] = getattr(item, "series", None) or []
    if not series or not series[0].data:
        return None
    first = series[0]
    return Grid(first.start_time, first.tick_interval, len(first.data)), series


def edge_flow_series_frame(  # noqa: PLR0913 (the parts of one frame)
    items: Sequence[Any],
    group_by: FlowGroupBy,
    metrics: Sequence[FlowMetric] | None,
    *,
    ctx: FlowContext,
    names: Names,
    expected_steps: int | None,
) -> Frame:
    """A series frame, one row per group and sample on the VCO's grid."""
    group = EDGE_SERIES_GROUPS[group_by]
    measures = measure_columns(metrics)
    wanted = {m.name for m in measures}
    kept, _ = split_synthetic_other(items, [])
    base = _base(ctx)
    rows: list[dict[str, object]] = []
    grids: list[Grid] = []
    for item in kept:
        found = _grid(item)
        if found is None:
            continue
        grid, series = found
        grids.extend(Grid(s.start_time, s.tick_interval, len(s.data)) for s in series)
        cells = group.row(item, names) | base
        values = {
            name: s.data
            for s in series
            if (name := camel_to_snake(str(s.metric))) in wanted
        }
        rows.extend(
            cells
            | {"ts": ts}
            | {
                name: _plain(data[i]) if i < len(data) else None
                for name, data in values.items()
            }
            for i, ts in enumerate(grid.timestamps())
        )
    return _flow_frame(
        rows,
        group,
        measures,
        ctx,
        names,
        series=True,
        **_series_meta(grids, ctx, expected_steps),
    )


def _series_meta(
    grids: Sequence[Grid], ctx: FlowContext, expected_steps: int | None
) -> dict[str, Any]:
    if not grids:
        bucket = None if expected_steps is None else expected_steps * 300
        return {
            "interval_start": ctx.interval.start,
            "interval_end": ctx.interval.end,
            "bucket_s": bucket,
            "warnings": [
                INTERVAL_AS_REQUESTED,
                *([IRREGULAR] if bucket is None else []),
            ],
        }
    first = grids[0]
    same = all(g == first for g in grids)
    bucket = first.bucket_s(expected_steps) if same else None
    return {
        "interval_start": min(g.start for g in grids),
        "interval_end": max(g.end for g in grids),
        "bucket_s": bucket,
        "warnings": [] if bucket is not None else [IRREGULAR],
    }
