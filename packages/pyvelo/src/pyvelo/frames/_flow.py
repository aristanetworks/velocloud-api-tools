"""Flow totals and series: the VCO requests and the frames built from them."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Final, Literal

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
from pyvelo.client.groups.metrics import MetricsGroup
from pyvelo.client.schemas.metrics import (
    GetEnterpriseFlowMetrics,
    dest_filterable,
)
from pyvelo.frames._calls import VcoCall, ranked
from pyvelo.frames._flow_columns import (
    EDGE_GROUPS,
    EDGE_SERIES_GROUPS,
    ENTERPRISE_GROUPS,
    MEASURES,
)
from pyvelo.frames._helpers import (
    camel_to_snake,
    metric_columns,
    number_cell,
    others_meta,
    split_synthetic_other,
)
from pyvelo.frames._time import (
    Grid,
    common_grid,
    sample_grid,
    series_span,
)
from pyvelo.frames.columns import TS, Output, declared_frame
from pyvelo.frames.enums import FlowGroupBy, FlowMetric
from pyvelo.frames.id_columns import EDGE_ID, ENTERPRISE_ID
from pyvelo.frames.meta import INTERVAL_AS_REQUESTED, VANTAGE_UNKNOWN, Vantage

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence
    from enum import StrEnum

    from pyvelo.client.filters.report import Reported
    from pyvelo.client.protocol import VcoClientProtocol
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
        EdgeSegmentMetricsItem,
        EdgeSegmentSeriesItem,
    )
    from pyvelo.core.base import IdentityLookup
    from pyvelo.core.filters import Filter, Sort
    from pyvelo.frames._flow_columns import FlowGroup
    from pyvelo.frames._names import NameLookup, Names
    from pyvelo.frames._time import AlignedInterval, SentGrid
    from pyvelo.frames.columns import Col
    from pyvelo.frames.frame import Frame
    from pyvelo.frames.meta import AppliedFilter, Source

DEST_ATTRIBUTE: Final[Mapping[FlowGroupBy, DestAttribute]] = {
    FlowGroupBy.DEST_IP: DestAttribute.DEST_IP,
    FlowGroupBy.DEST_FQDN: DestAttribute.DEST_FQDN,
    FlowGroupBy.DEST_DOMAIN: DestAttribute.DEST_DOMAIN,
}

FLOW_NAMES: Final[Mapping[FlowGroupBy, tuple[NameLookup, ...]]] = {
    FlowGroupBy.APP: ("apps",),
    FlowGroupBy.CATEGORY: ("apps",),
    FlowGroupBy.SEGMENT: ("segments",),
    FlowGroupBy.APP_LINK: ("edges_links",),
}

ENTERPRISE_NAMES: Final[Mapping[BasicMetricViewBy, tuple[NameLookup, ...]]] = {
    BasicMetricViewBy.APPLICATION: ("apps",),
    BasicMetricViewBy.CATEGORY: ("apps",),
    BasicMetricViewBy.SEGMENT_ID: ("segments",),
    BasicMetricViewBy.EDGE_LOGICAL_ID: ("edges_links",),
    BasicMetricViewBy.LINK_ID: ("edges_links",),
}

EDGE_FLOW_PARENTS: Final = (ENTERPRISE_ID, EDGE_ID)
ENTERPRISE_FLOW_PARENTS: Final = (ENTERPRISE_ID,)

_BY_EDGE: Final = frozenset(
    {BasicMetricViewBy.EDGE_LOGICAL_ID, BasicMetricViewBy.LINK_ID}
)


@dataclass(frozen=True)
class FlowContext:
    """The request a flow frame answers; *edge_id* is None for an enterprise's."""

    enterprise_id: int | None
    edge_id: int | None
    interval: AlignedInterval
    source: Source
    vantage: Vantage | None
    filters: AppliedFilter | None = None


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


type FlowResult = (
    Reported[list[EdgeAppLinkMetricsItem]]
    | Reported[list[EdgeAppLinkSeriesItem]]
    | Reported[list[EdgeAppMetricsItem]]
    | Reported[list[EdgeAppSeriesItem]]
    | Reported[list[EdgeCategoryMetricsItem]]
    | Reported[list[EdgeCategorySeriesItem]]
    | Reported[list[EdgeDestMetricsItem]]
    | Reported[list[EdgeDestSeriesItem]]
    | Reported[list[EdgeDeviceMetricsItem]]
    | Reported[list[EdgeDeviceSeriesItem]]
    | Reported[list[EdgeSegmentMetricsItem]]
    | Reported[list[EdgeSegmentSeriesItem]]
)
type FlowCall = VcoCall[list[EdgeFlowFilter], FlowResult]


@dataclass(frozen=True)
class _FlowReads:
    totals: FlowCall
    series: FlowCall
    metric: type[StrEnum]
    attribute: DestAttribute | None = None
    id_field: Literal["edge_id", "id_"] = "edge_id"


EDGE_FLOW_CALLS: Final[Mapping[FlowGroupBy, _FlowReads]] = {
    FlowGroupBy.APP: _FlowReads(
        ranked(MetricsGroup.get_edge_app_metrics),
        ranked(MetricsGroup.get_edge_app_series),
        AppMetric,
    ),
    FlowGroupBy.SOURCE: _FlowReads(
        ranked(MetricsGroup.get_edge_device_metrics),
        ranked(MetricsGroup.get_edge_device_series),
        DeviceMetric,
    ),
    FlowGroupBy.CATEGORY: _FlowReads(
        ranked(MetricsGroup.get_edge_category_metrics),
        ranked(MetricsGroup.get_edge_category_series),
        CategoryMetric,
    ),
    FlowGroupBy.SEGMENT: _FlowReads(
        ranked(MetricsGroup.get_edge_segment_metrics),
        ranked(MetricsGroup.get_edge_segment_series),
        SegmentMetric,
    ),
    FlowGroupBy.APP_LINK: _FlowReads(
        ranked(MetricsGroup.get_edge_app_link_metrics),
        ranked(MetricsGroup.get_edge_app_link_series),
        AppLinkMetric,
        id_field="id_",
    ),
    **{
        g: _FlowReads(
            ranked(MetricsGroup.get_edge_dest_metrics, dest_filterable(a)),
            ranked(MetricsGroup.get_edge_dest_series, dest_filterable(a)),
            DestMetric,
            attribute=a,
        )
        for g, a in DEST_ATTRIBUTE.items()
    },
}


async def _read_edge_flow(  # noqa: PLR0913 (one argument per VCO request field)
    client: VcoClientProtocol,
    edge_id: int,
    interval: AlignedInterval,
    group_by: FlowGroupBy,
    *,
    enterprise_id: int | None,
    limit: int | None,
    sort: Sort | None,
    metrics: list[FlowMetric] | None,
    filters: Filter | None,
    max_samples: int | None = None,
) -> FlowResult:
    reads = EDGE_FLOW_CALLS.get(group_by)
    if reads is None:
        raise ValueError(f"Unknown group_by: {group_by}")
    call = reads.totals if max_samples is None else reads.series
    options: dict[str, object] = {"limit": limit, "sort": sort, "metrics": metrics}
    _refuse_ignored(
        group_by,
        {k: v for k, v in options.items() if k not in call.request.model_fields},
    )
    fields: dict[str, object] = {
        "interval": interval.api,
        "enterprise_id": _given(enterprise_id),
        reads.id_field: edge_id,
    }
    if limit is not None:
        fields["limit"] = limit
    if metrics:
        fields["metrics"] = [reads.metric(m.value) for m in metrics]
    if reads.attribute is not None:
        fields["attribute"] = reads.attribute
    if max_samples is not None:
        fields["max_samples"] = max_samples
    return await call.send(
        client, call.request.model_validate(fields), filters=filters, sort=sort
    )


async def read_edge_flow_metrics(  # noqa: PLR0913 (one argument per VCO request field)
    client: VcoClientProtocol,
    edge_id: int,
    interval: AlignedInterval,
    group_by: FlowGroupBy,
    *,
    enterprise_id: int | None = None,
    limit: int | None = None,
    sort: Sort | None = None,
    metrics: list[FlowMetric] | None = None,
    filters: Filter | None = None,
) -> Reported[list[Any]]:
    """The VCO's flow totals items for *group_by*, with where *filters* went."""
    return await _read_edge_flow(
        client,
        edge_id,
        interval,
        group_by,
        enterprise_id=enterprise_id,
        limit=limit,
        sort=sort,
        metrics=metrics,
        filters=filters,
    )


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
    enterprise_id: int | None = None,
    filters: Filter | None = None,
    ids: IdentityLookup | None = None,
    limit: int | None = None,
    sort: Sort | None = None,
    metrics: list[DestMetric] | None = None,
    exclude_edge_hubs: bool | None = None,
) -> Reported[list[Any]]:
    """The VCO's enterprise flow totals items, with where *filters* went."""
    request = GetEnterpriseFlowMetrics(
        interval=interval.api,
        view_by=view_by,
        enterprise_id=_given(enterprise_id),
        limit=_given(limit),
        metrics=metrics or MISSING,
        exclude_edge_hubs=_given(exclude_edge_hubs),
    )
    return await client.metrics.get_enterprise_flow_metrics.where(
        filters=filters, ids=ids, sort=sort
    ).send(request)


async def read_edge_flow_series(  # noqa: PLR0913 (one argument per VCO request field)
    client: VcoClientProtocol,
    edge_id: int,
    interval: AlignedInterval,
    group_by: FlowGroupBy,
    *,
    enterprise_id: int | None = None,
    max_samples: int | None = None,
    limit: int | None = None,
    sort: Sort | None = None,
    metrics: list[FlowMetric] | None = None,
    filters: Filter | None = None,
) -> tuple[Reported[list[Any]], SentGrid]:
    """The VCO's flow series items and the grid they were sent on."""
    grid = sample_grid(interval, max_samples)
    items = await _read_edge_flow(
        client,
        edge_id,
        grid.interval,
        group_by,
        enterprise_id=enterprise_id,
        limit=limit,
        sort=sort,
        metrics=metrics,
        filters=filters,
        max_samples=grid.max_samples,
    )
    return items, grid


def _parents(ctx: FlowContext) -> tuple[Col, ...]:
    return ENTERPRISE_FLOW_PARENTS if ctx.edge_id is None else EDGE_FLOW_PARENTS


def flow_output(
    group: FlowGroup, parents: Sequence[Col], measures: Sequence[Col], *, series: bool
) -> Output:
    """The output of a flow frame of *group* under *parents*, with *measures*."""
    time = [TS] if series else []
    return Output(group.entity, (*parents, *group.columns, *time, *measures))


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
    parents = _parents(ctx)
    output = flow_output(group, parents, measures, series=series)
    warnings: list[str] = meta.pop("warnings")
    warnings.extend(ctx.interval.warnings)
    if ctx.vantage is None:
        warnings.append(VANTAGE_UNKNOWN)
    return declared_frame(
        rows,
        output.columns,
        kind="series" if series else "totals",
        entity=output.entity,
        grain=[*(c.name for c in parents), *group.keys, *([TS.name] if series else [])],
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
        | {m.name: number_cell(getattr(item, m.name, None)) for m in measures}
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
        others=others_meta(other),
    )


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
    found = [(item, *grid) for item in kept if (grid := _grid(item)) is not None]
    grids = [
        Grid(s.start_time, s.tick_interval, len(s.data))
        for _, _, series in found
        for s in series
    ]
    common = common_grid(grids)
    rows: list[dict[str, object]] = []
    for item, grid, series in found:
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
                name: number_cell(data[i]) if i < len(data) else None
                for name, data in values.items()
            }
            for i, ts in enumerate((common or grid).timestamps())
        )
    return _flow_frame(
        rows,
        group,
        measures,
        ctx,
        names,
        series=True,
        **series_span(grids, ctx.interval.start, ctx.interval.end, expected_steps),
    )
