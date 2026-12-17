"""Flow totals and series: the VCO requests and the frames built from them."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Final, Protocol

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
from pyvelo.client.operations import vco_method_of
from pyvelo.client.protocol import VcoClientProtocol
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
    dest_filterable,
)
from pyvelo.frames._calls import VcoCall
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
    from collections.abc import Awaitable, Callable, Mapping, Sequence
    from enum import StrEnum

    from pyvelo.client.filters.report import Reported
    from pyvelo.client.filters.request import FilterableRequest
    from pyvelo.client.schemas.metrics import EdgeFlowFilter
    from pyvelo.core.base import IdentityLookup
    from pyvelo.core.filters import Filter, Sort
    from pyvelo.frames._flow_columns import FlowGroup
    from pyvelo.frames._names import NameLookup, Names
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


type _Send = Callable[
    [VcoClientProtocol, dict[str, Any], Filter | None, Sort | None],
    Awaitable[Reported[list[Any]]],
]


type FlowCall = VcoCall[list[EdgeFlowFilter], _Send]


class _Sends[R](Protocol):
    def __call__(
        self, request: R, /, *, filters: Filter | None, sort: Sort | None
    ) -> Awaitable[Reported[list[Any]]]: ...


def _sent_as[R: FilterableRequest](
    method: str,
    request: type[R],
    client_method: Callable[[VcoClientProtocol], _Sends[R]],
) -> FlowCall:
    return VcoCall(
        method,
        request.filterable,
        lambda c, fields, filters, sort: client_method(c)(
            request(**fields), filters=filters, sort=sort
        ),
    )


def _dest_totals(attribute: DestAttribute) -> FlowCall:
    return VcoCall(
        vco_method_of(VcoClientProtocol.get_edge_dest_metrics),
        dest_filterable(attribute),
        lambda c, fields, filters, sort: c.get_edge_dest_metrics(
            GetEdgeDestMetrics(**fields, attribute=attribute),
            filters=filters,
            sort=sort,
        ),
    )


def _app_link_totals(
    client: VcoClientProtocol,
    ranked: dict[str, Any],
    filters: Filter | None,
    _sort: Sort | None,
) -> Awaitable[Reported[list[Any]]]:
    fields = {k: v for k, v in ranked.items() if k not in _RANKING}
    return client.get_edge_app_link_metrics(
        GetEdgeAppLinkMetrics(**fields, id_=ranked["edge_id"]), filters=filters
    )


EDGE_FLOW_TOTALS_CALLS: Final[Mapping[FlowGroupBy, FlowCall]] = {
    FlowGroupBy.APP: _sent_as(
        vco_method_of(VcoClientProtocol.get_edge_app_metrics),
        GetEdgeAppMetrics,
        lambda c: c.get_edge_app_metrics,
    ),
    FlowGroupBy.SOURCE: _sent_as(
        vco_method_of(VcoClientProtocol.get_edge_device_metrics),
        GetEdgeDeviceMetrics,
        lambda c: c.get_edge_device_metrics,
    ),
    FlowGroupBy.CATEGORY: _sent_as(
        vco_method_of(VcoClientProtocol.get_edge_category_metrics),
        GetEdgeCategoryMetrics,
        lambda c: c.get_edge_category_metrics,
    ),
    **{g: _dest_totals(a) for g, a in DEST_ATTRIBUTE.items()},
    FlowGroupBy.SEGMENT: _sent_as(
        vco_method_of(VcoClientProtocol.get_edge_segment_metrics),
        GetEdgeSegmentMetrics,
        lambda c: c.get_edge_segment_metrics,
    ),
    FlowGroupBy.APP_LINK: VcoCall(
        vco_method_of(VcoClientProtocol.get_edge_app_link_metrics),
        GetEdgeAppLinkMetrics.filterable,
        _app_link_totals,
    ),
}


def _flow_call(
    table: Mapping[FlowGroupBy, FlowCall], group_by: FlowGroupBy
) -> FlowCall:
    call = table.get(group_by)
    if call is None:
        raise ValueError(f"Unknown group_by: {group_by}")
    return call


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
    if group_by is FlowGroupBy.APP_LINK:
        _refuse_ignored(group_by, {"limit": limit, "sort": sort})
    ranked: dict[str, Any] = {
        "interval": interval.api,
        "enterprise_id": _given(enterprise_id),
        "metrics": _convert_metrics(group_by, metrics),
        "edge_id": edge_id,
        "limit": _given(limit),
    }
    call = _flow_call(EDGE_FLOW_TOTALS_CALLS, group_by)
    return await call.send(client, ranked, filters, sort)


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
    return await client.get_enterprise_flow_metrics(
        request, filters=filters, ids=ids, sort=sort
    )


def _refuse_series_ignored(
    group_by: FlowGroupBy, *, metrics: list[FlowMetric] | None
) -> None:
    if group_by in DEST_ATTRIBUTE:
        _refuse_ignored(group_by, {"metrics": metrics})


def _dest_series(attribute: DestAttribute) -> FlowCall:
    def send(
        client: VcoClientProtocol,
        sampled: dict[str, Any],
        filters: Filter | None,
        sort: Sort | None,
    ) -> Awaitable[Reported[list[Any]]]:
        fields = {k: v for k, v in sampled.items() if k != "metrics"}
        return client.get_edge_dest_series(
            GetEdgeDestSeries(**fields, attribute=attribute), filters=filters, sort=sort
        )

    return VcoCall(
        vco_method_of(VcoClientProtocol.get_edge_dest_series),
        dest_filterable(attribute),
        send,
    )


def _app_link_series(
    client: VcoClientProtocol,
    sampled: dict[str, Any],
    filters: Filter | None,
    sort: Sort | None,
) -> Awaitable[Reported[list[Any]]]:
    fields = {k: v for k, v in sampled.items() if k != "edge_id"}
    return client.get_edge_app_link_series(
        GetEdgeAppLinkSeries(**fields, id_=sampled["edge_id"]),
        filters=filters,
        sort=sort,
    )


EDGE_FLOW_SERIES_CALLS: Final[Mapping[FlowGroupBy, FlowCall]] = {
    FlowGroupBy.APP: _sent_as(
        vco_method_of(VcoClientProtocol.get_edge_app_series),
        GetEdgeAppSeries,
        lambda c: c.get_edge_app_series,
    ),
    FlowGroupBy.SOURCE: _sent_as(
        vco_method_of(VcoClientProtocol.get_edge_device_series),
        GetEdgeDeviceSeries,
        lambda c: c.get_edge_device_series,
    ),
    FlowGroupBy.CATEGORY: _sent_as(
        vco_method_of(VcoClientProtocol.get_edge_category_series),
        GetEdgeCategorySeries,
        lambda c: c.get_edge_category_series,
    ),
    **{g: _dest_series(a) for g, a in DEST_ATTRIBUTE.items()},
    FlowGroupBy.SEGMENT: _sent_as(
        vco_method_of(VcoClientProtocol.get_edge_segment_series),
        GetEdgeSegmentSeries,
        lambda c: c.get_edge_segment_series,
    ),
    FlowGroupBy.APP_LINK: VcoCall(
        vco_method_of(VcoClientProtocol.get_edge_app_link_series),
        GetEdgeAppLinkSeries.filterable,
        _app_link_series,
    ),
}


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
) -> tuple[Reported[list[Any]], AlignedInterval, int]:
    """The VCO's flow series items, the interval sent, and 5-minute steps per sample."""
    _refuse_series_ignored(group_by, metrics=metrics)
    interval, steps = sample_grid(interval, max_samples)
    sampled: dict[str, Any] = {
        "interval": interval.api,
        "enterprise_id": _given(enterprise_id),
        "metrics": _convert_metrics(group_by, metrics),
        "edge_id": edge_id,
        "limit": _given(limit),
        "max_samples": interval.steps // steps,
    }
    items = await _flow_call(EDGE_FLOW_SERIES_CALLS, group_by).send(
        client, sampled, filters, sort
    )
    return items, interval, steps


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
    if ctx.interval.changed:
        warnings.append(ctx.interval.granularity.note)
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
