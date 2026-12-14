"""Edge and gateway health measure columns, and the health frames built from them."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Final, Literal, NamedTuple

import polars as pl

from pyvelo.core import value_or
from pyvelo.frames._helpers import metric_columns
from pyvelo.frames._metric_series import cell_converter
from pyvelo.frames._time import SeriesSpan, series_span, utc_now
from pyvelo.frames.columns import TS, Col, declared_frame
from pyvelo.frames.display_names import with_stat_display
from pyvelo.frames.id_columns import (
    EDGE_ID,
    EDGE_LOGICAL_ID,
    EDGE_NAME,
    ENTERPRISE_ID,
    ENTITY_KEYS,
    GATEWAY_ID,
)
from pyvelo.frames.meta import INTERVAL_AS_REQUESTED, IRREGULAR, ColumnMeta

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence
    from datetime import datetime
    from enum import StrEnum

    from pyvelo.client.schemas.metrics import (
        EdgeStatusMetricsResult,
        EdgeStatusSeriesPoint,
        GatewayStatusMetricsResult,
        GatewayStatusSeriesItem,
    )
    from pyvelo.core import ApiInterval
    from pyvelo.frames._names import Names
    from pyvelo.frames.frame import Frame
    from pyvelo.frames.meta import Source, Unit


class _Measure(NamedTuple):
    unit: Unit
    phrase: str
    is_count: bool
    metric: str | None = None


_MEASURES: Final[Mapping[str, _Measure]] = {
    "tunnel_count": _Measure("count", "tunnels", is_count=True),
    "tunnel_count_v6": _Measure("count", "IPv6 tunnels", is_count=True),
    "memory_pct": _Measure("pct", "memory use, in percent", is_count=False),
    "cpu_pct": _Measure("pct", "CPU use, in percent", is_count=False),
    "cpu_core_temp": _Measure(
        "celsius", "CPU core temperature, in degrees Celsius", is_count=False
    ),
    "handoff_queue_drops": _Measure(
        "count", "handoff queue drops, as the device reported them", is_count=True
    ),
    "route_count": _Measure("count", "routes", is_count=True),
    "route_count_v6": _Measure("count", "IPv6 routes", is_count=True),
    "nat_count": _Measure("count", "NAT entries", is_count=True),
    "flow_count": _Measure("count", "open flows", is_count=True, metric="open_flows"),
    "flow_util_pct": _Measure("pct", "flow table use, in percent", is_count=False),
    "tunnel_util_pct": _Measure(
        "pct", "tunnel capacity use, in percent", is_count=False
    ),
    "connected_edges": _Measure("count", "connected edges", is_count=True),
}
_NOT_ROLLED_UP: Final = frozenset({"handoff_queue_drops"})
type _Summary = Literal["min", "max", "mean"]

_SUMMARIES: Final[Mapping[_Summary, tuple[str, str]]] = {
    "min": ("min_", "Lowest"),
    "max": ("max_", "Highest"),
    "mean": ("average", "Mean"),
}

SAMPLES: Final = Col(
    ColumnMeta(
        name="samples",
        role="measure",
        unit="count",
        stat="count",
        agg="sum",
        metric="health_samples",
        description="Stored health samples in the interval.",
    ),
    pl.Int64,
)
EDGE_IDENTITY: Final[tuple[Col, ...]] = (
    ENTERPRISE_ID,
    EDGE_ID,
    EDGE_NAME,
    EDGE_LOGICAL_ID,
)
GATEWAY_IDENTITY: Final[tuple[Col, ...]] = (GATEWAY_ID,)


def _summary_col(name: str, stat: _Summary) -> Col:
    spec = _MEASURES[name]
    mean = stat == "mean"
    meta = ColumnMeta(
        name=f"{name}_{stat}",
        role="measure",
        unit=spec.unit,
        stat=stat,
        agg="none" if mean and name in _NOT_ROLLED_UP else stat,
        weight_by=SAMPLES.name if mean else None,
        metric=spec.metric or name,
        description=f"{_SUMMARIES[stat][1]} {spec.phrase} over the interval's samples.",
    )
    dtype = pl.Int64 if spec.is_count and not mean else pl.Float64
    return Col(with_stat_display(meta), dtype)


def _series_col(name: str) -> Col:
    spec = _MEASURES[name]
    phrase = spec.phrase[0].upper() + spec.phrase[1:]
    meta = ColumnMeta(
        name=name,
        role="measure",
        unit=spec.unit,
        stat="last" if spec.is_count else None,
        agg="none" if name in _NOT_ROLLED_UP else "mean",
        metric=spec.metric or name,
        description=f"{phrase} when the sample was stored.",
    )
    return Col(meta, pl.Int64 if spec.is_count else pl.Float64)


TOTALS_MEASURES: Final[Mapping[str, Mapping[_Summary, Col]]] = {
    name: {stat: _summary_col(name, stat) for stat in _SUMMARIES} for name in _MEASURES
}
SERIES_MEASURES: Final[Mapping[str, Col]] = {
    name: _series_col(name) for name in _MEASURES
}


def health_totals_measures(metrics: Sequence[StrEnum]) -> list[Col]:
    """The min, max and mean columns of each of *metrics*."""
    return [c for n in metric_columns(metrics) for c in TOTALS_MEASURES[n].values()]


def health_series_measures(metrics: Sequence[StrEnum]) -> list[Col]:
    """The sample column of each of *metrics*."""
    return [SERIES_MEASURES[n] for n in metric_columns(metrics)]


@dataclass(frozen=True)
class HealthContext:
    """The request a health frame answers, and the identity of its one entity."""

    entity: str
    identity: tuple[Col, ...]
    cells: Mapping[str, object]
    enterprise_id: int | None
    interval: ApiInterval
    source: Source
    warnings: Sequence[str] = ()


def edge_cells(
    enterprise_id: int | None, edge_id: int, names: Names
) -> dict[str, object]:
    """The edge identity cells of a health row."""
    edge = names.edge_by_id(edge_id)
    return {
        "enterprise_id": enterprise_id,
        "edge_id": edge_id,
        "edge_name": None if edge is None else edge.name,
        "edge_logical_id": None if edge is None else str(edge.logical_id),
    }


def health_totals_frame(
    result: EdgeStatusMetricsResult | GatewayStatusMetricsResult,
    metrics: Sequence[StrEnum],
    ctx: HealthContext,
) -> Frame:
    """One row for the entity, even when the VCO stored no sample."""
    measures = health_totals_measures(metrics)
    row: dict[str, object] = {**ctx.cells, SAMPLES.name: value_or(result.total, None)}
    for name in metric_columns(metrics):
        summary = value_or(getattr(result, name), None)
        for stat, col in TOTALS_MEASURES[name].items():
            field = _SUMMARIES[stat][0]
            value = None if summary is None else getattr(summary, field)
            row[col.name] = cell_converter(col)(value)
    return declared_frame(
        [row],
        [*ctx.identity, SAMPLES, *measures],
        kind="totals",
        entity=ctx.entity,
        grain=list(ENTITY_KEYS[ctx.entity]),
        enterprise_id=ctx.enterprise_id,
        source=ctx.source,
        interval_start=ctx.interval.start,
        interval_end=value_or(ctx.interval.end, None) or utc_now(),
        warnings=[INTERVAL_AS_REQUESTED, *ctx.warnings],
    )


def _span(
    points: Sequence[EdgeStatusSeriesPoint | GatewayStatusSeriesItem],
    interval: ApiInterval,
) -> SeriesSpan:
    if not points:
        return series_span(
            [], interval.start, value_or(interval.end, None) or utc_now()
        )
    ends: list[datetime] = [value_or(p.end_time, p.start_time) for p in points]
    return SeriesSpan(
        interval_start=min(p.start_time for p in points),
        interval_end=max(ends),
        bucket_s=None,
        warnings=[IRREGULAR],
    )


def health_series_frame(
    points: Sequence[EdgeStatusSeriesPoint | GatewayStatusSeriesItem],
    metrics: Sequence[StrEnum],
    ctx: HealthContext,
) -> Frame:
    """One row per stored sample; a gap the VCO fills with nulls stays a row."""
    measures = health_series_measures(metrics)
    convert = {m.name: cell_converter(m) for m in measures}
    ordered = sorted(points, key=lambda p: p.start_time)
    rows = [
        {**ctx.cells, TS.name: p.start_time}
        | {n: f(getattr(p, n, None)) for n, f in convert.items()}
        for p in ordered
    ]
    span = _span(ordered, ctx.interval)
    span["warnings"] = [*span["warnings"], *ctx.warnings]
    return declared_frame(
        rows,
        [*ctx.identity, TS, *measures],
        kind="series",
        entity=ctx.entity,
        grain=[*ENTITY_KEYS[ctx.entity], TS.name],
        enterprise_id=ctx.enterprise_id,
        source=ctx.source,
        **span,
    )
