"""Edge and gateway health measure columns, and the health frames built from them."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Final, Literal, NamedTuple

import polars as pl

from pyvelo.core import value_or
from pyvelo.frames._edge import EDGE_IDENTITY
from pyvelo.frames._helpers import cell_converter, metric_columns
from pyvelo.frames._time import SeriesSpan, interval_end, series_span
from pyvelo.frames.columns import TS, Col, Output, declared_frame, totals_frame
from pyvelo.frames.display_names import with_stat_display
from pyvelo.frames.id_columns import GATEWAY_ID
from pyvelo.frames.meta import ENTITY_KEYS, IRREGULAR, ColumnMeta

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
    from pyvelo.frames.frame import Frame
    from pyvelo.frames.meta import Source, Unit


class _MeasureSpec(NamedTuple):
    unit: Unit
    phrase: str
    is_count: bool
    metric: str | None = None
    note: str = ""


_MEASURES: Final[Mapping[str, _MeasureSpec]] = {
    "tunnel_count": _MeasureSpec("count", "tunnels", is_count=True),
    "tunnel_count_v6": _MeasureSpec("count", "IPv6 tunnels", is_count=True),
    "memory_pct": _MeasureSpec("pct", "memory use", is_count=False),
    "cpu_pct": _MeasureSpec("pct", "CPU use", is_count=False),
    "cpu_core_temp": _MeasureSpec("celsius", "CPU core temperature", is_count=False),
    "handoff_queue_drops": _MeasureSpec(
        "count",
        "handoff queue drops",
        is_count=True,
        note=", as the device reported them",
    ),
    "route_count": _MeasureSpec("count", "routes", is_count=True),
    "route_count_v6": _MeasureSpec("count", "IPv6 routes", is_count=True),
    "nat_count": _MeasureSpec("count", "NAT entries", is_count=True),
    "flow_count": _MeasureSpec(
        "count", "open flows", is_count=True, metric="open_flows"
    ),
    "flow_util_pct": _MeasureSpec("pct", "flow table use", is_count=False),
    "tunnel_util_pct": _MeasureSpec("pct", "tunnel capacity use", is_count=False),
    "connected_edges": _MeasureSpec("count", "connected edges", is_count=True),
}
_NOT_ROLLED_UP: Final = frozenset({"handoff_queue_drops"})
type _Summary = Literal["min", "max", "mean"]


class _SummarySpec(NamedTuple):
    field: str
    word: str


_SUMMARIES: Final[Mapping[_Summary, _SummarySpec]] = {
    "min": _SummarySpec("min_", "Lowest"),
    "max": _SummarySpec("max_", "Highest"),
    "mean": _SummarySpec("average", "Mean"),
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
EDGE_HEALTH: Final = Output("edge", EDGE_IDENTITY)
GATEWAY_HEALTH: Final = Output("gateway", (GATEWAY_ID,))


_UNIT_SUFFIX: Final[Mapping[Unit, str]] = {
    "pct": ", in percent",
    "celsius": ", in degrees Celsius",
}


def _describe(spec: _MeasureSpec, lead: str, tail: str) -> str:
    subject = f"number of {spec.phrase}" if spec.is_count else spec.phrase
    unit = "" if spec.is_count else _UNIT_SUFFIX.get(spec.unit, "")
    text = f"{lead} {subject} {tail}{unit}{spec.note}.".strip()
    return text[0].upper() + text[1:]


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
        description=_describe(spec, _SUMMARIES[stat].word, "in the interval's samples"),
    )
    dtype = pl.Int64 if spec.is_count and not mean else pl.Float64
    return Col(with_stat_display(meta), dtype)


def _series_col(name: str) -> Col:
    spec = _MEASURES[name]
    meta = ColumnMeta(
        name=name,
        role="measure",
        unit=spec.unit,
        stat="last" if spec.is_count else None,
        agg="none" if name in _NOT_ROLLED_UP else "mean",
        metric=spec.metric or name,
        description=_describe(spec, "", "when the sample was stored"),
    )
    return Col(meta, pl.Int64 if spec.is_count else pl.Float64)


_TOTALS_MEASURES: Final[Mapping[str, Mapping[_Summary, Col]]] = {
    name: {stat: _summary_col(name, stat) for stat in _SUMMARIES} for name in _MEASURES
}
_SERIES_MEASURES: Final[Mapping[str, Col]] = {
    name: _series_col(name) for name in _MEASURES
}


def health_totals_measures(metrics: Sequence[StrEnum]) -> list[Col]:
    """The min, max and mean columns of each of *metrics*."""
    return [c for n in metric_columns(metrics) for c in _TOTALS_MEASURES[n].values()]


def health_series_measures(metrics: Sequence[StrEnum]) -> list[Col]:
    """The sample columns of *metrics*."""
    return [_SERIES_MEASURES[n] for n in metric_columns(metrics)]


def health_totals(subject: Output, measures: Sequence[Col]) -> Output:
    """The totals output of *subject*, its identity columns then *measures*."""
    return Output(subject.entity, (*subject.columns, SAMPLES, *measures))


def health_series(subject: Output, measures: Sequence[Col]) -> Output:
    """The series output of *subject*, its identity columns then *measures*."""
    return Output(subject.entity, (*subject.columns, TS, *measures))


@dataclass(frozen=True)
class HealthContext:
    """The request a health frame answers, and the entity and identity of its row."""

    subject: Output
    cells: Mapping[str, object]
    enterprise_id: int | None
    interval: ApiInterval
    source: Source
    warnings: Sequence[str] = ()


def health_totals_frame(
    result: EdgeStatusMetricsResult | GatewayStatusMetricsResult,
    metrics: Sequence[StrEnum],
    ctx: HealthContext,
) -> Frame:
    """One row for the entity, even when the VCO stored no sample."""
    row: dict[str, object] = {**ctx.cells, SAMPLES.name: value_or(result.total, None)}
    for name in metric_columns(metrics):
        summary = value_or(getattr(result, name), None)
        for stat, col in _TOTALS_MEASURES[name].items():
            field = _SUMMARIES[stat].field
            value = None if summary is None else getattr(summary, field)
            row[col.name] = cell_converter(col)(value)
    return totals_frame(
        [row],
        health_totals(ctx.subject, health_totals_measures(metrics)),
        enterprise_id=ctx.enterprise_id,
        source=ctx.source,
        interval=ctx.interval,
        warnings=ctx.warnings,
    )


def _span(
    points: Sequence[EdgeStatusSeriesPoint | GatewayStatusSeriesItem],
    interval: ApiInterval,
    warnings: Sequence[str],
) -> SeriesSpan:
    if not points:
        return series_span(
            [], interval.start, interval_end(interval), warnings=warnings
        )
    ends: list[datetime] = [value_or(p.end_time, p.start_time) for p in points]
    return SeriesSpan(
        interval_start=min(p.start_time for p in points),
        interval_end=max(ends),
        bucket_s=None,
        warnings=[IRREGULAR, *warnings],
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
        | {n: f(getattr(p, n)) for n, f in convert.items()}
        for p in ordered
    ]
    span = _span(ordered, ctx.interval, ctx.warnings)
    output = health_series(ctx.subject, measures)
    return declared_frame(
        rows,
        output.columns,
        kind="series",
        entity=output.entity,
        grain=[*ENTITY_KEYS[output.entity], TS.name],
        enterprise_id=ctx.enterprise_id,
        source=ctx.source,
        **span,
    )
