"""QoE frames: link quality per link, traffic type and sample, in long form."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Final

import polars as pl
from pydantic import MISSING

from pyvelo.analytics._flow_columns import TS, link_identity_cells
from pyvelo.analytics._link_insights import (
    INTERVAL_AS_REQUESTED,
    LINK_IDENTITY_COLUMNS,
    STAGES,
    TRAFFIC_TYPE,
)
from pyvelo.analytics._time import IRREGULAR, Grid, utc_now
from pyvelo.analytics.columns import Col, declared_frame
from pyvelo.analytics.meta import ColumnMeta, Facets, Vantage
from pyvelo.client.enums.link_quality import QualityState, TrafficType

if TYPE_CHECKING:
    from collections.abc import Mapping

    from pyvelo.analytics._names import Names
    from pyvelo.analytics.frame import MetricFrame
    from pyvelo.analytics.meta import Source, Stage
    from pyvelo.client.schemas.link_quality import (
        GetLinkQualityEventsResult,
        LinkQualityData,
        LinkQualitySample,
    )
    from pyvelo.core import ApiInterval


@dataclass(frozen=True)
class QoeContext:
    """The request a QoE frame answers."""

    enterprise_id: int | None
    edge_id: int
    interval: ApiInterval
    source: Source


def _quality(stage: Stage) -> Col:
    meta = ColumnMeta(
        name=f"quality_{stage}",
        role="measure",
        agg="none",
        metric="quality",
        facets=Facets(stage=stage),
        description=f"The sample's quality state {stage} remediation, such as GREEN.",
    )
    return Col(meta, pl.Utf8)


def _score(name: str, description: str, defined_at: list[str] | None) -> Col:
    meta = ColumnMeta(
        name=name,
        role="measure",
        unit="score",
        agg="none",
        defined_at=defined_at,
        description=description,
    )
    return Col(meta, pl.Float64)


_LINK_KEY: Final = ["enterprise_id", "edge_id", "link_id", "link_internal_id"]
_GRAIN: Final = [*_LINK_KEY, "traffic_type", "ts"]

QOE_SERIES_COLUMNS: Final[tuple[Col, ...]] = (
    *LINK_IDENTITY_COLUMNS,
    TRAFFIC_TYPE,
    TS,
    *(_quality(stage) for stage in STAGES),
    _score(
        "score",
        "The link's QoE score for the traffic type over the interval, 0 to 10.",
        [*_LINK_KEY, "traffic_type"],
    ),
    _score(
        "sample_score",
        "The sample's QoE score for the traffic type, 0 to 10; with individual scores.",
        None,
    ),
)


def _ms(timestamp: int) -> datetime:
    return datetime.fromtimestamp(timestamp / 1000, tz=UTC)


def _state(states: Mapping[TrafficType, QualityState], kind: TrafficType) -> str | None:
    state = states.get(kind)
    return None if state is None else QualityState(state).name


def _sample_rows(
    sample: LinkQualitySample,
    data: LinkQualityData,
    cells: Mapping[str, object],
    *,
    individual_scores: bool,
) -> list[dict[str, object]]:
    before = {} if sample.before is MISSING else sample.before
    after = sample.after
    scores = {} if data.score is MISSING else data.score
    sample_scores = (
        {} if not individual_scores or sample.score is MISSING else sample.score
    )
    kinds = sorted({*before, *after})
    return [
        {
            **cells,
            "traffic_type": TrafficType(kind).name,
            "ts": _ms(sample.timestamp),
            "quality_before": _state(before, kind),
            "quality_after": _state(after, kind),
            "score": scores.get(kind),
            "sample_score": sample_scores.get(str(int(kind))),
        }
        for kind in kinds
    ]


def _link_cells(internal_id: str, ctx: QoeContext, names: Names) -> dict[str, object]:
    link = names.link(internal_id)
    edge = names.edge_by_id(ctx.edge_id)
    cells: dict[str, object] = {c.name: None for c in LINK_IDENTITY_COLUMNS}
    return (
        cells
        | link_identity_cells(link, edge)
        | {
            "enterprise_id": ctx.enterprise_id,
            "edge_id": ctx.edge_id,
            "link_internal_id": internal_id,
        }
    )


def _regular(runs: list[tuple[list[LinkQualitySample], int | None]]) -> Grid | None:
    lengths = {length for _, length in runs}
    length = lengths.pop() if len(lengths) == 1 else None
    if length is None:
        return None
    grids = [Grid(_ms(s[0].timestamp), length, len(s)) for s, _ in runs]
    on_grid = all(
        [_ms(sample.timestamp) for sample in samples] == grid.timestamps()
        for grid, (samples, _) in zip(grids, runs, strict=True)
    )
    return grids[0] if on_grid else None


def _time_meta(
    entries: Mapping[str, LinkQualityData], ctx: QoeContext
) -> tuple[dict[str, object], list[str]]:
    runs = [
        (data.timeseries, None if data.sample_length is MISSING else data.sample_length)
        for data in entries.values()
        if data.timeseries is not MISSING and data.timeseries
    ]
    if not runs:
        end = ctx.interval.end
        meta: dict[str, object] = {
            "interval_start": ctx.interval.start,
            "interval_end": utc_now() if end is MISSING else end,
            "bucket_s": None,
        }
        return meta, [INTERVAL_AS_REQUESTED, IRREGULAR]
    grid = _regular(runs)
    bucket = None if grid is None else grid.bucket_s(None)
    meta = {
        "interval_start": min(_ms(s[0].timestamp) for s, _ in runs),
        "interval_end": max(
            _ms(s[-1].timestamp) + timedelta(milliseconds=n or 0) for s, n in runs
        ),
        "bucket_s": bucket,
    }
    return meta, [] if bucket is not None else [IRREGULAR]


def qoe_frame(
    result: GetLinkQualityEventsResult,
    *,
    ctx: QoeContext,
    names: Names,
    individual_scores: bool,
) -> MetricFrame:
    """One row per link, traffic type and sample; ``overallLinkQuality`` is no row."""
    entries = result.link_entries
    rows: list[dict[str, object]] = []
    for internal_id, data in entries.items():
        if data.timeseries is MISSING:
            continue
        cells = _link_cells(internal_id, ctx, names)
        for sample in data.timeseries:
            rows.extend(
                _sample_rows(sample, data, cells, individual_scores=individual_scores)
            )
    meta, warnings = _time_meta(entries, ctx)
    return declared_frame(
        rows,
        QOE_SERIES_COLUMNS,
        kind="series",
        entity="link",
        grain=_GRAIN,
        enterprise_id=ctx.enterprise_id,
        source=ctx.source,
        vantage=Vantage(entity="edge", id=ctx.edge_id),
        warnings=[*warnings, *names.warnings],
        **meta,
    )
