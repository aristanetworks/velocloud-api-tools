"""Rows from per-metric series: one series per metric, merged by sample time."""

from __future__ import annotations

from typing import TYPE_CHECKING, Protocol

from pyvelo.frames._helpers import camel_to_snake, cell_converter
from pyvelo.frames._time import Grid, interval_end, series_span
from pyvelo.frames.columns import TS, Output, declared_frame
from pyvelo.frames.meta import ENTITY_KEYS

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping, Sequence
    from datetime import datetime

    from pyvelo.core import ApiInterval
    from pyvelo.core.entities import FrameEntity
    from pyvelo.frames.columns import Col
    from pyvelo.frames.frame import Frame
    from pyvelo.frames.meta import Source, Vantage


type MergeRows = Callable[[list[dict[str, object]]], list[dict[str, object]]]


class MetricSeries(Protocol):
    """One metric's samples, evenly spaced from its start."""

    @property
    def metric(self) -> str: ...
    @property
    def start_time(self) -> datetime: ...
    @property
    def tick_interval(self) -> float: ...
    @property
    def data(self) -> Sequence[object]: ...


def metric_series_rows(
    entries: Sequence[tuple[Mapping[str, object], Sequence[MetricSeries]]],
    measures: Sequence[Col],
) -> tuple[list[dict[str, object]], list[Grid]]:
    """A row per entry and sample time, a cell per measure, and each sampled grid."""
    convert = {m.name: cell_converter(m) for m in measures}
    rows: list[dict[str, object]] = []
    grids: list[Grid] = []
    for cells, series in entries:
        by_ts: dict[datetime, dict[str, object]] = {}
        for s in series:
            name = camel_to_snake(str(s.metric))
            if name not in convert:
                continue
            grid = Grid(s.start_time, s.tick_interval, len(s.data))
            if grid.count:
                grids.append(grid)
            for ts, value in zip(grid.timestamps(), s.data, strict=True):
                row = by_ts.setdefault(
                    ts, {**cells, TS.name: ts} | dict.fromkeys(convert)
                )
                row[name] = convert[name](value)
        rows.extend(by_ts[ts] for ts in sorted(by_ts))
    return rows, grids


def series_output(
    entity: FrameEntity, identity: Sequence[Col], measures: Sequence[Col]
) -> Output:
    """The output of a series of *entity*: its identity, ``ts`` and *measures*."""
    return Output(entity, (*identity, TS, *measures))


def metric_series_frame(  # noqa: PLR0913 (the parts of one frame)
    entries: Sequence[tuple[Mapping[str, object], Sequence[MetricSeries]]],
    output: Output,
    measures: Sequence[Col],
    *,
    enterprise_id: int | None,
    source: Source,
    vantage: Vantage,
    interval: ApiInterval,
    grain: Sequence[str] | None = None,
    warnings: Sequence[str] = (),
    merge_rows: MergeRows | None = None,
    expected_steps: int | None = None,
) -> Frame:
    """A series frame of *output*, a row per entry and sample time of *measures*."""
    rows, grids = metric_series_rows(entries, measures)
    span = series_span(
        grids, interval.start, interval_end(interval), expected_steps, warnings
    )
    keys = ENTITY_KEYS[output.entity] if grain is None else grain
    return declared_frame(
        rows if merge_rows is None else merge_rows(rows),
        output.columns,
        kind="series",
        entity=output.entity,
        grain=[*keys, TS.name],
        enterprise_id=enterprise_id,
        source=source,
        vantage=vantage,
        **span,
    )
