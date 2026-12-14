"""Rows from per-metric series: one series per metric, merged by sample time."""

from __future__ import annotations

from typing import TYPE_CHECKING, Protocol

from pyvelo.frames._helpers import camel_to_snake, cell_converter
from pyvelo.frames._time import Grid

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence
    from datetime import datetime

    from pyvelo.frames.columns import Col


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
                row = by_ts.setdefault(ts, {**cells, "ts": ts} | dict.fromkeys(convert))
                row[name] = convert[name](value)
        rows.extend(by_ts[ts] for ts in sorted(by_ts))
    return rows, grids
