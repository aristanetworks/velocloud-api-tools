"""Rows from per-metric series: one series per metric, merged by sample time."""

from __future__ import annotations

from typing import TYPE_CHECKING, Protocol

import polars as pl

from pyvelo.core import value_or
from pyvelo.frames._helpers import camel_to_snake, float_cell, number_cell
from pyvelo.frames._time import Grid

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping, Sequence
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


def _text_cell(value: object) -> str | None:
    value = value_or(value, None)
    return None if value is None else str(value)


def cell_converter(col: Col) -> Callable[[object], object]:
    """The cell conversion for *col*'s dtype."""
    if col.dtype == pl.Int64:
        return number_cell
    if col.dtype == pl.Float64:
        return float_cell
    if col.dtype == pl.Utf8:
        return _text_cell
    raise TypeError(f"{col.name}: no series cell for {col.dtype}")


def metric_series_rows(
    entries: Sequence[tuple[Mapping[str, object], Sequence[MetricSeries]]],
    measures: Sequence[Col],
) -> tuple[list[dict[str, object]], list[Grid]]:
    """A row per entry and sample time, a cell per measure, and each series' grid."""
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
            grids.append(grid)
            for ts, value in zip(grid.timestamps(), s.data, strict=True):
                row = by_ts.setdefault(ts, {**cells, "ts": ts} | dict.fromkeys(convert))
                row[name] = convert[name](value)
        rows.extend(by_ts[ts] for ts in sorted(by_ts))
    return rows, grids
