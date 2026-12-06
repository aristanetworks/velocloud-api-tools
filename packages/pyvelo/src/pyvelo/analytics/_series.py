from __future__ import annotations

from datetime import UTC, datetime
from functools import lru_cache
from typing import TYPE_CHECKING, Any

import polars as pl
from pydantic import MISSING

from pyvelo.analytics._helpers import get_field, is_other_bucket
from pyvelo.analytics.frame import MetricFrame

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable, Iterator, Sequence

    from pyvelo.client.schemas.metrics import (
        SdwanEdgePeerPathLink,
        SdwanEdgePeerPathSeriesItem,
    )
    from pyvelo.core.base import VcoModel

# An epoch timestamp above this is in milliseconds: 1e12 ms is in 2001, while
# 1e12 s is tens of thousands of years away.
_EPOCH_MILLIS_ABOVE = 1e12


def denormalize_timeseries(
    items: Sequence[VcoModel | dict[str, Any]],
    group_key: str,
    group_field: str = "name",
    timeseries_field: str = "series",
    *,
    drop_other_bucket: bool = True,
) -> MetricFrame:
    """Convert structured time-series responses into flat rows.

    Within each group, align metrics by timestamp and leave missing samples null.

    Takes items shaped like::

        [
            {name: "app1", time_series: [
                {metric: "bytesRx", start_time: ..., tick_interval: 300000,
                 data: [1,2,3]},
                {metric: "bytesTx", start_time: ..., tick_interval: 300000,
                 data: [4,5,6]},
            ]},
            ...
        ]

    And produces flat rows::

        [
            {timestamp: ..., name: "app1", bytes_rx: 1, bytes_tx: 4},
            {timestamp: ..., name: "app1", bytes_rx: 2, bytes_tx: 5},
            ...
        ]
    """

    def groups() -> Iterator[_SeriesGroup]:
        for item in items:
            name = get_field(item, group_field)
            if not drop_other_bucket or not is_other_bucket(name):
                series = get_field(item, timeseries_field) or ()
                yield (name,), _read_series(series)

    return _series_frame([group_key], groups())


type _Grid = tuple[float, float, int]
type _Values = list[float | None]
type _Metrics = dict[str, tuple[_Grid, _Values]]
type _SeriesGroup = tuple[tuple[Any, ...], _Metrics]

_ENDPOINT_FIELDS = ("link_logical_id", "link_name", "device_logical_id", "device_name")
_PATH_COLUMNS = (
    "path",
    *(f"{side}_{field}" for side in ("src", "dst") for field in _ENDPOINT_FIELDS),
)


def _endpoint_fields(endpoint: SdwanEdgePeerPathLink) -> tuple[str | None, ...]:
    link_id = endpoint.link_logical_id
    device_id = endpoint.device_logical_id
    return (
        None if link_id is None or link_id is MISSING else str(link_id),
        None if endpoint.link_name is MISSING else endpoint.link_name,
        None if device_id is None or device_id is MISSING else str(device_id),
        None if endpoint.device_name is MISSING else endpoint.device_name,
    )


def denormalize_peer_path_series(
    items: Sequence[SdwanEdgePeerPathSeriesItem],
) -> MetricFrame:
    """Align typed peer-path samples and retain both endpoints in the frame."""

    def groups() -> Iterator[_SeriesGroup]:
        for item in items:
            if not item.time_series:
                continue
            source = _endpoint_fields(item.source)
            destination = _endpoint_fields(item.destination)
            src = next((field for field in source if field), None)
            dst = next((field for field in destination if field), None)
            label = f"{src or '?'} -> {dst or '?'}" if src or dst else None
            metrics = {
                _camel_to_snake(str(ts.metric)): (
                    (_to_millis(ts.start_time), ts.tick_interval, len(ts.data)),
                    ts.data,
                )
                for ts in item.time_series
            }
            yield (label, *source, *destination), metrics

    return _series_frame(_PATH_COLUMNS, groups())


def _read_series(series: Iterable[VcoModel | dict[str, Any]]) -> _Metrics:
    metrics: _Metrics = {}
    for ts in series:
        metric = get_field(ts, "metric")
        data = get_field(ts, "data")
        if metric is not None and data is not None:
            start = _to_millis(get_field(ts, "start_time"))
            tick = get_field(ts, "tick_interval")
            metrics[_camel_to_snake(str(metric))] = ((start, tick, len(data)), data)
    return metrics


def _timestamps(grid: _Grid) -> list[datetime]:
    start, tick, count = grid
    return [
        datetime.fromtimestamp((start + i * tick) / 1000, tz=UTC) for i in range(count)
    ]


def _align(
    metrics: _Metrics, timestamps_for: Callable[[_Grid], list[datetime]]
) -> tuple[list[datetime], dict[str, _Values]]:
    grids: dict[_Grid, list[datetime]] = {}
    for grid, _ in metrics.values():
        if grid not in grids:
            grids[grid] = timestamps_for(grid)

    if len(grids) == 1:
        grid, times = next(iter(grids.items()))
        # Millisecond steps are strictly increasing at datetime precision.
        if grid[1] >= 1:
            return times, {name: data for name, (_, data) in metrics.items()}

    times = sorted(
        {timestamp for grid_times in grids.values() for timestamp in grid_times}
    )
    positions = {timestamp: index for index, timestamp in enumerate(times)}
    aligned: dict[str, _Values] = {}
    for name, (grid, data) in metrics.items():
        values: _Values = [None] * len(times)
        for timestamp, value in zip(grids[grid], data, strict=True):
            values[positions[timestamp]] = value
        aligned[name] = values
    return times, aligned


def _series_frame(
    group_columns: Sequence[str], groups: Iterable[_SeriesGroup]
) -> MetricFrame:
    # Reuse common grids across groups without retaining every irregular grid.
    timestamps_for = lru_cache(maxsize=8)(_timestamps)
    timestamps: list[datetime] = []
    metadata: dict[str, list[Any]] = {name: [] for name in group_columns}
    metric_columns: dict[str, _Values] = {}
    for group, metrics in groups:
        times, aligned = _align(metrics, timestamps_for)
        previous = len(timestamps)
        count = len(times)
        timestamps.extend(times)

        for column, value in zip(metadata.values(), group, strict=True):
            column.extend([value] * count)

        for name, values in aligned.items():
            if name not in metric_columns:
                metric_columns[name] = [None] * previous
            metric_columns[name].extend(values)
        for name in metric_columns.keys() - aligned.keys():
            metric_columns[name].extend([None] * count)

    columns = ["timestamp", *group_columns, *sorted(metric_columns)]
    if not timestamps:
        return MetricFrame(columns=columns, rows=[])
    return MetricFrame.from_polars(
        pl.DataFrame(
            {
                "timestamp": timestamps,
                **metadata,
                **{name: metric_columns[name] for name in sorted(metric_columns)},
            }
        )
    )


def denormalize_flat_series(
    points: list[VcoModel | dict[str, Any]],
    metric_fields: list[str],
) -> MetricFrame:
    """Convert flat series points (like edge/gateway status series) into rows.

    These responses have shape::

        {series: [{start_time: ..., cpu_pct: 5.0, memory_pct: 30.0}, ...]}

    Each point is already a flat row keyed by start_time.
    """
    if not points:
        return MetricFrame(columns=["timestamp", *metric_fields], rows=[])

    rows: list[dict[str, Any]] = []
    for point in points:
        start_time = get_field(point, "start_time")
        row: dict[str, Any] = {
            "timestamp": _to_datetime(start_time),
        }
        for field in metric_fields:
            row[field] = get_field(point, field)
        rows.append(row)

    return MetricFrame(columns=["timestamp", *metric_fields], rows=rows)


def _to_millis(value: Any) -> float:
    if isinstance(value, (int, float)):
        if value > _EPOCH_MILLIS_ABOVE:
            return float(value)
        return float(value) * 1000
    if isinstance(value, datetime):
        return value.timestamp() * 1000
    if hasattr(value, "timestamp"):
        return value.timestamp() * 1000
    return 0.0


def _to_datetime(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        return value
    if isinstance(value, (int, float)):
        if value > _EPOCH_MILLIS_ABOVE:
            return datetime.fromtimestamp(value / 1000, tz=UTC)
        return datetime.fromtimestamp(value, tz=UTC)
    if hasattr(value, "timestamp"):
        return datetime.fromtimestamp(value.timestamp(), tz=UTC)
    return None


@lru_cache(maxsize=128)
def _camel_to_snake(name: str) -> str:
    result: list[str] = []
    for i, c in enumerate(name):
        if c.isupper():
            if (i > 0 and not name[i - 1].isupper()) or (
                i > 0
                and i + 1 < len(name)
                and name[i - 1].isupper()
                and not name[i + 1].isupper()
            ):
                result.append("_")
            result.append(c.lower())
        else:
            result.append(c)
    return "".join(result)
