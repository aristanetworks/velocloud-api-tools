"""Bucketed series: the hour-aligned, time-zone-aware grid, its columns and frames."""

from __future__ import annotations

import itertools
from dataclasses import dataclass
from datetime import UTC, date, datetime, time, timedelta
from typing import TYPE_CHECKING, Final
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from pydantic import MISSING

from pyvelo.core import DAY, HOUR, ceil_to, floor_to, utc_now
from pyvelo.frames.columns import UTC_TIMESTAMP, Col, Output, declared_frame
from pyvelo.frames.meta import ColumnMeta

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

    from pydantic import JsonValue

    from pyvelo.core import ApiInterval
    from pyvelo.frames.frame import Frame
    from pyvelo.frames.meta import AppliedFilter, Source, Vantage

SERIES_IN_FLIGHT: Final = 2
MAX_BUCKETS: Final = 200
MAX_SPAN: Final = timedelta(days=31)
INTERVAL_WIDENED: Final = "interval widened to whole hours"
INTERVAL_CUT: Final = (
    "interval cut at the last whole hour before now:"
    " the VCO cuts a range at now and refuses one under an hour"
)
_CLOCK_SLACK: Final = timedelta(minutes=5)

BUCKET_START: Final = Col(
    ColumnMeta(name="ts", role="time", agg="none", description="The bucket's start."),
    UTC_TIMESTAMP,
)
BUCKET_END: Final = Col(
    ColumnMeta(
        name="bucket_end",
        role="attribute",
        agg="none",
        description="The bucket's end; may differ from the bucket"
        " at the interval's edges and on DST days.",
    ),
    UTC_TIMESTAMP,
)

__all__ = [
    "BUCKET_END",
    "BUCKET_START",
    "INTERVAL_CUT",
    "INTERVAL_WIDENED",
    "MAX_BUCKETS",
    "MAX_SPAN",
    "SERIES_IN_FLIGHT",
    "Bucket",
    "BucketGrid",
    "bucket_cells",
    "bucket_grid",
    "bucket_series",
    "bucket_series_frame",
]


@dataclass(frozen=True)
class Bucket:
    """One bucket of a series, from *start* to *end* in UTC."""

    start: datetime
    end: datetime


@dataclass(frozen=True)
class BucketGrid:
    """The widened interval and its buckets; *widened* or *cut* when they changed it."""

    start: datetime
    end: datetime
    buckets: tuple[Bucket, ...]
    widened: bool
    cut: bool
    bucket: timedelta


def _zone(tz: str) -> ZoneInfo:
    try:
        return ZoneInfo(tz)
    except (ZoneInfoNotFoundError, ValueError) as exc:
        msg = f"tz: unknown time zone {tz!r}; give an IANA zone such as 'UTC'"
        raise ValueError(msg) from exc


def _local_times(bucket: timedelta) -> tuple[time, ...]:
    if bucket <= timedelta(0):
        msg = "bucket: must be positive; give whole days or hours dividing 24"
        raise ValueError(msg)
    if bucket % DAY == timedelta(0):
        return (time(0),)
    whole_hours = bucket % HOUR == timedelta(0)
    if bucket < DAY and whole_hours and DAY % bucket == timedelta(0):
        step = bucket // HOUR
        return tuple(time(hour) for hour in range(0, 24, step))
    msg = f"bucket: {bucket} is not whole days or 1, 2, 3, 4, 6, 8 or 12 hours"
    raise ValueError(msg)


def _boundaries(
    start: datetime,
    end: datetime,
    times: tuple[time, ...],
    day_step: int,
    zone: ZoneInfo,
) -> list[datetime]:
    """The UTC bucket boundaries strictly between *start* and *end*."""
    day: date = start.astimezone(zone).date()
    found: list[datetime] = []
    while True:
        for wall in times:
            moment = datetime.combine(day, wall, tzinfo=zone).astimezone(UTC)
            if moment >= end:
                return found
            if moment > (found[-1] if found else start):
                if moment.minute or moment.second:
                    msg = (
                        f"tz: {zone.key} puts a bucket boundary at {moment:%H:%M} UTC,"
                        " off the hour; give a zone with a whole-hour offset"
                    )
                    raise ValueError(msg)
                found.append(moment)
                if len(found) >= MAX_BUCKETS:
                    return found
        day += day_step * DAY


def bucket_grid(
    interval: ApiInterval,
    bucket: timedelta,
    tz: str,
    *,
    now: datetime | None = None,
) -> BucketGrid:
    """Widen *interval* to whole UTC hours, cut it before *now*, split it in *tz*."""
    if interval.end is MISSING:
        raise ValueError("interval: a series needs an end; give interval.end")
    if now is not None and now.tzinfo is None:
        raise ValueError("now: must carry a time zone; give an aware datetime")
    times = _local_times(bucket)
    zone = _zone(tz)
    raw_start = interval.start.astimezone(UTC)
    raw_end = interval.end.astimezone(UTC)
    if raw_end <= raw_start:
        msg = "interval: end must be after start; swap them or widen the interval"
        raise ValueError(msg)
    start = floor_to(raw_start, HOUR)
    end = ceil_to(raw_end, HOUR)
    if end - start > MAX_SPAN:
        msg = f"interval: {end - start} is over 31 days once widened to whole hours"
        raise ValueError(msg)
    widened = start != raw_start or end != raw_end
    last_hour = floor_to((now or utc_now()).astimezone(UTC) - _CLOCK_SLACK, HOUR)
    cut = end > last_hour
    if cut:
        end = last_hour
    if end <= start:
        msg = "interval: no whole hour before now; give an interval that has one"
        raise ValueError(msg)
    day_step = max(bucket // DAY, 1)
    found = _boundaries(start, end, times, day_step, zone)
    if len(found) >= MAX_BUCKETS:
        msg = (
            f"bucket: {bucket} gives more than {MAX_BUCKETS} buckets;"
            " give a larger bucket or a shorter interval"
        )
        raise ValueError(msg)
    edges = [start, *found, end]
    return BucketGrid(
        start=start,
        end=end,
        buckets=tuple(Bucket(a, b) for a, b in itertools.pairwise(edges)),
        widened=widened,
        cut=cut,
        bucket=bucket,
    )


def bucket_cells(span: Bucket) -> dict[str, object]:
    """The cells that place a row in bucket *span*."""
    return {BUCKET_START.name: span.start, BUCKET_END.name: span.end}


def bucket_series(output: Output) -> Output:
    """The output of *output*'s rows per bucket, led by the bucket's start and end."""
    return Output(output.entity, (BUCKET_START, BUCKET_END, *output.columns))


def bucket_series_frame(  # noqa: PLR0913 (the parts of one frame)
    rows: Sequence[Mapping[str, object]],
    output: Output,
    *,
    grid: BucketGrid,
    keys: Sequence[str],
    enterprise_id: int | None,
    source: Source,
    warnings: Sequence[str],
    vantage: Vantage | None = None,
    filters: AppliedFilter | None = None,
    others: dict[str, JsonValue] | None = None,
) -> Frame:
    """A series frame of *output* over *grid*, keyed by bucket start, then *keys*."""
    moved = [
        *([INTERVAL_WIDENED] if grid.widened else []),
        *([INTERVAL_CUT] if grid.cut else []),
    ]
    return declared_frame(
        rows,
        output.columns,
        kind="series",
        entity=output.entity,
        grain=[BUCKET_START.name, *keys],
        enterprise_id=enterprise_id,
        vantage=vantage,
        interval_start=grid.start,
        interval_end=grid.end,
        bucket_s=int(grid.bucket.total_seconds()),
        source=source,
        filters=filters,
        others=others,
        warnings=list(dict.fromkeys([*moved, *warnings])),
    )
