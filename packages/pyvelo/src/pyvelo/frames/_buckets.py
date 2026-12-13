"""The bucket grid of a link insights series: hour-aligned, time-zone-aware buckets."""

from __future__ import annotations

import itertools
from dataclasses import dataclass
from datetime import UTC, date, datetime, time, timedelta
from typing import TYPE_CHECKING, Final
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from pydantic import MISSING

from pyvelo.frames._time import utc_now

if TYPE_CHECKING:
    from pyvelo.core import ApiInterval

MAX_BUCKETS: Final = 200
MAX_SPAN: Final = timedelta(days=31)
INTERVAL_WIDENED: Final = "interval widened to whole hours"
INTERVAL_CUT: Final = (
    "interval cut at the last whole hour before now:"
    " the VCO cuts a range at now and refuses one under an hour"
)
_HOUR: Final = timedelta(hours=1)
_CLOCK_SLACK: Final = timedelta(minutes=5)
_DAY: Final = timedelta(days=1)

__all__ = [
    "INTERVAL_CUT",
    "INTERVAL_WIDENED",
    "MAX_BUCKETS",
    "MAX_SPAN",
    "Bucket",
    "BucketGrid",
    "bucket_grid",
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


def _floor_hour(moment: datetime) -> datetime:
    return moment.replace(minute=0, second=0, microsecond=0)


def _ceil_hour(moment: datetime) -> datetime:
    floored = _floor_hour(moment)
    return floored if floored == moment else floored + _HOUR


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
    if bucket % _DAY == timedelta(0):
        return (time(0),)
    whole_hours = bucket % _HOUR == timedelta(0)
    if bucket < _DAY and whole_hours and _DAY % bucket == timedelta(0):
        step = bucket // _HOUR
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
        day += day_step * _DAY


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
    start = _floor_hour(raw_start)
    end = _ceil_hour(raw_end)
    if end - start > MAX_SPAN:
        msg = f"interval: {end - start} is over 31 days once widened to whole hours"
        raise ValueError(msg)
    widened = start != raw_start or end != raw_end
    last_hour = _floor_hour((now or utc_now()).astimezone(UTC) - _CLOCK_SLACK)
    cut = end > last_hour
    if cut:
        end = last_hour
    if end <= start:
        msg = "interval: no whole hour before now; give an interval that has one"
        raise ValueError(msg)
    day_step = max(bucket // _DAY, 1)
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
