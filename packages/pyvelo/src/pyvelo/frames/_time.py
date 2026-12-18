"""The grids edge series are sent on: interval alignment and sample widths.

A flow series comes back exact only on the VCO's grid for its data: 5 minutes
for recent data, whole UTC hours for samples of an hour or more or a start over
14 days ago, and whole UTC days for a start over 90 days ago. Link, path and
interface series keep 5-minute data at every age, but bucket it from the start
sent and set the tick to the span over maxSamples (default 1024), so they are
exact only on whole 5-minute steps.
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from enum import IntEnum
from typing import TYPE_CHECKING, Final, NamedTuple, TypedDict

from pyvelo.core import EPOCH, ApiInterval, value_or
from pyvelo.frames.meta import INTERVAL_AS_REQUESTED, IRREGULAR

if TYPE_CHECKING:
    from collections.abc import Sequence

STEP_MS: Final = 300_000
INTERVAL_ALIGNED: Final = "interval aligned to 5 minutes"
INTERVAL_ALIGNED_HOURS: Final = (
    "interval and sample width aligned to whole UTC hours,"
    " where the VCO's flow series are exact"
    " (samples of an hour or more, or a start over 14 days ago);"
    " the last sample may be partial"
)
INTERVAL_ALIGNED_DAYS: Final = (
    "interval and sample width aligned to whole UTC days,"
    " where the VCO's flow series are exact (a start over 90 days ago);"
    " the last sample may be partial"
)
DEFAULT_MAX_SAMPLES: Final = 1024
_STEP: Final = timedelta(milliseconds=STEP_MS)
_FINE_AGE: Final = timedelta(days=14)
_HOURLY_AGE: Final = timedelta(days=90)
_AGE_MARGIN: Final = timedelta(hours=1)

__all__ = [
    "INTERVAL_ALIGNED",
    "INTERVAL_ALIGNED_DAYS",
    "INTERVAL_ALIGNED_HOURS",
    "IRREGULAR",
    "STEP_MS",
    "AlignedInterval",
    "Granularity",
    "Grid",
    "SentGrid",
    "align_interval",
    "bucket_steps",
    "ceil_to",
    "common_grid",
    "five_minute_grid",
    "floor_to",
    "sample_grid",
    "series_span",
    "utc_now",
    "widen_to",
]


class Granularity(IntEnum):
    """A grid of whole 5-minute steps that flow series are sent on."""

    FIVE_MINUTES = 1
    HOUR = 12
    DAY = 288

    @property
    def size(self) -> timedelta:
        """The length of one grid step."""
        return self * _STEP

    @property
    def note(self) -> str:
        """The warning for an interval aligned to this grid."""
        return _NOTES[self]


_NOTES: Final = {
    Granularity.FIVE_MINUTES: INTERVAL_ALIGNED,
    Granularity.HOUR: INTERVAL_ALIGNED_HOURS,
    Granularity.DAY: INTERVAL_ALIGNED_DAYS,
}


@dataclass(frozen=True)
class AlignedInterval:
    """An interval widened outward to whole steps of its *granularity*."""

    start: datetime
    end: datetime
    changed: bool
    granularity: Granularity = Granularity.FIVE_MINUTES

    @property
    def api(self) -> ApiInterval:
        """The interval to send."""
        return ApiInterval(start=self.start, end=self.end)

    @property
    def steps(self) -> int:
        """The number of 5-minute steps."""
        return (self.end - self.start) // _STEP


def floor_to(moment: datetime, size: timedelta) -> datetime:
    """*moment* moved back to a whole multiple of *size* since the Unix epoch."""
    return moment - (moment - EPOCH) % size


def ceil_to(moment: datetime, size: timedelta) -> datetime:
    """*moment* moved on to a whole multiple of *size* since the Unix epoch."""
    floored = floor_to(moment, size)
    return floored if floored == moment else floored + size


def utc_now() -> datetime:
    """The current time in UTC."""
    return datetime.now(UTC)


def interval_end(interval: ApiInterval) -> datetime:
    """*interval*'s end, or now when it has none."""
    return value_or(interval.end, None) or utc_now()


def align_interval(
    interval: ApiInterval, *, now: datetime | None = None
) -> AlignedInterval:
    """Floor the start and ceil the end to 5 minutes, in UTC; no end means *now*."""
    start = interval.start.astimezone(UTC)
    end = (value_or(interval.end, None) or now or utc_now()).astimezone(UTC)
    if end <= start:
        msg = "interval end must be after its start: swap them or widen the interval"
        raise ValueError(msg)
    aligned_start = floor_to(start, _STEP)
    aligned_end = ceil_to(end, _STEP)
    return AlignedInterval(
        aligned_start,
        aligned_end,
        changed=aligned_start != start or aligned_end != end,
    )


def bucket_steps(steps: int, max_samples: int | None) -> int:
    """The fewest 5-minute steps per sample that leave at most *max_samples* samples."""
    limit = DEFAULT_MAX_SAMPLES if max_samples is None else max_samples
    if limit < 1:
        msg = "max_samples must be at least 1: give a positive count or None"
        raise ValueError(msg)
    if steps < 1:
        msg = "steps must be at least 1: give an interval of at least 5 minutes"
        raise ValueError(msg)
    return -(-steps // limit)


def widen_to(interval: AlignedInterval, k: int) -> AlignedInterval:
    """Move *interval*'s start earlier so its steps are a whole number of *k*."""
    if k < 1:
        msg = "k must be at least 1: give a positive number of 5-minute steps"
        raise ValueError(msg)
    pad = -interval.steps % k
    return replace(
        interval,
        start=interval.start - pad * _STEP,
        changed=interval.changed or pad > 0,
    )


def _snap(interval: AlignedInterval, granularity: Granularity) -> AlignedInterval:
    start = floor_to(interval.start, granularity.size)
    end = ceil_to(interval.end, granularity.size)
    moved = start != interval.start or end != interval.end
    return AlignedInterval(start, end, interval.changed or moved, granularity)


def _granularity(start: datetime, width_steps: int, now: datetime) -> Granularity:
    age = now - start + _AGE_MARGIN
    if age > _HOURLY_AGE:
        return Granularity.DAY
    if age > _FINE_AGE or width_steps >= Granularity.HOUR:
        return Granularity.HOUR
    return Granularity.FIVE_MINUTES


class SentGrid(NamedTuple):
    """The interval to send and its 5-minute steps per sample."""

    interval: AlignedInterval
    steps: int

    @property
    def max_samples(self) -> int:
        """The sample count to send."""
        return self.interval.steps // self.steps

    @property
    def warnings(self) -> list[str]:
        """The note for an interval that moved, else none."""
        return [self.interval.granularity.note] if self.interval.changed else []


def _on_grid(
    interval: AlignedInterval, granularity: Granularity, max_samples: int | None
) -> SentGrid:
    snapped = _snap(interval, granularity)
    fewest = bucket_steps(snapped.steps, max_samples)
    steps = -(-fewest // granularity) * granularity
    sent = widen_to(snapped, steps)
    return SentGrid(replace(sent, changed=sent.changed or steps != fewest), steps)


def sample_grid(
    interval: AlignedInterval, max_samples: int | None, *, now: datetime | None = None
) -> SentGrid:
    """The interval to send on the VCO's flow grid, and 5-minute steps per sample."""
    moment = now or utc_now()
    granularity = Granularity.FIVE_MINUTES
    while True:
        grid = _on_grid(interval, granularity, max_samples)
        needed = _granularity(grid.interval.start, grid.steps, moment)
        if needed <= granularity:
            return grid
        granularity = needed


def five_minute_grid(
    interval: ApiInterval, max_samples: int | None, *, now: datetime | None = None
) -> SentGrid:
    """*interval* on whole 5-minute steps, with at most *max_samples* samples."""
    return _on_grid(
        align_interval(interval, now=now), Granularity.FIVE_MINUTES, max_samples
    )


@dataclass(frozen=True)
class Grid:
    """An evenly spaced run of *count* samples of *tick_ms* from *start*."""

    start: datetime
    tick_ms: float
    count: int

    @property
    def end(self) -> datetime:
        """The end of the last sample."""
        return self.start + timedelta(milliseconds=self.count * self.tick_ms)

    def bucket_s(self, expected_steps: int | None) -> int | None:
        """The bucket in seconds when the tick matches, else ``None``."""
        if expected_steps is not None:
            if self.tick_ms == expected_steps * STEP_MS:
                return expected_steps * 300
            return None
        if self.tick_ms > 0 and self.tick_ms % 1000 == 0:
            return int(self.tick_ms // 1000)
        return None

    def timestamps(self) -> list[datetime]:
        """The UTC start of every sample."""
        start = self.start.astimezone(UTC)
        return [
            start + timedelta(milliseconds=i * self.tick_ms) for i in range(self.count)
        ]


def common_grid(grids: Sequence[Grid]) -> Grid | None:
    """The grid all series share, to the longest: the VCO omits an empty last sample."""
    if not grids:
        return None
    first = grids[0]
    if any((g.start, g.tick_ms) != (first.start, first.tick_ms) for g in grids):
        return None
    return replace(first, count=max(g.count for g in grids))


class SeriesSpan(TypedDict):
    """The ``FrameMeta`` fields a series frame takes from its grids."""

    interval_start: datetime
    interval_end: datetime
    bucket_s: int | None
    warnings: list[str]


def series_span(
    grids: Sequence[Grid],
    start: datetime,
    end: datetime,
    expected_steps: int | None = None,
    warnings: Sequence[str] = (),
) -> SeriesSpan:
    """The span and bucket of *grids*, or *start* to *end* as asked without any."""
    if not grids:
        bucket = None if expected_steps is None else expected_steps * STEP_MS // 1000
        irregular = [IRREGULAR] if bucket is None else []
        return SeriesSpan(
            interval_start=start,
            interval_end=end,
            bucket_s=bucket,
            warnings=[INTERVAL_AS_REQUESTED, *irregular, *warnings],
        )
    common = common_grid(grids)
    bucket = None if common is None else common.bucket_s(expected_steps)
    return SeriesSpan(
        interval_start=min(g.start for g in grids),
        interval_end=max(g.end for g in grids),
        bucket_s=bucket,
        warnings=[*([IRREGULAR] if bucket is None else []), *warnings],
    )
