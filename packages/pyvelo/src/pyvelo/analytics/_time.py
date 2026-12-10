"""The 5-minute rollup grid of flow data: interval alignment and bucket sizes."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Final

from pydantic import MISSING

from pyvelo.analytics.meta import IRREGULAR
from pyvelo.core import ApiInterval

ROLLUP_MS: Final = 300_000
INTERVAL_ALIGNED: Final = "interval aligned to 5 minutes"
DEFAULT_MAX_SAMPLES: Final = 1024
_ROLLUP: Final = timedelta(milliseconds=ROLLUP_MS)

__all__ = [
    "INTERVAL_ALIGNED",
    "IRREGULAR",
    "ROLLUP_MS",
    "AlignedInterval",
    "Grid",
    "align_interval",
    "bucket_steps",
    "utc_now",
    "widen_to",
]


@dataclass(frozen=True)
class AlignedInterval:
    """An interval widened outward to whole 5-minute rollups."""

    start: datetime
    end: datetime
    changed: bool

    @property
    def api(self) -> ApiInterval:
        """The interval to send."""
        return ApiInterval(start=self.start, end=self.end)

    @property
    def steps(self) -> int:
        """The number of 5-minute rollups."""
        return (self.end - self.start) // _ROLLUP


def _floor(moment: datetime) -> datetime:
    return datetime.fromtimestamp(moment.timestamp() // 300 * 300, tz=UTC)


def utc_now() -> datetime:
    """The current time in UTC."""
    return datetime.now(UTC)


def align_interval(
    interval: ApiInterval, *, now: datetime | None = None
) -> AlignedInterval:
    """Floor the start and ceil the end to 5 minutes, in UTC; no end means *now*."""
    given = interval.end
    if given is MISSING:
        given = utc_now() if now is None else now
    start = interval.start.astimezone(UTC)
    end = given.astimezone(UTC)
    if end <= start:
        msg = "interval end must be after its start: swap them or widen the interval"
        raise ValueError(msg)
    aligned_start = _floor(start)
    aligned_end = _floor(end)
    if aligned_end < end:
        aligned_end += _ROLLUP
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
    return AlignedInterval(
        interval.start - pad * _ROLLUP,
        interval.end,
        changed=interval.changed or pad > 0,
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
            if self.tick_ms == expected_steps * ROLLUP_MS:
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
