"""Whole units of time, times moved to a grid, and the current time in UTC."""

from datetime import UTC, datetime, timedelta
from typing import Final

from .base import EPOCH

SECOND: Final = timedelta(seconds=1)
HOUR: Final = timedelta(hours=1)
DAY: Final = timedelta(days=1)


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


def as_utc(when: datetime) -> datetime:
    """*when* in UTC; refuses a time with no time zone."""
    if when.tzinfo is None:
        raise ValueError(f"a time needs a time zone, got {when!r}: give an aware one")
    return when.astimezone(UTC)
