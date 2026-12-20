"""The age bracket of a VCO's enterprise events, and its cache on the client.

- recent row: an event younger than the retention age; ``event/getEnterpriseEvents``
  returns it with a positive ``id``.
- archived row: an event older than the retention age; it comes back with no ``id``.
- retention age: the age that separates recent rows from archived rows, the same
  for every enterprise of a VCO.
- age bracket: what the events read so far show of the retention age.
"""

import math
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import StrEnum
from typing import Final

import httpx2
from anyio import Lock
from pydantic import MISSING, ValidationError

from pyvelo.client.exceptions import (
    VcoApiError,
    VcoHttpError,
    VcoOperationError,
    VcoRateLimitError,
)
from pyvelo.client.schemas.event import GetEnterpriseEventsItem
from pyvelo.core import DAY, HOUR, SECOND, floor_to

type ProbeReader = Callable[
    [datetime, datetime], Awaitable[Sequence[GetEnterpriseEventsItem]]
]
"""Reads one page of the enterprise's events whose ``eventTime`` is in a window."""

_FIXED_AGES: Final = tuple(
    timedelta(days=days)
    for days in (30, 29, 31, 27, 33, 15, 45, 7, 60, 1, 90, 0.25, 180, 365)
)
CLOCK_MARGIN: Final = timedelta(seconds=60)
"""How far the VCO's clock may be from this machine's."""
READ_ERRORS: Final = (
    VcoApiError,
    VcoOperationError,
    VcoHttpError,
    VcoRateLimitError,
    httpx2.NetworkError,
    httpx2.ProtocolError,
    ValidationError,
)
"""Recoverable event read failures. Transport timeouts must halt further probes."""
NO_EVIDENCE_AGE: Final = timedelta(days=7)
"""The retention age a poll assumes when no row read shows a younger one."""
_NO_REUSE: Final = timedelta(0)
_BRACKET_FRACTIONS: Final = (1 / 2, 1 / 4, 3 / 4, 1 / 8, 3 / 8, 5 / 8, 7 / 8)


def is_recent(row: GetEnterpriseEventsItem) -> bool:
    """Whether *row* is a recent row: the newest-first read gave it a positive id."""
    return row.id_ is not MISSING and row.id_ > 0


@dataclass(frozen=True, slots=True)
class AgeBracket:
    """The retention age lies strictly between ``lower`` and ``upper``."""

    lower: timedelta
    """The retention age is greater than this: the oldest recent row's age, less the
    clock margin."""
    upper: timedelta | None
    """The retention age is less than this: the youngest archived row's age, plus the
    clock margin; None when no archived row was seen."""
    likely_days: int | None
    """The one whole number of days in the bracket, when exactly one fits."""

    def oldest_recent(self, deadline: datetime) -> datetime:
        """The oldest event time whose rows are surely recent rows up to *deadline*."""
        return deadline + CLOCK_MARGIN - self.lower


class NoBracket(StrEnum):
    """Why an estimate gave no age bracket."""

    UNKNOWN = "unknown"
    """No recent row was read, and an archived row younger than ``NO_EVIDENCE_AGE``
    was, or the bounds crossed."""
    NO_ROWS = "no rows"
    """Every window read was empty."""
    OLD_ROWS_ONLY = "old rows only"
    """Every row read was an archived row older than ``NO_EVIDENCE_AGE``."""

    @property
    def is_evidence(self) -> bool:
        """Whether the outcome holds for the VCO, rather than for the rows read."""
        return self is NoBracket.UNKNOWN


type AgeEstimate = AgeBracket | NoBracket


def _next_age(
    lower: timedelta | None, upper: timedelta | None, tried: set[int]
) -> timedelta | None:
    if lower is not None and upper is not None:
        candidates = [lower + (upper - lower) * f for f in _BRACKET_FRACTIONS]
    else:
        candidates = [
            age
            for age in _FIXED_AGES
            if (lower is None or age > lower) and (upper is None or age < upper)
        ]
    return next((age for age in candidates if round(age / HOUR) not in tried), None)


@dataclass(slots=True)
class _Bounds:
    lower: timedelta | None = None
    upper: timedelta | None = None
    seen_rows: bool = False

    def fold(
        self,
        rows: Sequence[GetEnterpriseEventsItem],
        *,
        sent: datetime,
        received: datetime,
        margin: timedelta,
    ) -> None:
        for row in rows:
            self.seen_rows = True
            if row.id_ is MISSING:
                newer = received + margin - row.event_time
                self.upper = newer if self.upper is None else min(self.upper, newer)
            elif is_recent(row):
                older = sent - margin - row.event_time
                self.lower = older if self.lower is None else max(self.lower, older)

    def crossed(self) -> bool:
        return (
            self.lower is not None
            and self.upper is not None
            and self.lower > self.upper
        )

    def one_whole_day(self) -> int | None:
        if self.lower is None or self.upper is None:
            return None
        first = math.floor(self.lower / DAY) + 1
        return first if first == math.ceil(self.upper / DAY) - 1 else None

    def estimate(self) -> AgeEstimate:
        if not self.seen_rows:
            return NoBracket.NO_ROWS
        if self.crossed():
            return NoBracket.UNKNOWN
        if self.lower is None:
            if self.upper is not None and self.upper > NO_EVIDENCE_AGE:
                return NoBracket.OLD_ROWS_ONLY
            return NoBracket.UNKNOWN
        return AgeBracket(self.lower, self.upper, self.one_whole_day())


async def estimate_age_bracket(
    read_page: ProbeReader,
    *,
    clock: Callable[[], datetime],
    budget: int = 24,
    margin: timedelta = CLOCK_MARGIN,
) -> AgeEstimate:
    """Bracket the retention age with at most *budget* one-day windows of events."""
    bounds = _Bounds()
    tried: set[int] = set()
    for _ in range(budget):
        age = _next_age(bounds.lower, bounds.upper, tried)
        if age is None:
            break
        tried.add(round(age / HOUR))
        sent = floor_to(clock(), SECOND)
        center = floor_to(sent - age, SECOND)
        rows = await read_page(center - DAY / 2, min(center + DAY / 2, sent))
        bounds.fold(rows, sent=sent, received=clock(), margin=margin)
        if bounds.crossed() or bounds.one_whole_day() is not None:
            break
    return bounds.estimate()


@dataclass(frozen=True, slots=True)
class _NoEvidence:
    outcome: NoBracket
    at: datetime


class EventAgeCache:
    """A client's age bracket: estimated once, then kept for the client's lifetime."""

    __slots__: tuple[str, ...] = (
        "_kept",
        "_last",
        "_lock",
        "_no_evidence",
        "_runs",
    )

    def __init__(self) -> None:
        """A cache with no estimate yet."""
        self._lock: Lock = Lock(fast_acquire=True)
        self._kept: AgeEstimate | None = None
        self._no_evidence: _NoEvidence | None = None
        self._last: AgeEstimate | Exception = NoBracket.NO_ROWS
        self._runs: int = 0

    async def estimate(
        self,
        run_estimate: Callable[[], Awaitable[AgeEstimate]],
        *,
        now: datetime,
        reuse_no_evidence_for: timedelta = _NO_REUSE,
    ) -> AgeEstimate:
        """The kept estimate, else one from *run_estimate*, shared by waiting callers.

        A failed read raises and is not kept; no evidence is reused for a while.
        """
        runs_before = self._runs
        async with self._lock:
            if self._runs != runs_before:
                return self._shared()
            if self._kept is not None:
                return self._kept
            if (
                self._no_evidence is not None
                and now - self._no_evidence.at < reuse_no_evidence_for
            ):
                return self._no_evidence.outcome
            try:
                outcome = await run_estimate()
            except READ_ERRORS as error:
                self._runs += 1
                self._last = error
                raise
            self._runs += 1
            self._last = outcome
            if isinstance(outcome, NoBracket) and not outcome.is_evidence:
                self._no_evidence = _NoEvidence(outcome, now)
            else:
                self._kept = outcome
            return outcome

    def _shared(self) -> AgeEstimate:
        if isinstance(self._last, Exception):
            raise self._last
        return self._last

    async def bracket(
        self, run_estimate: Callable[[], Awaitable[AgeEstimate]], *, now: datetime
    ) -> AgeBracket | None:
        """The kept bracket; None if unknown, without evidence, or the read failed."""
        try:
            outcome = await self.estimate(run_estimate, now=now)
        except READ_ERRORS:
            return None
        return outcome if isinstance(outcome, AgeBracket) else None
