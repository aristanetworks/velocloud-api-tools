"""Polling an enterprise's events from a stream cursor: each new event once.

- received time: an event's ``created``, the second the VCO received it.
- bucket: the events received in one minute, ten seconds or one second, selected by
  one newest-first read (recent and archived rows as in ``_event_age``).
- first read: the buckets since the cursor's ``through``, ten seconds at a time.
- recheck: the buckets since ``complete_before``, read again to find events the VCO
  showed some seconds after receiving them.
- lookback: how long before its received time an event may have happened.
"""

from collections.abc import Awaitable, Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from typing import Final, Self
from uuid import UUID

from pydantic import MISSING

from pyvelo.client._event_age import (
    NO_EVIDENCE_AGE,
    READ_ERRORS,
    AgeBracket,
    AgeEstimate,
    EventAgeCache,
    NoBracket,
)
from pyvelo.client._event_slices import (
    GapReason,
    NewestFirst,
    PageFault,
    PageReader,
    ReadScope,
    UnresolvedRange,
    Unverified,
    newest_first_request,
    read_failure,
    read_newest_first,
    scope_halves,
    scoped_rows,
)
from pyvelo.client.exceptions import StreamCursorError
from pyvelo.client.filters.translate import Predicate
from pyvelo.client.schemas.event import (
    EVENT_PAGE_LIMIT,
    CreatedRule,
    CreatedSpan,
    EventTypes,
    GetEnterpriseEventPage,
    GetEnterpriseEventsItem,
)
from pyvelo.client.stream_cursor import RecheckStep, StreamCursor
from pyvelo.core import (
    DAY,
    SECOND,
    ApiInterval,
    PaginatedResult,
    as_utc,
    floor_to,
    missing_if_none,
)

_SETTLE: Final = timedelta(seconds=15)
_RECHECK_LAG: Final = timedelta(seconds=60)
_LOOKBACK: Final = DAY
_AHEAD: Final = DAY
_POLL_TIME: Final = timedelta(minutes=2)
_SEEN_LIMIT: Final = 10_000
_FIRST_STEP: Final = 10
_FINER: Final[Mapping[CreatedSpan, CreatedSpan]] = {60: 10, 10: 1}
_BUCKETS_PER_MINUTE: Final = 60 // _FIRST_STEP
_KEEP_NO_EVIDENCE: Final = timedelta(minutes=15)
_NO_EVIDENCE_FLOOR: Final = AgeBracket(
    lower=NO_EVIDENCE_AGE, upper=None, likely_days=None
)


@dataclass(frozen=True, slots=True)
class EventBatch:
    """What one poll returned: the new events, the next cursor, and any gaps."""

    events: tuple[GetEnterpriseEventsItem, ...]
    """Each new event once, oldest ``created`` first, ties by ``logicalId``.

    An event's ``edge_id`` is set only when the poll, or the part of it that read
    the event, reads exactly one edge."""
    cursor: StreamCursor
    """The cursor to poll with next; save it with what was done with the events."""
    gaps: tuple[UnresolvedRange, ...]
    """Ranges of time the VCO recorded events in that could not be checked, and why."""
    poll_after: datetime
    """The earliest time, UTC, a next poll can return anything new."""


@dataclass(frozen=True, slots=True)
class _Bucket:
    """The events received in ``seconds`` from ``start``, of some types and edges."""

    start: datetime
    seconds: CreatedSpan
    types: EventTypes
    edge_ids: tuple[int, ...] | None

    @property
    def end(self) -> datetime:
        return self.start + self.seconds * SECOND

    def finer(self) -> tuple[Self, ...] | None:
        """The bucket in smaller buckets, or None when it is one second."""
        seconds = _FINER.get(self.seconds)
        if seconds is None:
            return None
        return tuple(
            replace(self, start=self.start + offset * SECOND, seconds=seconds)
            for offset in range(0, self.seconds, seconds)
        )


@dataclass(frozen=True, slots=True)
class _Found:
    """A bucket's rows, checked."""

    rows: tuple[GetEnterpriseEventsItem, ...]


@dataclass(frozen=True, slots=True)
class _Finer:
    """The buckets to read instead of one that could not be checked whole."""

    parts: tuple[_Bucket, ...]


type _Verdict = _Found | _Finer | Unverified | PageFault


@dataclass(slots=True)
class _Load:
    """Whether the first read read a first page, and whether one was crowded."""

    read_first_page: bool = False
    crowded: bool = False


def _measured(read_page: PageReader, load: _Load) -> PageReader:
    async def measured(
        request: GetEnterpriseEventPage,
    ) -> PaginatedResult[GetEnterpriseEventsItem]:
        reply = await read_page(request)
        if request.next_page_link is MISSING:
            load.read_first_page = True
            load.crowded |= (
                reply.metadata.more
                or len(reply.data) * _BUCKETS_PER_MINUTE > EVENT_PAGE_LIMIT
            )
        return reply

    return measured


def _next_poll(cursor: StreamCursor) -> datetime:
    """The earliest time a poll of *cursor* has a bucket to read."""
    first = floor_to(cursor.through, _FIRST_STEP * SECOND) + _FIRST_STEP * SECOND
    candidates = [first + _SETTLE]
    if cursor.complete_before < cursor.through:
        step = cursor.recheck_step * SECOND
        recheck = floor_to(cursor.complete_before, step) + step + _RECHECK_LAG
        candidates.append(recheck + _SETTLE)
    return min(candidates)


def _verdict(part: _Bucket, found: NewestFirst) -> _Verdict:
    """*part*'s rows, the buckets to read instead, or why it can't be checked."""
    if found.archived:
        return Unverified.UNCHECKABLE
    match found.fault:
        case None:
            pass
        case PageFault.TIME_LIMIT:
            return Unverified.TIME_LIMIT
        case PageFault.PAGE_FILL | PageFault.PAGES_ENDED:
            finer = part.finer() or scope_halves(part)
            return Unverified.CROWDED_SECOND if finer is None else _Finer(finer)
        case fault:
            return fault
    if any(not part.start <= row.created < part.end for row in found.rows):
        return Unverified.WRONG_TIMES
    return _Found(found.rows)


@dataclass(slots=True)
class _Poller:
    scope: ReadScope
    keep: Predicate | None
    enterprise_id: int | MISSING
    clock: Callable[[], datetime]
    interval_end: datetime
    deadline: datetime
    seen: dict[UUID, datetime]
    events: list[GetEnterpriseEventsItem] = field(
        default_factory=list[GetEnterpriseEventsItem]
    )
    gaps: list[UnresolvedRange] = field(default_factory=list[UnresolvedRange])

    async def scan(
        self, start: datetime, end: datetime, seconds: CreatedSpan, read: PageReader
    ) -> datetime:
        """Read the buckets from *start* to *end*; returns how far all were read."""
        if start >= end:
            return start
        position = start
        bucket_start = floor_to(start, seconds * SECOND)
        while bucket_start < end:
            root = _Bucket(bucket_start, seconds, self.scope.types, self.scope.edge_ids)
            rows = await self._bucket(root, start, end, read)
            if not isinstance(rows, list):
                self.gaps.append(UnresolvedRange(position, end, rows))
                return position
            bucket_end = min(root.end, end)
            self._add(rows, position, bucket_end)
            position = bucket_end
            bucket_start = root.end
        return position

    async def _bucket(
        self, root: _Bucket, start: datetime, end: datetime, read: PageReader
    ) -> list[GetEnterpriseEventsItem] | GapReason:
        pending = [root]
        rows: list[GetEnterpriseEventsItem] = []
        while pending:
            part = pending.pop()
            if part.start >= end or part.end <= start:
                continue
            if self.clock() >= self.deadline:
                return Unverified.TIME_LIMIT
            try:
                found = await read_newest_first(
                    read,
                    self._request(part, start),
                    clock=self.clock,
                    deadline=self.deadline,
                )
            except READ_ERRORS as error:
                return read_failure(error)
            match _verdict(part, found):
                case _Found(rows=found_rows):
                    rows.extend(scoped_rows(found_rows, part.edge_ids))
                case _Finer(parts=parts):
                    pending.extend(reversed(parts))
                case reason:
                    return reason
        return rows

    def _request(self, part: _Bucket, start: datetime) -> GetEnterpriseEventPage:
        return newest_first_request(
            self.enterprise_id,
            types=part.types,
            edge_ids=part.edge_ids,
            received=CreatedRule.within(part.start, part.seconds),
            interval=ApiInterval(
                start=max(part.start, start) - _LOOKBACK, end=self.interval_end
            ),
        )

    def _add(
        self, rows: Iterable[GetEnterpriseEventsItem], start: datetime, end: datetime
    ) -> None:
        for row in rows:
            if not start <= row.created < end or row.logical_id in self.seen:
                continue
            if self.keep is None or self.keep(row):
                self.seen[row.logical_id] = row.created
                self.events.append(row)


def _kept_seen(
    seen: Mapping[UUID, datetime], complete_before: datetime
) -> tuple[list[tuple[UUID, datetime]], datetime]:
    """The seen events a later recheck can meet, at most ``_SEEN_LIMIT`` of them.

    Past it, the oldest seconds are dropped whole and *complete_before* moves past them.
    """
    kept = sorted(
        ((key, created) for key, created in seen.items() if created >= complete_before),
        key=lambda item: (item[1], item[0]),
    )
    if len(kept) <= _SEEN_LIMIT:
        return kept, complete_before
    last_dropped = kept[len(kept) - _SEEN_LIMIT - 1][1]
    return [item for item in kept if item[1] > last_dropped], last_dropped + SECOND


def _poll_bracket(estimate: AgeEstimate) -> AgeBracket:
    """The bracket a poll reads by; refuses a VCO whose events can't be checked.

    Its lower bound is at least the no-evidence age, unless rows show a younger one.
    """
    if estimate is NoBracket.UNKNOWN:
        raise StreamCursorError(
            "this VCO's enterprise events cannot be checked complete as they are "
            "polled, so pyvelo does not poll them: read them with collect_events"
        )
    if isinstance(estimate, NoBracket):
        return _NO_EVIDENCE_FLOOR
    if estimate.upper is not None and estimate.upper <= NO_EVIDENCE_AGE:
        return estimate
    return replace(estimate, lower=max(estimate.lower, NO_EVIDENCE_AGE))


def _refuse_stale(
    cursor: StreamCursor, bracket: AgeBracket, deadline: datetime
) -> None:
    if cursor.complete_before - _LOOKBACK < bracket.oldest_recent(deadline):
        raise StreamCursorError(
            f"this stream cursor stopped at {cursor.complete_before.isoformat()}, too "
            f"long ago to poll on: read the events since then with collect_events and "
            f"start a new cursor where that read ends"
        )


def _limit_gap(
    rechecked: datetime,
    complete_before: datetime,
    recheck_gaps: Sequence[UnresolvedRange],
) -> UnresolvedRange | None:
    """The gap the seen limit leaves, after any gap the recheck already reported."""
    start = max((gap.end for gap in recheck_gaps), default=rechecked)
    if complete_before <= start:
        return None
    return UnresolvedRange(start, complete_before, Unverified.RECHECK_LIMIT)


async def poll_from_cursor(
    read_page: PageReader,
    cursor: StreamCursor,
    *,
    ages: EventAgeCache,
    run_estimate: Callable[[], Awaitable[AgeEstimate]],
    clock: Callable[[], datetime],
) -> EventBatch:
    """The events the VCO received since *cursor*'s last poll, each once.

    Refuses a stale cursor or an uncheckable VCO; unchecked buckets become gaps.
    """
    scope = ReadScope.of(cursor.event_types, cursor.filters)
    started = floor_to(as_utc(clock()), SECOND)
    if started < (ready := _next_poll(cursor)):
        return EventBatch((), cursor, (), ready)
    try:
        estimate = await ages.estimate(
            run_estimate, now=started, reuse_no_evidence_for=_KEEP_NO_EVIDENCE
        )
    except READ_ERRORS as error:
        gap = UnresolvedRange(cursor.complete_before, started, read_failure(error))
        return EventBatch((), cursor, (gap,), started + _SETTLE)
    deadline = as_utc(clock()) + _POLL_TIME
    _refuse_stale(cursor, _poll_bracket(estimate), deadline)
    poller = _Poller(
        scope=scope,
        keep=scope.newest_first_test(),
        enterprise_id=missing_if_none(cursor.enterprise_id),
        clock=clock,
        interval_end=started + _AHEAD,
        deadline=deadline,
        seen={event.logical_id: event.created for event in cursor.seen},
    )
    first_end = floor_to(started - _SETTLE, _FIRST_STEP * SECOND)
    load = _Load()
    through = await poller.scan(
        cursor.through, first_end, _FIRST_STEP, _measured(read_page, load)
    )
    step: RecheckStep = cursor.recheck_step
    if load.read_first_page:
        step = _FIRST_STEP if load.crowded else 60
    recheck_end = min(cursor.through, floor_to(first_end - _RECHECK_LAG, step * SECOND))
    first_gaps = len(poller.gaps)
    rechecked = await poller.scan(cursor.complete_before, recheck_end, step, read_page)
    if rechecked == cursor.through:
        # A bucket first read after the recheck lag needs no recheck.
        rechecked = max(rechecked, min(through, first_end - _RECHECK_LAG))
    seen, complete_before = _kept_seen(poller.seen, rechecked)
    limit_gap = _limit_gap(rechecked, complete_before, poller.gaps[first_gaps:])
    gaps = tuple(poller.gaps) if limit_gap is None else (*poller.gaps, limit_gap)
    next_cursor = StreamCursor.model_validate(
        dict(cursor)
        | {
            "through": through,
            "complete_before": complete_before,
            "recheck_step": step,
            "seen": seen,
        }
    )
    return EventBatch(
        events=tuple(
            sorted(poller.events, key=lambda row: (row.created, row.logical_id))
        ),
        cursor=next_cursor,
        gaps=gaps,
        poll_after=max(_next_poll(next_cursor), started + _SETTLE if gaps else started),
    )
