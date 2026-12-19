"""Polling an enterprise's events from a stream cursor: each new event once.

- received time: an event's ``created``, the second the VCO received it.
- event ID: the ``id`` of a recent row (recent and archived rows as in
  ``_event_age``); IDs rise with received time.
- seed: a cursor with no ``last_id`` takes the highest ID on the newest page of
  events received before ``repair_through``, or 0 when there is none.
- live read: the events with an ID above ``last_id`` received before ``until``, the
  poll's start less the settle time, read in windows of the cursor's ``window`` of
  received time.
- repair read: the events with an ID up to ``last_id`` received since
  ``repair_through``, to find events the VCO showed some seconds after receiving
  them.
- lookback: how long before its received time an event may have happened.
"""

import operator
from collections.abc import Awaitable, Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from typing import Final, NamedTuple
from uuid import UUID

from pydantic import MISSING

from pyvelo.client._event_age import (
    NO_EVIDENCE_AGE,
    READ_ERRORS,
    AgeBracket,
    AgeEstimate,
    EventAgeCache,
    NoBracket,
    is_recent,
)
from pyvelo.client._event_pages import (
    NewestFirst,
    PageFault,
    PageReader,
    newest_first_request,
    read_newest_first,
    scope_halves,
    scoped_rows,
)
from pyvelo.client._event_slices import (
    GapReason,
    UnresolvedRange,
    Unverified,
    read_failure,
)
from pyvelo.client.exceptions import StreamCursorError
from pyvelo.client.filters.translate import Predicate
from pyvelo.client.schemas.event import (
    CreatedOperator,
    CreatedRule,
    EventTypes,
    GetEnterpriseEventPage,
    GetEnterpriseEventsItem,
    IdOperator,
    IdRule,
)
from pyvelo.client.stream_cursor import (
    LONGEST_WINDOW,
    SHORTEST_WINDOW,
    SeenEvent,
    StreamCursor,
)
from pyvelo.core import (
    DAY,
    SECOND,
    ApiInterval,
    as_utc,
    floor_to,
    missing_if_none,
)

_SETTLE: Final = timedelta(seconds=15)
_OVERLAP: Final = timedelta(minutes=2)
_REPAIR_INTERVAL: Final = timedelta(minutes=1)
_EVENT_LAG: Final = DAY
_AHEAD: Final = DAY
_POLL_TIME: Final = timedelta(minutes=2)
_QUICK_STEP_TIME: Final = _POLL_TIME / 8
_MIN_CADENCE: Final = timedelta(seconds=15)
_AT_RISK_HEADROOM: Final = DAY
_SEEN_LIMIT: Final = 10_000
_SPLITTABLE: Final = frozenset(
    {PageFault.PAGE_FILL, PageFault.PAGES_ENDED, PageFault.ORDER, PageFault.REPEAT}
)
_KEEP_NO_EVIDENCE: Final = timedelta(minutes=15)
_NO_EVIDENCE_FLOOR: Final = AgeBracket(
    lower=NO_EVIDENCE_AGE, upper=None, likely_days=None
)
# Event rule operators are not filter-tree operators, so the filter tables don't fit.
_HOLDS: Final[Mapping[CreatedOperator | IdOperator, Callable[[float, float], bool]]] = {
    "greaterOrEquals": operator.ge,
    "greaterThan": operator.gt,
    "lesserOrEquals": operator.le,
    "lesserThan": operator.lt,
}


@dataclass(frozen=True, slots=True)
class RecoveredEvents:
    """Events in receipt order and any unchecked event-time ranges in the backfill."""

    events: tuple[GetEnterpriseEventsItem, ...]
    unresolved: tuple[UnresolvedRange, ...]


def recovery_interval(start: datetime, end: datetime, *, now: datetime) -> ApiInterval:
    """Event-time search bounds for a settled receipt interval."""
    first, stop = as_utc(start), as_utc(end)
    if first >= stop or stop > as_utc(now) - _SETTLE:
        raise ValueError("recovery needs start < end and an end settled for 15 seconds")
    return ApiInterval(start=first - _EVENT_LAG, end=stop + _AHEAD)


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
    """Ranges of time the VCO recorded events in that could not be checked, and why.

    Later polls retry each gap, except a ``REPAIR_LIMIT`` one: read it with
    ``recover_events``."""
    poll_after: datetime
    """When to poll next, UTC: this poll's start while ``behind`` with no gaps, else
    when a next poll can return anything new, at least 15 seconds after this one
    started."""
    behind: timedelta
    """How much received time, up to this poll's start less the settle time, the
    next cursor has not read yet; zero when caught up."""
    headroom: timedelta | None
    """How much longer the next cursor's repair point can stand still before polls
    refuse the cursor; None when this poll did not estimate the VCO's event ages."""

    @property
    def at_risk(self) -> bool:
        """Whether the cursor may be refused before it catches up, or within a day."""
        if self.headroom is None:
            return False
        return self.headroom <= self.behind or self.headroom <= _AT_RISK_HEADROOM


class _Received(NamedTuple):
    """A bound on the received time of the events a read asks for."""

    op: CreatedOperator
    when: datetime


class _Ids(NamedTuple):
    """A bound on the IDs of the events a read asks for."""

    op: IdOperator
    event_id: int


@dataclass(frozen=True, slots=True)
class _Ask:
    """The events one read asks for, by received time and ID."""

    received: _Received
    ids: _Ids | None

    def rules(self) -> list[CreatedRule | IdRule]:
        created = CreatedRule.at(*self.received)
        return [created] if self.ids is None else [created, IdRule.of(*self.ids)]

    def holds(self, row: GetEnterpriseEventsItem) -> bool:
        """Whether *row*, a recent row, is one this read asks for."""
        op, when = self.received
        if not _HOLDS[op](row.created.timestamp(), when.timestamp()):
            return False
        return self.ids is None or _HOLDS[self.ids.op](
            _event_id(row), self.ids.event_id
        )


@dataclass(frozen=True, slots=True)
class _Part:
    """The event types and edges one request of a read selects."""

    types: EventTypes
    edge_ids: tuple[int, ...] | None


def _event_id(row: GetEnterpriseEventsItem) -> int:
    """The ID of a row the page checks kept as recent, which always has one."""
    event_id = row.id_
    if not isinstance(event_id, int):
        raise TypeError(f"a recent event row has an ID, got {event_id!r}")
    return event_id


def _found(
    part: _Part, ask: _Ask, found: NewestFirst
) -> list[GetEnterpriseEventsItem] | GapReason:
    """*found*'s rows, or why they can't be trusted."""
    if found.archived:
        return Unverified.UNCHECKABLE
    if found.fault is not None:
        return found.fault
    if not all(ask.holds(row) for row in found.rows):
        return Unverified.NOT_ASKED_FOR
    return scoped_rows(found.rows, part.edge_ids)


@dataclass(frozen=True, slots=True)
class _Reader:
    """Sends a poll's reads in its scope, until its deadline."""

    read_page: PageReader
    scope: _Part
    enterprise_id: int | MISSING
    clock: Callable[[], datetime]
    interval_end: datetime
    deadline: datetime

    def out_of_time(self) -> bool:
        return self.clock() >= self.deadline

    async def seed(self, before: datetime) -> int | GapReason:
        """The highest ID on the newest page received before *before*; 0 for none."""
        ask = _Ask(_Received("lesserThan", before), None)
        interval = ApiInterval(start=before - _EVENT_LAG, end=before + _AHEAD)
        try:
            reply = await self.read_page(self._request(self.scope, ask, interval))
        except READ_ERRORS as error:
            return read_failure(error)
        if self.out_of_time():
            return Unverified.TIME_LIMIT
        rows = [row for row in reply.data if is_recent(row)]
        if not all(ask.holds(row) for row in rows):
            return Unverified.NOT_ASKED_FOR
        return max((_event_id(row) for row in rows), default=0)

    async def scan(
        self, start: datetime, ask: _Ask
    ) -> list[GetEnterpriseEventsItem] | GapReason:
        """Every event *ask* selects; a part that cannot be checked is split."""
        interval = ApiInterval(start=start - _EVENT_LAG, end=self.interval_end)
        pending = [self.scope]
        rows: list[GetEnterpriseEventsItem] = []
        while pending:
            part = pending.pop()
            if self.out_of_time():
                return Unverified.TIME_LIMIT
            try:
                found = await read_newest_first(
                    self.read_page,
                    self._request(part, ask, interval),
                    clock=self.clock,
                    deadline=self.deadline,
                )
            except READ_ERRORS as error:
                return read_failure(error)
            if found.fault is PageFault.TIME_LIMIT:
                return Unverified.TIME_LIMIT
            if found.fault in _SPLITTABLE and not found.archived:
                halves = scope_halves(part)
                if halves is not None:
                    pending.extend(reversed(halves))
                    continue
            checked = _found(part, ask, found)
            if not isinstance(checked, list):
                return checked
            rows.extend(checked)
        return rows

    def _request(
        self, part: _Part, ask: _Ask, interval: ApiInterval
    ) -> GetEnterpriseEventPage:
        return newest_first_request(
            self.enterprise_id,
            types=part.types,
            edge_ids=part.edge_ids,
            rules=ask.rules(),
            interval=interval,
        )


@dataclass(slots=True)
class _Poller:
    reader: _Reader
    keep: Predicate | None
    since: datetime
    until: datetime
    seen: dict[UUID, datetime]
    from_through: datetime
    through: datetime
    last_id: int
    repair_through: datetime
    window: timedelta
    finished_window: timedelta
    events: list[GetEnterpriseEventsItem] = field(
        default_factory=list[GetEnterpriseEventsItem]
    )
    live_gaps: list[UnresolvedRange] = field(default_factory=list[UnresolvedRange])
    repair_gaps: list[UnresolvedRange] = field(default_factory=list[UnresolvedRange])

    async def catch_up(self) -> None:
        """Reads windows of new events up to ``until`` while time remains."""
        while self.through < self.until:
            if self.reader.out_of_time():
                gap = UnresolvedRange(self.through, self.until, Unverified.TIME_LIMIT)
                tried = min(self.window, self.until - self.through)
                self._time_out(self.live_gaps, gap, tried=tried)
                return
            ceiling = min(self.until, self.through + self.window)
            began = self.reader.clock()
            if not await self.read_window(ceiling):
                return
            self.finished_window = self.window
            if ceiling < self.until and self.reader.clock() - began < _QUICK_STEP_TIME:
                self.window = min(self.window * 2, LONGEST_WINDOW)

    async def read_window(self, ceiling: datetime) -> bool:
        """Repairs when due, then reads the events received before *ceiling*.

        False when the poll should stop here.
        """
        repair_end = min(ceiling, self.until - _OVERLAP)
        due = repair_end - self.repair_through >= _REPAIR_INTERVAL
        if due:
            match await self.repair():
                case None:
                    self.repair_through = min(self.through, self.until - _OVERLAP)
                case Unverified.TIME_LIMIT as reason:
                    gap = UnresolvedRange(self.repair_through, self.until, reason)
                    self._time_out(self.repair_gaps, gap, tried=None)
                    return False
                case reason:
                    gap = UnresolvedRange(self.repair_through, repair_end, reason)
                    self.repair_gaps.append(gap)
                    return False
        ask = _Ask(_Received("lesserThan", ceiling), _Ids("greaterThan", self.last_id))
        match await self.reader.scan(self.repair_through, ask):
            case list() as rows:
                self.add(rows)
                self.last_id = max(
                    (_event_id(row) for row in rows), default=self.last_id
                )
                self.through = ceiling
            case Unverified.TIME_LIMIT as reason:
                gap = UnresolvedRange(self.through, self.until, reason)
                self._time_out(self.live_gaps, gap, tried=ceiling - self.through)
                return False
            case reason:
                self.live_gaps.append(UnresolvedRange(self.through, self.until, reason))
                return False
        if due:
            self.repair_through = repair_end
        return True

    async def repair(self) -> GapReason | None:
        """Rereads the events up to ``last_id`` received since ``repair_through``."""
        # Event IDs are positive, so nothing is at or below a last_id of 0.
        if not self.last_id:
            return None
        ask = _Ask(
            _Received("greaterOrEquals", self.repair_through),
            _Ids("lesserOrEquals", self.last_id),
        )
        match await self.reader.scan(self.repair_through, ask):
            case list() as rows:
                self.add(rows)
                return None
            case reason:
                return reason

    def _time_out(
        self,
        gaps: list[UnresolvedRange],
        gap: UnresolvedRange,
        *,
        tried: timedelta | None,
    ) -> None:
        """When the poll moved nowhere, keeps *gap* and halves the *tried* window.

        Otherwise the window is the last one a step finished in.
        """
        if self.through != self.from_through or self.repair_through != self.since:
            self.window = self.finished_window
            return
        gaps.append(gap)
        if tried is not None:
            self.window = max(tried // (2 * SECOND) * SECOND, SHORTEST_WINDOW)

    def add(self, rows: Iterable[GetEnterpriseEventsItem]) -> None:
        for row in rows:
            if not self.since <= row.created < self.until:
                continue
            if row.logical_id in self.seen:
                continue
            if self.keep is None or self.keep(row):
                self.seen[row.logical_id] = row.created
                self.events.append(row)


def _next_poll(cursor: StreamCursor) -> datetime:
    """The earliest time a poll of *cursor* has a second of events to read."""
    return cursor.through + SECOND + _SETTLE


def _kept_seen(
    seen: Mapping[UUID, datetime], repair_through: datetime
) -> tuple[tuple[SeenEvent, ...], datetime]:
    """The seen events a later repair read can meet, at most ``_SEEN_LIMIT`` of them.

    Past it, the oldest seconds are dropped whole and *repair_through* moves past them.
    """
    kept = tuple(
        SeenEvent(key, created)
        for key, created in seen.items()
        if created >= repair_through
    )
    if len(kept) <= _SEEN_LIMIT:
        return kept, repair_through
    last_dropped = sorted(event.created for event in kept)[-_SEEN_LIMIT - 1]
    return tuple(
        event for event in kept if event.created > last_dropped
    ), last_dropped + SECOND


def _poll_bracket(estimate: AgeEstimate) -> AgeBracket:
    """The bracket a poll reads by; refuses a VCO whose events can't be checked.

    Its lower bound is at least the no-evidence age, unless rows show a younger one.
    """
    if estimate is NoBracket.UNKNOWN:
        raise StreamCursorError(
            "this VCO's enterprise events cannot be checked complete as they are "
            "polled, so pyvelo does not poll them: read them with recover_events"
        )
    if isinstance(estimate, NoBracket):
        return _NO_EVIDENCE_FLOOR
    if estimate.upper is not None and estimate.upper <= NO_EVIDENCE_AGE:
        return estimate
    return replace(estimate, lower=max(estimate.lower, NO_EVIDENCE_AGE))


def _stale_margin(
    repair_through: datetime, bracket: AgeBracket, deadline: datetime
) -> timedelta:
    """How long after *deadline* polls take *repair_through*; negative once refused."""
    return repair_through - _EVENT_LAG - bracket.oldest_recent(deadline)


def _headroom(
    repair_through: datetime, bracket: AgeBracket, deadline: datetime
) -> timedelta:
    return max(_stale_margin(repair_through, bracket, deadline), timedelta(0))


def _refuse_stale(
    cursor: StreamCursor, bracket: AgeBracket, deadline: datetime
) -> None:
    if _stale_margin(cursor.repair_through, bracket, deadline) < timedelta(0):
        raise StreamCursorError(
            f"this stream cursor stopped at {cursor.repair_through.isoformat()}, too "
            f"long ago to poll on: read the events since then with recover_events and "
            f"start a new cursor where that read ends"
        )


class _PollStart(NamedTuple):
    """When a poll started, and ``until``: that less the settle time."""

    started: datetime
    until: datetime


def _poll_after(
    cursor: StreamCursor, gaps: Sequence[UnresolvedRange], start: _PollStart
) -> datetime:
    started, until = start
    if gaps:
        return max(_next_poll(cursor), started + _SETTLE)
    if cursor.through < until:
        return started
    return max(_next_poll(cursor), started + _MIN_CADENCE)


def _batch(
    events: Iterable[GetEnterpriseEventsItem],
    cursor: StreamCursor,
    gaps: Sequence[UnresolvedRange],
    *,
    start: _PollStart,
    headroom: timedelta | None,
) -> EventBatch:
    return EventBatch(
        events=tuple(sorted(events, key=lambda row: (row.created, row.logical_id))),
        cursor=cursor,
        gaps=tuple(gaps),
        poll_after=_poll_after(cursor, gaps, start),
        behind=max(start.until - cursor.through, timedelta(0)),
        headroom=headroom,
    )


def _limit_gap(
    repaired: datetime,
    repair_through: datetime,
    repair_gaps: Sequence[UnresolvedRange],
) -> UnresolvedRange | None:
    """The gap the seen limit leaves, after any gap the repair already reported."""
    start = max((gap.end for gap in repair_gaps), default=repaired)
    if repair_through <= start:
        return None
    return UnresolvedRange(start, repair_through, Unverified.REPAIR_LIMIT)


async def poll_from_cursor(
    read_page: PageReader,
    cursor: StreamCursor,
    *,
    ages: EventAgeCache,
    run_estimate: Callable[[], Awaitable[AgeEstimate]],
    clock: Callable[[], datetime],
) -> EventBatch:
    """The events the VCO received since *cursor*'s last poll, each once.

    Refuses a stale cursor or an uncheckable VCO; reads that fail become gaps.
    """
    scope = cursor.poll_scope
    started = floor_to(as_utc(clock()), SECOND)
    until = started - _SETTLE
    start = _PollStart(started, until)
    if until <= cursor.through:
        return _batch((), cursor, (), start=start, headroom=None)
    try:
        estimate = await ages.estimate(
            run_estimate, now=started, reuse_no_evidence_for=_KEEP_NO_EVIDENCE
        )
    except READ_ERRORS as error:
        gap = UnresolvedRange(cursor.through, until, read_failure(error))
        return _batch((), cursor, (gap,), start=start, headroom=None)
    deadline = as_utc(clock()) + _POLL_TIME
    bracket = _poll_bracket(estimate)
    _refuse_stale(cursor, bracket, deadline)
    reader = _Reader(
        read_page=read_page,
        scope=_Part(scope.types, scope.edge_ids),
        enterprise_id=missing_if_none(cursor.enterprise_id),
        clock=clock,
        interval_end=started + _AHEAD,
        deadline=deadline,
    )
    last_id = cursor.last_id
    if last_id is None:
        seeded = await reader.seed(cursor.repair_through)
        if not isinstance(seeded, int):
            gap = UnresolvedRange(cursor.through, until, seeded)
            headroom = _headroom(cursor.repair_through, bracket, deadline)
            return _batch((), cursor, (gap,), start=start, headroom=headroom)
        last_id = seeded
    poller = _Poller(
        reader=reader,
        keep=scope.keep,
        since=cursor.repair_through,
        until=until,
        seen={event.logical_id: event.created for event in cursor.seen},
        from_through=cursor.through,
        through=cursor.through,
        last_id=last_id,
        repair_through=cursor.repair_through,
        window=cursor.window,
        finished_window=cursor.window,
    )
    await poller.catch_up()
    seen, kept_from = _kept_seen(poller.seen, poller.repair_through)
    gaps = [*poller.live_gaps, *poller.repair_gaps]
    limit_gap = _limit_gap(poller.repair_through, kept_from, poller.repair_gaps)
    if limit_gap is not None:
        gaps.append(limit_gap)
    next_cursor = cursor.advance(
        through=max(poller.through, kept_from),
        last_id=poller.last_id,
        repair_through=kept_from,
        seen=seen,
        window=poller.window,
    )
    headroom = _headroom(next_cursor.repair_through, bracket, deadline)
    return _batch(
        poller.events,
        next_cursor,
        gaps,
        start=start,
        headroom=headroom,
    )
