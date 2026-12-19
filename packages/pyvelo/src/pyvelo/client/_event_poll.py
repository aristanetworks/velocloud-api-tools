"""Polling an enterprise's events from a stream cursor: each new event once.

- received time: an event's ``created``, the second the VCO received it.
- event ID: the ``id`` of a recent row (recent and archived rows as in
  ``_event_age``); IDs rise with received time.
- first read: a cursor with no ``last_id`` reads the events received since
  ``repair_through``; when they fill more than a page, it reads only those up to the
  highest ID on the first page, and the next poll reads on from there.
- live read: the events with an ID above ``last_id`` received before ``until``, the
  poll's start less the settle time.
- repair read: the events with an ID up to ``last_id`` received since
  ``repair_through``, to find events the VCO showed some seconds after receiving
  them.
- lookback: how long before its received time an event may have happened.
"""

import operator
from collections.abc import Awaitable, Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from enum import Enum, auto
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
)
from pyvelo.client._event_slices import (
    GapReason,
    NewestFirst,
    PageFault,
    PageReader,
    ReadScope,
    UnresolvedRange,
    Unverified,
    checked_page,
    newest_first_request,
    read_failure,
    read_newest_first,
    scope_halves,
    scoped_rows,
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
from pyvelo.client.stream_cursor import StreamCursor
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


class _Reach(Enum):
    """How far a first or live read got."""

    UNTIL = auto()
    """Every event received before ``until`` was read."""
    ONE_PAGE = auto()
    """A first read found every event since ``repair_through`` on one page."""
    ID_CAP = auto()
    """A first read read only up to the highest ID on its first page."""


@dataclass(frozen=True, slots=True)
class _Read:
    rows: list[GetEnterpriseEventsItem]
    reach: _Reach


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


@dataclass(slots=True)
class _Poller:
    read_page: PageReader
    scope: _Part
    keep: Predicate | None
    enterprise_id: int | MISSING
    clock: Callable[[], datetime]
    interval_end: datetime
    deadline: datetime
    since: datetime
    until: datetime
    seen: dict[UUID, datetime]
    events: list[GetEnterpriseEventsItem] = field(
        default_factory=list[GetEnterpriseEventsItem]
    )

    async def first(self) -> _Read | GapReason:
        """The events received since ``since``, up to an ID cap when they are many."""
        ask = _Ask(_Received("greaterOrEquals", self.since), None)
        if self.clock() >= self.deadline:
            return Unverified.TIME_LIMIT
        try:
            reply = await self.read_page(self._request(self.scope, self.since, ask))
        except READ_ERRORS as error:
            return read_failure(error)
        if self.clock() > self.deadline:
            return Unverified.TIME_LIMIT
        found = _found(self.scope, ask, checked_page(reply, (), set()))
        if not isinstance(found, list):
            return found
        if not reply.metadata.more:
            return _Read(found, _Reach.ONE_PAGE)
        ceiling = max(_event_id(row) for row in found)
        capped = await self.scan(
            self.since, replace(ask, ids=_Ids("lesserOrEquals", ceiling))
        )
        return capped if not isinstance(capped, list) else _Read(capped, _Reach.ID_CAP)

    async def scan(
        self, start: datetime, ask: _Ask
    ) -> list[GetEnterpriseEventsItem] | GapReason:
        """Every event *ask* selects; a part that cannot be checked is split."""
        pending = [self.scope]
        rows: list[GetEnterpriseEventsItem] = []
        while pending:
            part = pending.pop()
            if self.clock() >= self.deadline:
                return Unverified.TIME_LIMIT
            try:
                found = await read_newest_first(
                    self.read_page,
                    self._request(part, start, ask),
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
        self, part: _Part, start: datetime, ask: _Ask
    ) -> GetEnterpriseEventPage:
        return newest_first_request(
            self.enterprise_id,
            types=part.types,
            edge_ids=part.edge_ids,
            rules=ask.rules(),
            interval=ApiInterval(start=start - _EVENT_LAG, end=self.interval_end),
        )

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
) -> tuple[list[tuple[UUID, datetime]], datetime]:
    """The seen events a later repair read can meet, at most ``_SEEN_LIMIT`` of them.

    Past it, the oldest seconds are dropped whole and *repair_through* moves past them.
    """
    kept = sorted(
        ((key, created) for key, created in seen.items() if created >= repair_through),
        key=lambda item: (item[1], item[0]),
    )
    if len(kept) <= _SEEN_LIMIT:
        return kept, repair_through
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
    if cursor.repair_through - _EVENT_LAG < bracket.oldest_recent(deadline):
        raise StreamCursorError(
            f"this stream cursor stopped at {cursor.repair_through.isoformat()}, too "
            f"long ago to poll on: read the events since then with collect_events and "
            f"start a new cursor where that read ends"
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


def _highest_id(
    rows: Iterable[GetEnterpriseEventsItem], until: datetime, last_id: int | None
) -> int | None:
    ids = [_event_id(row) for row in rows if row.created < until]
    if last_id is not None:
        ids.append(last_id)
    return max(ids, default=None)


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
    scope = ReadScope.of(cursor.event_types, cursor.filters)
    started = floor_to(as_utc(clock()), SECOND)
    until = started - _SETTLE
    if until <= cursor.through:
        return EventBatch((), cursor, (), _next_poll(cursor))
    try:
        estimate = await ages.estimate(
            run_estimate, now=started, reuse_no_evidence_for=_KEEP_NO_EVIDENCE
        )
    except READ_ERRORS as error:
        gap = UnresolvedRange(cursor.through, until, read_failure(error))
        return EventBatch((), cursor, (gap,), started + _SETTLE)
    deadline = as_utc(clock()) + _POLL_TIME
    _refuse_stale(cursor, _poll_bracket(estimate), deadline)
    poller = _Poller(
        read_page=read_page,
        scope=_Part(scope.types, scope.edge_ids),
        keep=scope.newest_first_test(),
        enterprise_id=missing_if_none(cursor.enterprise_id),
        clock=clock,
        interval_end=started + _AHEAD,
        deadline=deadline,
        since=cursor.repair_through,
        until=until,
        seen={event.logical_id: event.created for event in cursor.seen},
    )
    through, last_id, repair_through = (
        cursor.through,
        cursor.last_id,
        cursor.repair_through,
    )
    gaps: list[UnresolvedRange] = []
    if last_id is None:
        read = await poller.first()
    else:
        live = _Ask(_Received("lesserThan", until), _Ids("greaterThan", last_id))
        scanned = await poller.scan(repair_through, live)
        read = _Read(scanned, _Reach.UNTIL) if isinstance(scanned, list) else scanned
    if isinstance(read, _Read):
        poller.add(read.rows)
        last_id = _highest_id(read.rows, until, last_id)
        if read.reach is not _Reach.ID_CAP:
            through = until
        if read.reach is _Reach.ONE_PAGE:
            repair_through = max(repair_through, until - _OVERLAP)
    else:
        gaps.append(UnresolvedRange(cursor.through, until, read))
    live_gaps = len(gaps)
    repair_end = min(through, until - _OVERLAP)
    if last_id is not None and repair_end - repair_through >= _REPAIR_INTERVAL:
        repair = _Ask(
            _Received("greaterOrEquals", repair_through),
            _Ids("lesserOrEquals", last_id),
        )
        match await poller.scan(repair_through, repair):
            case list() as rows:
                poller.add(rows)
                repair_through = repair_end
            case reason:
                gaps.append(UnresolvedRange(repair_through, repair_end, reason))
    seen, kept_from = _kept_seen(poller.seen, repair_through)
    limit_gap = _limit_gap(repair_through, kept_from, gaps[live_gaps:])
    if limit_gap is not None:
        gaps.append(limit_gap)
    next_cursor = StreamCursor.model_validate(
        dict(cursor)
        | {
            "through": max(through, kept_from),
            "last_id": last_id,
            "repair_through": kept_from,
            "seen": seen,
        }
    )
    return EventBatch(
        events=tuple(
            sorted(poller.events, key=lambda row: (row.created, row.logical_id))
        ),
        cursor=next_cursor,
        gaps=tuple(gaps),
        poll_after=max(_next_poll(next_cursor), started + _SETTLE if gaps else started),
    )
