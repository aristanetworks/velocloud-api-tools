"""Reading an enterprise's events in slices whose rows are checked complete.

- slice: a part of a read, ``[start, end)`` in whole seconds, with its share of the
  event types and edges asked for.
- route: what a slice holds: only recent rows, only archived rows, or not known
  (recent row, archived row and retention age as in ``_event_age``).
- unresolved slice: a slice whose rows could not be checked complete.
- late arrival: an event the VCO received in a later calendar month than it happened;
  a read that ends in the month it happened can miss it.
- sweep: the read, newest first, of a month's events received from a day before the
  month's end, which finds its late arrivals.
"""

import asyncio
import heapq
import logging
from collections.abc import Awaitable, Callable, Coroutine, Iterable, Sequence
from collections.abc import Set as AbstractSet
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from enum import Enum, StrEnum
from itertools import pairwise, takewhile
from typing import TYPE_CHECKING, Final, Protocol, Self, TypeGuard, final

from pydantic import MISSING

from pyvelo.client._event_age import (
    CLOCK_MARGIN,
    READ_ERRORS,
    AgeBracket,
    is_recent,
)
from pyvelo.client.enums.event import EventType
from pyvelo.client.exceptions import (
    VcoApiError,
    VcoHttpError,
    VcoOperationError,
)
from pyvelo.client.filters.report import FilterReport
from pyvelo.client.filters.spec import FilterError
from pyvelo.client.filters.translate import Predicate, Split, item_test, split
from pyvelo.client.schemas.event import (
    EMPTY_EVENT_TYPES,
    EVENT_PAGE_LIMIT,
    EVENT_READ_FILTERS,
    CreatedRule,
    EnterpriseEventCount,
    EventPageFilter,
    EventRule,
    EventTypeRule,
    EventTypes,
    GetEnterpriseEventPage,
    GetEnterpriseEvents,
    GetEnterpriseEventsItem,
    IdRule,
)
from pyvelo.core import (
    DAY,
    SECOND,
    ApiFilterTree,
    ApiInterval,
    PaginatedResult,
    as_utc,
    ceil_to,
    floor_to,
)
from pyvelo.core.filters import (
    All,
    Condition,
    Filter,
    Scalar,
    SortKey,
    iter_conditions,
)

if TYPE_CHECKING:
    from uuid import UUID

    from _typeshed import DataclassInstance

    class _Scoped(DataclassInstance, Protocol):
        @property
        def types(self) -> EventTypes: ...

        @property
        def edge_ids(self) -> tuple[int, ...] | None: ...


_LOG: Final = logging.getLogger(__name__)
_EDGE_FIELD: Final = "edge_id"
_LATEST_RECEIPT: Final = 2 * DAY
_SLICE_TIME: Final = timedelta(minutes=2)
_SLICES_IN_FLIGHT: Final = 4
_OLDEST_FIRST: Final = (SortKey(field="event_time", dir="asc"),)

type _Path = tuple[int, ...]


type PageReader = Callable[
    [GetEnterpriseEventPage], Awaitable[PaginatedResult[GetEnterpriseEventsItem]]
]
"""Reads one page of the newest-first enterprise event read."""


@dataclass(frozen=True, slots=True)
class EventReads:
    """The VCO reads a sliced read sends."""

    page: Callable[
        [GetEnterpriseEvents], Awaitable[PaginatedResult[GetEnterpriseEventsItem]]
    ]
    """One page of the read, oldest first, with its cursor."""
    count: Callable[[EnterpriseEventCount], Awaitable[int]]
    """The VCO's count of the events a read's request selects."""
    sweep_page: PageReader
    """One page of the newest-first read that sweeps send, with its cursor."""


def _is_edge_id(value: Scalar) -> TypeGuard[int]:
    return type(value) is int and value > 0


def _halved[T](
    values: tuple[T, ...] | None,
) -> tuple[tuple[T, ...], tuple[T, ...]] | None:
    if values is None or len(values) < 2:  # noqa: PLR2004 (two halves)
        return None
    middle = len(values) // 2
    return values[:middle], values[middle:]


def _sent_edge_ids(edge_ids: tuple[int, ...] | None) -> list[int] | MISSING:
    """The ``edgeId`` a read of *edge_ids* sends; MISSING for the whole enterprise."""
    return MISSING if edge_ids is None else list(edge_ids)


def newest_first_request(
    enterprise_id: int | MISSING,
    *,
    types: EventTypes,
    edge_ids: tuple[int, ...] | None,
    rules: Iterable[CreatedRule | IdRule],
    interval: ApiInterval,
) -> GetEnterpriseEventPage:
    """The first page request of the newest-first read *rules* select."""
    sent: list[EventRule] = [] if types is None else [EventTypeRule.of(types)]
    return GetEnterpriseEventPage(
        enterprise_id=enterprise_id,
        interval=interval,
        edge_id=_sent_edge_ids(edge_ids),
        filter=EventPageFilter(rules=[*sent, *rules], limit=EVENT_PAGE_LIMIT),
    )


def scope_halves[S: _Scoped](part: S) -> tuple[S, S] | None:
    """*part* with its types in halves, else its edges; None when neither splits."""
    if (types := _halved(part.types)) is not None:
        return replace(part, types=types[0]), replace(part, types=types[1])
    if (edges := _halved(part.edge_ids)) is not None:
        return replace(part, edge_ids=edges[0]), replace(part, edge_ids=edges[1])
    return None


@dataclass(frozen=True, slots=True)
class _EventSlice:
    """A part of a read: ``[start, end)``, and the event types and edges it reads."""

    start: datetime
    """The first second read, UTC."""
    end: datetime
    """The second after the last one read, UTC."""
    types: EventTypes = None
    """The event types read; None for every type."""
    edge_ids: tuple[int, ...] | None = None
    """The edges read; None for the whole enterprise."""

    def __post_init__(self) -> None:
        """Refuse times that are not whole UTC seconds, and empty or bad scopes."""
        for when in (self.start, self.end):
            if when.utcoffset() != timedelta(0) or when.microsecond:
                raise ValueError(
                    f"a slice starts and ends on a whole UTC second, got {when!r}"
                )
        if self.start >= self.end:
            raise ValueError(
                f"a slice starts before it ends, got {self.start} to {self.end}"
            )
        if self.types == ():
            raise ValueError(EMPTY_EVENT_TYPES)
        if self.edge_ids is not None and (
            not self.edge_ids or not all(map(_is_edge_id, self.edge_ids))
        ):
            raise ValueError(
                f"a slice's edges are positive edge IDs, got {self.edge_ids!r}"
            )

    def halves(self) -> tuple[Self, Self] | None:
        """Two slices that together read this one, or None when it can't be split.

        Time is split first, on a whole second; a one-second slice splits its event
        types, then its edges.
        """
        seconds = (self.end - self.start) // SECOND
        if seconds > 1:
            middle = self.start + seconds // 2 * SECOND
            return replace(self, end=middle), replace(self, start=middle)
        return scope_halves(self)


class Unverified(StrEnum):
    """Why the events of a time range could not be checked complete."""

    COUNTS_DIFFER = "the VCO's event count did not match the events read"
    TIME_LIMIT = "the events were not read within the time allowed"
    CROWDED_SECOND = "too many events in one second to check"
    LATE_ARRIVALS = "events recorded after their month ended could not be checked"
    UNCHECKABLE = "the VCO returned events that could not be checked"
    NOT_ASKED_FOR = "the VCO returned events outside the IDs and times asked for"
    REPAIR_LIMIT = "too many events returned since the repair point to look at again"


class PageFault(StrEnum):
    """Why the pages of a newest-first read could not be trusted."""

    ORDER = "events came back out of order"
    REPEAT = "an event came back twice"
    PAGE_FILL = "a page did not hold its page size"
    PAGE_SIZE = "a page did not report the page size asked for"
    PAGES_ENDED = "the VCO named no next page"
    TIME_LIMIT = "the pages were not read within the time allowed"


@dataclass(frozen=True, slots=True)
class ReadFailed:
    """A failed read: the error's type, and the VCO's message when it sent one."""

    error_type: str
    """The name of the error's class."""
    message: str | None
    """The VCO's message, never the whole error text."""

    @property
    def text(self) -> str:
        """The failure in words: the error's type, and the VCO's message if any."""
        detail = (
            self.error_type
            if self.message is None
            else f"{self.error_type}: {self.message}"
        )
        return f"the read failed ({detail})"


type GapReason = Unverified | PageFault | ReadFailed
"""Why a time range's events could not be checked complete."""


@dataclass(frozen=True, slots=True)
class UnresolvedRange:
    """A time range whose events could not be checked complete, and why."""

    start: datetime
    """The range's first second, UTC."""
    end: datetime
    """The second after the range's last one, UTC."""
    reason: GapReason
    """Why its events could not be checked; those that were read are kept."""

    @property
    def text(self) -> str:
        """The range, in UTC, and why its events may be incomplete."""
        reason = (
            self.reason.text
            if isinstance(self.reason, ReadFailed)
            else self.reason.value
        )
        return (
            f"events from {self.start.isoformat()} to {self.end.isoformat()} "
            f"may be incomplete: {reason}"
        )


def _unresolved(part: _EventSlice, reason: Unverified | ReadFailed) -> UnresolvedRange:
    return UnresolvedRange(part.start, part.end, reason)


@dataclass(frozen=True, slots=True)
class EnterpriseEvents:
    """An enterprise's events in an interval, oldest first, and the ranges unchecked."""

    rows: tuple[GetEnterpriseEventsItem, ...]
    """Each event once, by ``logicalId``, in ``eventTime`` order."""
    unresolved: tuple[UnresolvedRange, ...]
    """The time ranges whose events could not be checked complete."""
    start: datetime
    """The start of the interval read: the start asked for, up to a whole second."""
    end: datetime
    """The end of the interval read: the end asked for, at most the read's start."""
    stopped_at: datetime | None
    """The ``eventTime`` of the last row kept whenever the read stopped at
    ``max_items``, even when nothing remained after it; None otherwise."""
    filter_report: FilterReport
    """The filter and sort the VCO applied to the read, and what pyvelo applied."""
    scanned: int
    """The rows the VCO returned, before pyvelo's filter, clipping and deduplication."""


@dataclass(frozen=True, slots=True)
class _Sweep:
    """The sweep of one month: the late arrivals among its events in the window."""

    part: _EventSlice
    """The window within the month and the day after it, with its types and edges."""
    month_end: datetime
    """The first second of the next month."""

    @property
    def start(self) -> datetime:
        """The earliest event time the sweep can add."""
        return self.part.start

    def halves(self) -> tuple[Self, Self] | None:
        """Two sweeps that together read this one, by type then edge, or None."""
        halves = scope_halves(self.part)
        if halves is None:
            return None
        return replace(self, part=halves[0]), replace(self, part=halves[1])


type _Job = _EventSlice | _Sweep


def _month_start(when: datetime) -> datetime:
    return when.replace(day=1, hour=0, minute=0, second=0, microsecond=0)


def _sweeps(
    root: _EventSlice, bracket: AgeBracket | None, now: datetime
) -> list[_Sweep]:
    """A sweep for each month whose events may be recent rows and whose end is near."""
    earliest = root.start
    if bracket is not None and bracket.upper is not None:
        earliest = max(earliest, now - CLOCK_MARGIN - bracket.upper)
    if earliest >= root.end:
        return []
    sweeps: list[_Sweep] = []
    month = _month_start(earliest)
    while month < root.end:
        month_end = _month_start(month + 32 * DAY)
        # A day each side of the month's end allows for the VCO's time zone. An event
        # two days before the end is received in its month: the longest lag seen is 8 h.
        if month_end - DAY <= now and root.end > month_end - _LATEST_RECEIPT:
            part = replace(
                root,
                start=max(root.start, month),
                end=min(root.end, month_end + DAY),
            )
            sweeps.append(_Sweep(part, month_end))
        month = month_end
    return sweeps


class _Route(Enum):
    RECENT = "recent"
    ARCHIVED = "archived"
    UNKNOWN = "unknown"


def _route(part: _EventSlice, bracket: AgeBracket | None, now: datetime) -> _Route:
    if bracket is None:
        return _Route.UNKNOWN
    if part.start >= bracket.oldest_recent(now + _SLICE_TIME):
        return _Route.RECENT
    if bracket.upper is not None and part.end < now - CLOCK_MARGIN - bracket.upper:
        return _Route.ARCHIVED
    return _Route.UNKNOWN


def read_failure(error: Exception) -> ReadFailed:
    """*error* as a failed read: its type, and the VCO's message when it sent one."""
    match error:
        case VcoOperationError():
            message = error.error
        case VcoApiError():
            message = error.message
        case VcoHttpError():
            message = f"HTTP {error.status_code}"
        case _:
            message = None
    return ReadFailed(type(error).__name__, message)


@dataclass(frozen=True, slots=True)
class _Outcome[W]:
    rows: tuple[GetEnterpriseEventsItem, ...] = ()
    children: tuple[W, ...] = ()
    unresolved: tuple[UnresolvedRange, ...] = ()


def _distinct(rows: Iterable[GetEnterpriseEventsItem]) -> list[GetEnterpriseEventsItem]:
    first: dict[UUID, GetEnterpriseEventsItem] = {}
    for row in rows:
        first.setdefault(row.logical_id, row)
    return list(first.values())


@final
class _Pool[W]:
    """Runs items in path order, a few at a time; an item's children take its place.

    With ``max_items``, it stops once that many rows lie before every open ``floor``.
    A ``held`` item starts only once no other open item has an earlier floor.
    """

    def __init__(
        self,
        roots: Sequence[W],
        *,
        run: Callable[[W], Coroutine[None, None, _Outcome[W]]],
        floor: Callable[[W], datetime],
        held: Callable[[W], bool],
        max_items: int | None,
    ) -> None:
        """A pool holding *roots*, not started."""
        self._run = run
        self._floor = floor
        self._held = held
        self._max_items = max_items
        self._pending: list[_Path] = []
        self._items: dict[_Path, W] = {}
        self._running: dict[asyncio.Task[_Outcome[W]], _Path] = {}
        self.finished: dict[_Path, _Outcome[W]] = {}
        self._seen: set[UUID] = set()
        self._unsettled: list[datetime] = []
        self._settled_rows = 0
        self.cut = False
        for index, root in enumerate(roots):
            self._push((index,), root)

    def _push(self, path: _Path, item: W) -> None:
        self._items[path] = item
        self._pending.append(path)

    def _startable(self) -> _Path | None:
        open_paths = [*self._pending, *self._running.values()]
        for path in sorted(self._pending):
            item = self._items[path]
            if not self._held(item) or all(
                self._floor(self._items[other]) >= self._floor(item)
                for other in open_paths
            ):
                self._pending.remove(path)
                return path
        return None

    async def drain(self) -> None:
        """Run every item, or stop early once ``max_items`` rows are settled.

        An error that escapes an item's run is raised as itself.
        """
        try:
            await self._drain()
        except ExceptionGroup as group_error:
            [error, *others] = group_error.exceptions
            if others:
                raise
            raise error from None

    async def _drain(self) -> None:
        async with asyncio.TaskGroup() as group:
            while self._pending or self._running:
                while len(self._running) < _SLICES_IN_FLIGHT and (
                    (path := self._startable()) is not None
                ):
                    task = group.create_task(self._run(self._items[path]))
                    self._running[task] = path
                done, _ = await asyncio.wait(
                    self._running, return_when=asyncio.FIRST_COMPLETED
                )
                for task in done:
                    path = self._running.pop(task)
                    if task.cancelled() or task.exception() is not None:
                        continue
                    outcome = task.result()
                    self.finished[path] = outcome
                    self._note(outcome.rows)
                    for index, child in enumerate(outcome.children):
                        self._push((*path, index), child)
                if self._settled():
                    for task in self._running:
                        task.cancel()
                    self._running.clear()
                    self._pending.clear()
                    self.cut = True

    def _note(self, rows: Iterable[GetEnterpriseEventsItem]) -> None:
        for row in rows:
            if row.logical_id not in self._seen:
                self._seen.add(row.logical_id)
                heapq.heappush(self._unsettled, row.event_time)

    def _settled(self) -> bool:
        if self._max_items is None or not (self._pending or self._running):
            return False
        if len(self._seen) < self._max_items:
            return False
        open_paths = [*self._running.values(), *self._pending]
        boundary = min(self._floor(self._items[path]) for path in open_paths)
        # The boundary never moves back: an item's children start no earlier than it.
        while self._unsettled and self._unsettled[0] < boundary:
            _ = heapq.heappop(self._unsettled)
            self._settled_rows += 1
        return self._settled_rows >= self._max_items

    def outcomes(self) -> list[tuple[W, _Outcome[W]]]:
        """The finished items and their outcomes, in the read's order."""
        return [
            (self._items[path], self.finished[path]) for path in sorted(self.finished)
        ]


@dataclass(frozen=True, slots=True)
class _Requests:
    page: GetEnterpriseEvents
    count: EnterpriseEventCount
    keep: Predicate | None


@dataclass(frozen=True, slots=True)
class _Plans:
    """The read's filter plan for each type set, made once each."""

    filters: Filter | None
    _made: dict[EventTypes, Split[ApiFilterTree]] = field(
        default_factory=dict[EventTypes, Split[ApiFilterTree]], init=False
    )

    def of(self, types: EventTypes) -> Split[ApiFilterTree]:
        """The plan for *filters* ANDed with *types*; refuses a filter it can't send."""
        if (plan := self._made.get(types)) is not None:
            return plan
        type_filter = (
            None
            if types is None
            else Condition(field="event", op="in", value=[str(t) for t in types])
        )
        conditions = [f for f in (self.filters, type_filter) if f is not None]
        plan = self._made[types] = split(
            All(all=conditions) if conditions else None,
            EVENT_READ_FILTERS,
            None,
            sort=list(_OLDEST_FIRST),
        )
        return plan


@dataclass(frozen=True, slots=True)
class _SliceReader:
    reads: EventReads
    enterprise_id: int | MISSING
    plans: _Plans
    bracket: AgeBracket | None
    clock: Callable[[], datetime]
    sweep_keep: Predicate | None

    def requests(self, part: _EventSlice) -> _Requests:
        """The page and count requests of *part*, and the rows pyvelo keeps.

        The page may hold rows of the end second, which are clipped; the count
        takes the end second off, since it counts the end.
        """
        plan = self.plans.of(part.types)._replace(params={})
        page = GetEnterpriseEvents(
            enterprise_id=self.enterprise_id,
            interval=ApiInterval(start=part.start, end=part.end),
            edge_id=_sent_edge_ids(part.edge_ids),
            limit=EVENT_PAGE_LIMIT,
        )
        count = EnterpriseEventCount(
            enterprise_id=self.enterprise_id,
            interval=ApiInterval(start=part.start, end=part.end - SECOND),
            edge_id=_sent_edge_ids(part.edge_ids),
        )
        return _Requests(
            page=plan.request(page), count=plan.request(count), keep=plan.client
        )

    async def run(self, job: _Job) -> _Outcome[_Job]:
        """*job*'s rows, the jobs to run instead, or why it is unresolved."""
        if isinstance(job, _Sweep):
            return await self.sweep(job)
        return await self.read(job)

    async def read(self, part: _EventSlice) -> _Outcome[_Job]:
        """*part*'s rows, the halves to read instead, or why it is unresolved."""
        now = self.clock()
        route = _route(part, self.bracket, now)
        requests = self.requests(part)
        try:
            return await self._read(part, route, requests, now + _SLICE_TIME)
        except READ_ERRORS as error:
            return _Outcome(unresolved=(_unresolved(part, read_failure(error)),))

    async def _read(
        self, part: _EventSlice, route: _Route, requests: _Requests, deadline: datetime
    ) -> _Outcome[_Job]:
        first = await self.reads.page(requests.page)
        if not first.metadata.more:
            return _Outcome(rows=_kept(part, first.data, requests.keep))
        checked = (
            Unverified.CROWDED_SECOND
            if route is _Route.UNKNOWN
            else await self._checked(part, requests, first, deadline)
        )
        if not isinstance(checked, Unverified):
            return _Outcome(rows=_kept(part, checked, requests.keep))
        halves = part.halves()
        if halves is not None:
            return _Outcome(children=halves)
        return _Outcome(
            rows=_kept(part, first.data, requests.keep),
            unresolved=(_unresolved(part, checked),),
        )

    async def _checked(
        self,
        part: _EventSlice,
        requests: _Requests,
        first: PaginatedResult[GetEnterpriseEventsItem],
        deadline: datetime,
    ) -> list[GetEnterpriseEventsItem] | Unverified:
        before = await self.reads.count(requests.count)
        rows = list(first.data)
        page = first.metadata
        cursors: set[str] = set()
        while (
            page.more
            and page.next_page_link is not None
            and page.next_page_link not in cursors
            and self.clock() <= deadline
        ):
            cursors.add(page.next_page_link)
            reply = await self.reads.page(
                requests.page.model_copy(update={"next_page_link": page.next_page_link})
            )
            rows.extend(reply.data)
            page = reply.metadata
        after = await self.reads.count(requests.count)
        if self.clock() > deadline:
            return Unverified.TIME_LIMIT
        clipped = _clipped(part, rows)
        if not before == after == len({row.logical_id for row in clipped}):
            return Unverified.COUNTS_DIFFER
        return clipped

    async def sweep(self, job: _Sweep) -> _Outcome[_Job]:
        """*job*'s late arrivals, the halves to sweep instead, or why it failed."""
        now = self.clock()
        part = job.part
        request = newest_first_request(
            self.enterprise_id,
            types=part.types,
            edge_ids=part.edge_ids,
            rules=[CreatedRule.at("greaterOrEquals", job.month_end - DAY)],
            interval=ApiInterval(
                start=part.start, end=min(job.month_end + DAY, floor_to(now, SECOND))
            ),
        )
        try:
            swept = await read_newest_first(
                self.reads.sweep_page,
                request,
                clock=self.clock,
                deadline=now + _SLICE_TIME,
            )
        except READ_ERRORS as error:
            return _Outcome(unresolved=(_unresolved(part, read_failure(error)),))
        rows = scoped_rows(swept.rows, part.edge_ids)
        fault = swept.fault
        if fault is None:
            return _Outcome(rows=_kept(part, rows, self.sweep_keep))
        halves = job.halves()
        if halves is not None:
            return _Outcome(children=halves)
        _LOG.debug(
            "late arrivals from %s to %s could not be checked: %s",
            part.start,
            part.end,
            fault,
        )
        return _Outcome(
            rows=_kept(part, rows, self.sweep_keep),
            unresolved=(_unresolved(part, Unverified.LATE_ARRIVALS),),
        )


def scoped_rows(
    rows: Iterable[GetEnterpriseEventsItem], edge_ids: tuple[int, ...] | None
) -> list[GetEnterpriseEventsItem]:
    """*rows* of a newest-first read, given the ``edge_id`` when *edge_ids* names one.

    The newest-first read returns no ``edge_id``.
    """
    match edge_ids:
        case (edge_id,):
            return [row.model_copy(update={"edge_id": edge_id}) for row in rows]
        case _:
            return list(rows)


@dataclass(frozen=True, slots=True)
class NewestFirst:
    """The recent rows of a newest-first read or page, and whether they were trusted."""

    rows: tuple[GetEnterpriseEventsItem, ...]
    """The recent rows read, newest first, up to the first archived row or fault."""
    fault: PageFault | None
    """Why a page could not be trusted; None when every page passed its checks."""
    archived: bool
    """Whether a page read held an archived row."""


async def read_newest_first(
    read_page: PageReader,
    request: GetEnterpriseEventPage,
    *,
    clock: Callable[[], datetime],
    deadline: datetime,
) -> NewestFirst:
    """The recent rows *request* selects, page by page, until an archived row.

    Checks each page: order, no repeated ``id``, full pages, read by *deadline*.
    """
    rows: list[GetEnterpriseEventsItem] = []
    ids: set[int | MISSING] = set()
    page_request = request
    while True:
        reply = await read_page(page_request)
        page = _checked_page(reply, rows[-1:], ids)
        if page.fault is not None:
            return NewestFirst(tuple(rows), page.fault, page.archived)
        if clock() > deadline:
            return NewestFirst(tuple(rows), PageFault.TIME_LIMIT, page.archived)
        rows.extend(page.rows)
        ids.update(row.id_ for row in page.rows)
        if page.archived or not reply.metadata.more:
            return NewestFirst(tuple(rows), None, page.archived)
        cursor = reply.metadata.next_page_link
        if cursor is None:
            return NewestFirst(tuple(rows), PageFault.PAGES_ENDED, page.archived)
        page_request = request.model_copy(update={"next_page_link": cursor})


def _checked_page(
    reply: PaginatedResult[GetEnterpriseEventsItem],
    previous: Sequence[GetEnterpriseEventsItem],
    ids: AbstractSet[int | MISSING],
) -> NewestFirst:
    """The recent rows leading one newest-first page, checked after *previous*.

    *ids* are the IDs of the rows read before it.
    """
    recent = _recent_prefix(reply.data)
    if recent is None:
        return NewestFirst((), PageFault.ORDER, archived=True)
    archived = len(recent) < len(reply.data)
    fault = _page_fault(reply, recent, previous, ids)
    return NewestFirst(tuple(recent), fault, archived)


def _recent_prefix(
    rows: Sequence[GetEnterpriseEventsItem],
) -> list[GetEnterpriseEventsItem] | None:
    """The recent rows leading *rows*; None when one follows an archived row."""
    recent = list(takewhile(is_recent, rows))
    if any(is_recent(row) for row in rows[len(recent) :]):
        return None
    return recent


def _page_fault(
    reply: PaginatedResult[GetEnterpriseEventsItem],
    recent: Sequence[GetEnterpriseEventsItem],
    previous: Sequence[GetEnterpriseEventsItem],
    ids: AbstractSet[int | MISSING],
) -> PageFault | None:
    """Why a sweep's page can't be trusted, or None."""
    if reply.metadata.limit != EVENT_PAGE_LIMIT:
        return PageFault.PAGE_SIZE
    size = len(reply.data)
    if size > EVENT_PAGE_LIMIT or (reply.metadata.more and size < EVENT_PAGE_LIMIT):
        return PageFault.PAGE_FILL
    times = [row.event_time for row in (*previous, *recent)]
    if any(earlier < later for earlier, later in pairwise(times)):
        return PageFault.ORDER
    page_ids = [row.id_ for row in recent]
    if len(set(page_ids)) < len(page_ids) or not ids.isdisjoint(page_ids):
        return PageFault.REPEAT
    return None


def _clipped(
    part: _EventSlice, rows: Iterable[GetEnterpriseEventsItem]
) -> list[GetEnterpriseEventsItem]:
    return [row for row in rows if part.start <= row.event_time < part.end]


def _kept(
    part: _EventSlice, rows: Iterable[GetEnterpriseEventsItem], keep: Predicate | None
) -> tuple[GetEnterpriseEventsItem, ...]:
    return tuple(row for row in _clipped(part, rows) if keep is None or keep(row))


def _edge_ids(plan: Split[ApiFilterTree]) -> tuple[int, ...] | None:
    """The edges *plan* sends; refuses any other test of ``edge_id``."""
    if any(
        condition.field == _EDGE_FIELD
        for part in plan.report.local
        for condition in iter_conditions(part)
    ):
        raise FilterError(
            "an event read's edge_id filter is one edge_id == or in condition, ANDed "
            "with the rest of the filter"
        )
    values = plan.params.get(_EDGE_FIELD)
    if values is None:
        return None
    edge_ids = [value for value in values if _is_edge_id(value)]
    if len(edge_ids) != len(values):
        raise FilterError(
            f"an event read's edge_id filter takes positive edge IDs, got {values!r}: "
            f"the VCO cannot select enterprise-level events by edge"
        )
    return tuple(dict.fromkeys(edge_ids))


def _sweep_keep(plan: Split[ApiFilterTree]) -> Predicate | None:
    """The test of every part of *plan*'s filter but the edges, which sweeps send."""
    parts = [
        part
        for part in (*plan.report.sent, *plan.report.local)
        if not (isinstance(part, Condition) and part.field == _EDGE_FIELD)
    ]
    return item_test(All(all=parts) if parts else None, EVENT_READ_FILTERS, None)


@dataclass(frozen=True, slots=True)
class ReadScope:
    """An event read's types and filters, checked, with the filter plans it sends."""

    types: EventTypes
    """The event types read; None for every type."""
    plans: _Plans
    """The filter plan for each type set."""
    edge_ids: tuple[int, ...] | None
    """The edges read; None for the whole enterprise."""

    @classmethod
    def of(
        cls, types: Iterable[EventType | str] | None, filters: Filter | None
    ) -> Self:
        """The scope of *types* and *filters*; refuses no types or a bad filter."""
        type_set = None if types is None else tuple(types)
        if type_set == ():
            raise ValueError(EMPTY_EVENT_TYPES)
        plans = _Plans(filters)
        return cls(type_set, plans, _edge_ids(plans.of(type_set)))

    def newest_first_test(self) -> Predicate | None:
        """The test pyvelo applies to newest-first rows: every filter but the edges."""
        return _sweep_keep(self.plans.of(None))


@dataclass(slots=True)
class _Tally:
    rows: int = 0


def _counted[R](
    read: Callable[[R], Awaitable[PaginatedResult[GetEnterpriseEventsItem]]],
    tally: _Tally,
) -> Callable[[R], Awaitable[PaginatedResult[GetEnterpriseEventsItem]]]:
    async def counted(request: R) -> PaginatedResult[GetEnterpriseEventsItem]:
        reply = await read(request)
        tally.rows += len(reply.data)
        return reply

    return counted


async def read_sliced_events(  # noqa: PLR0913 (the read's whole scope, all keyword-only)
    reads: EventReads,
    enterprise_id: int | MISSING,
    *,
    start: datetime,
    end: datetime | None,
    types: Iterable[EventType | str] | None,
    filters: Filter | None,
    bracket: Callable[[], Awaitable[AgeBracket | None]],
    clock: Callable[[], datetime],
    max_items: int | None,
) -> EnterpriseEvents:
    """Every event in ``[start, end)`` once, oldest first, or the ranges not verified.

    *end* is clamped to the second the read starts; None reads up to it. An
    ``edge_id`` ``==`` or ``in`` condition ANDed in *filters* scopes the read to those
    edges.
    *filters* the VCO can't apply are applied to the rows read. With *max_items*, the
    result is the earliest *max_items* events and ``stopped_at`` names where it
    stopped. *bracket* is awaited once the arguments are checked.
    """
    if max_items is not None and max_items < 1:
        raise ValueError(f"max_items is None or at least 1, got {max_items}")
    first = ceil_to(as_utc(start), SECOND)
    asked_end = None if end is None else ceil_to(as_utc(end), SECOND)
    if asked_end is not None and first >= asked_end:
        raise ValueError(f"an event read starts before it ends, got {start} to {end}")
    scope = ReadScope.of(types, filters)
    plans = scope.plans
    plan = plans.of(scope.types)
    sweep_keep = scope.newest_first_test()
    now = as_utc(clock())
    clamped = floor_to(now, SECOND)
    if asked_end is not None:
        clamped = min(asked_end, clamped)
    if clamped <= first:
        return EnterpriseEvents(
            rows=(),
            unresolved=(),
            start=first,
            end=first,
            stopped_at=None,
            filter_report=plan.report,
            scanned=0,
        )
    root = _EventSlice(first, clamped, scope.types, scope.edge_ids)
    tally = _Tally()
    reader = _SliceReader(
        EventReads(
            page=_counted(reads.page, tally),
            count=reads.count,
            sweep_page=_counted(reads.sweep_page, tally),
        ),
        enterprise_id,
        plans,
        await bracket(),
        clock,
        sweep_keep,
    )
    jobs: list[_Job] = [root, *_sweeps(root, reader.bracket, now)]
    pool = _Pool[_Job](
        sorted(jobs, key=lambda job: (job.start, isinstance(job, _EventSlice))),
        run=reader.run,
        floor=lambda job: job.start,
        held=lambda job: isinstance(job, _Sweep),
        max_items=max_items,
    )
    await pool.drain()
    outcomes = sorted(pool.outcomes(), key=lambda done: isinstance(done[0], _Sweep))
    rows = sorted(
        _distinct(row for _, outcome in outcomes for row in outcome.rows),
        key=lambda row: row.event_time,
    )
    unresolved = sorted(
        dict.fromkeys(u for _, outcome in outcomes for u in outcome.unresolved),
        key=lambda u: (u.start, u.end),
    )
    stopped_at = None
    if max_items is not None and (pool.cut or len(rows) > max_items):
        rows = rows[:max_items]
        stopped_at = rows[-1].event_time
        unresolved = [u for u in unresolved if u.start <= stopped_at]
    return EnterpriseEvents(
        rows=tuple(rows),
        unresolved=tuple(unresolved),
        start=first,
        end=clamped,
        stopped_at=stopped_at,
        filter_report=plan.report,
        scanned=tally.rows,
    )
