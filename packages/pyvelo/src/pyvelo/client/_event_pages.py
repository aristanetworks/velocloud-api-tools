"""Shared enterprise event scopes, requests and checked newest-first pages."""

from collections.abc import Awaitable, Callable, Iterable, Sequence
from collections.abc import Set as AbstractSet
from dataclasses import dataclass, field, replace
from datetime import datetime
from enum import StrEnum
from itertools import pairwise, takewhile
from typing import TYPE_CHECKING, Final, Protocol, Self, TypeGuard

from pydantic import MISSING

from pyvelo.client._event_age import is_recent
from pyvelo.client.filters.spec import FilterError
from pyvelo.client.filters.translate import Predicate, Split, item_test, split
from pyvelo.client.schemas.event import (
    EVENT_PAGE_LIMIT,
    EVENT_READ_FILTERS,
    CreatedRule,
    EventPageFilter,
    EventRule,
    EventTypeInput,
    EventTypeRule,
    EventTypes,
    GetEnterpriseEventPage,
    GetEnterpriseEventsItem,
    IdRule,
    event_type_set,
)
from pyvelo.core import ApiFilterTree, ApiInterval, PaginatedResult
from pyvelo.core.filters import (
    All,
    Condition,
    Filter,
    Scalar,
    SortKey,
    iter_conditions,
)

if TYPE_CHECKING:
    from _typeshed import DataclassInstance

    class _Scoped(DataclassInstance, Protocol):
        @property
        def types(self) -> EventTypes: ...

        @property
        def edge_ids(self) -> tuple[int, ...] | None: ...


_EDGE_FIELD: Final = "edge_id"
_OLDEST_FIRST: Final = (SortKey(field="event_time", dir="asc"),)

type PageReader = Callable[
    [GetEnterpriseEventPage], Awaitable[PaginatedResult[GetEnterpriseEventsItem]]
]
"""Reads one page of the newest-first enterprise event read."""


def is_edge_id(value: Scalar) -> TypeGuard[int]:
    return type(value) is int and value > 0


def _halved[T](
    values: tuple[T, ...] | None,
) -> tuple[tuple[T, ...], tuple[T, ...]] | None:
    if values is None or len(values) < 2:  # noqa: PLR2004 (two halves)
        return None
    middle = len(values) // 2
    return values[:middle], values[middle:]


def sent_edge_ids(edge_ids: tuple[int, ...] | None) -> list[int] | MISSING:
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
        edge_id=sent_edge_ids(edge_ids),
        filter=EventPageFilter(rules=[*sent, *rules], limit=EVENT_PAGE_LIMIT),
    )


def scope_halves[S: _Scoped](part: S) -> tuple[S, S] | None:
    """*part* with its types in halves, else its edges; None when neither splits."""
    if (types := _halved(part.types)) is not None:
        return replace(part, types=types[0]), replace(part, types=types[1])
    if (edges := _halved(part.edge_ids)) is not None:
        return replace(part, edge_ids=edges[0]), replace(part, edge_ids=edges[1])
    return None


class PageFault(StrEnum):
    """Why the pages of a newest-first read could not be trusted."""

    ORDER = "events came back out of order"
    REPEAT = "an event came back twice"
    PAGE_FILL = "a page did not hold its page size"
    PAGE_SIZE = "a page did not report the page size asked for"
    PAGES_ENDED = "the VCO named no next page"
    TIME_LIMIT = "the pages were not read within the time allowed"


@dataclass(frozen=True, slots=True)
class EventPlans:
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
            else Condition(field="event", op="in", value=list(types))
        )
        conditions = [f for f in (self.filters, type_filter) if f is not None]
        plan = self._made[types] = split(
            All(all=conditions) if conditions else None,
            EVENT_READ_FILTERS,
            None,
            sort=list(_OLDEST_FIRST),
        )
        return plan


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
    edge_ids = [value for value in values if is_edge_id(value)]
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
    plans: EventPlans
    """The filter plan for each type set."""
    edge_ids: tuple[int, ...] | None
    """The edges read; None for the whole enterprise."""

    @classmethod
    def of(cls, types: EventTypeInput | None, filters: Filter | None) -> Self:
        """The scope of *types* and *filters*; refuses no types or a bad filter."""
        type_set = None if types is None else event_type_set(types)
        plans = EventPlans(filters)
        return cls(type_set, plans, _edge_ids(plans.of(type_set)))

    def newest_first_test(self) -> Predicate | None:
        """The test pyvelo applies to newest-first rows: every filter but the edges."""
        return _sweep_keep(self.plans.of(None))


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


@dataclass(frozen=True, slots=True)
class PollScope:
    """The immutable selection and local test needed by a poll."""

    types: EventTypes
    edge_ids: tuple[int, ...] | None
    keep: Predicate | None

    @classmethod
    def of(cls, types: EventTypes, filters: Filter | None) -> Self:
        """Validate the selection without retaining the mutable filter plans."""
        scope = ReadScope.of(types, filters)
        return cls(scope.types, scope.edge_ids, scope.newest_first_test())
