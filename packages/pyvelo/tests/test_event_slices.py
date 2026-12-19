import asyncio
import logging
import random
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, Literal, TypedDict, Unpack
from uuid import UUID

import pytest
from event_rows import event_item
from pydantic import MISSING
from pyvelo.client._event_age import AgeBracket
from pyvelo.client._event_slices import (
    EnterpriseEvents,
    EventReads,
    ReadFailed,
    UnresolvedRange,
    Unverified,
    read_sliced_events,
)
from pyvelo.client.enums.event import EventType
from pyvelo.client.exceptions import VcoOperationError, VcoReadOnlyError
from pyvelo.client.filters.spec import FilterError
from pyvelo.client.schemas.event import (
    EVENT_PAGE_LIMIT,
    CreatedRule,
    EventTypeRule,
    GetEnterpriseEventPage,
    GetEnterpriseEvents,
    GetEnterpriseEventsItem,
)
from pyvelo.core import DAY, SECOND, ApiInterval, PaginatedResult, missing_or
from pyvelo.core.base import PaginationMetadata
from pyvelo.core.filters import All, Condition, F, Filter, S

_SLICES_LOGGER = "pyvelo.client._event_slices"
_NOW = datetime(2026, 6, 15, 12, 0, tzinfo=UTC)
_RETENTION = timedelta(days=30)
_BRACKET = AgeBracket(
    lower=_RETENTION - timedelta(hours=1),
    upper=_RETENTION + timedelta(hours=1),
    likely_days=30,
)
_TYPES = (EventType.EDGE_DOWN, EventType.EDGE_UP, EventType.LINK_DEAD)
_CATEGORIES = ("SYSTEM", "NETWORK")


def _ago(days: float) -> datetime:
    return _NOW - timedelta(days=days)


def _rows(
    start: datetime, end: datetime, every: timedelta, *, at: int = 17
) -> list[GetEnterpriseEventsItem]:
    rows: list[GetEnterpriseEventsItem] = []
    when = start.replace(second=at)
    while when < end:
        index = len(rows)
        rows.append(
            event_item(
                event_time=when,
                event=_TYPES[index % 3],
                edge_id=1 + index % 3,
                category=_CATEGORIES[index % 2],
            )
        )
        when += every
    return rows


def _burst(when: datetime, size: int) -> list[GetEnterpriseEventsItem]:
    return [
        event_item(event_time=when, event=_TYPES[i % 2], edge_id=1 + i % 2)
        for i in range(size)
    ]


def _wire_values(clause: dict[str, Any]) -> list[str]:
    value = clause["value"]
    return value if isinstance(value, list) else [value]


def _interval(params: dict[str, Any]) -> tuple[datetime, datetime]:
    return (
        datetime.fromisoformat(params["interval"]["start"]),
        datetime.fromisoformat(params["interval"]["end"]),
    )


def _field(row: GetEnterpriseEventsItem, name: str) -> str:
    return str({"event": row.event, "severity": row.severity}[name])


def _sweep_types(request: GetEnterpriseEventPage) -> list[str] | None:
    rules = request.filter.rules
    return next((r.values for r in rules if isinstance(r, EventTypeRule)), None)


def _sweep_edges(request: GetEnterpriseEventPage) -> list[int] | None:
    edges = request.edge_id
    return [edges] if isinstance(edges, int) else missing_or(edges, None)


def _received_from(request: GetEnterpriseEventPage) -> datetime:
    [rule] = [r for r in request.filter.rules if isinstance(r, CreatedRule)]
    assert rule.op == "greaterOrEquals"
    return datetime.fromisoformat(rule.values[0]).replace(tzinfo=UTC)


def _month(when: datetime) -> tuple[int, int]:
    return when.year, when.month


type _PageFaultName = Literal[
    "swapped",
    "archived_first",
    "newer_than_last_page",
    "repeated_in_page",
    "repeated_from_last_page",
    "short",
    "long",
    "page_size",
    "no_page_size",
    "no_cursor",
]
type _Fault = _PageFaultName | Literal["slow", "error"]
type _Rows = list[GetEnterpriseEventsItem]
type _PageFault = Callable[
    [_Rows, PaginationMetadata, Sequence[GetEnterpriseEventsItem]],
    tuple[_Rows, PaginationMetadata],
]

_PAGE_FAULTS: Mapping[_PageFaultName, _PageFault] = {
    "swapped": lambda data, meta, _: ([data[1], data[0], *data[2:]], meta),
    "archived_first": lambda data, meta, _: (
        [data[0].model_copy(update={"id_": MISSING}), *data[1:]],
        meta,
    ),
    "newer_than_last_page": lambda data, meta, previous: (
        [
            *(
                row.model_copy(
                    update={"id_": 10**9, "event_time": row.event_time + SECOND}
                )
                for row in previous
            ),
            *data[1:],
        ],
        meta,
    ),
    "repeated_in_page": lambda data, meta, _: ([data[0], data[0], *data[2:]], meta),
    "repeated_from_last_page": lambda data, meta, previous: (
        [*previous, *data[1:]],
        meta,
    ),
    "short": lambda data, meta, _: (data[:-1], meta),
    "long": lambda data, meta, _: (
        [*data, data[-1].model_copy(update={"id_": 10**9})],
        meta,
    ),
    "page_size": lambda data, meta, _: (
        data,
        meta.model_copy(update={"limit": EVENT_PAGE_LIMIT // 2}),
    ),
    "no_page_size": lambda data, meta, _: (
        data,
        meta.model_copy(update={"limit": None}),
    ),
    "no_cursor": lambda data, meta, _: (
        data,
        meta.model_copy(update={"next_page_link": None}),
    ),
}


@dataclass
class _FakeVco:
    rows: list[GetEnterpriseEventsItem]
    page_size: int = 40
    now: datetime = _NOW
    tick: timedelta = timedelta(0)
    delays: random.Random | None = None
    fail_within: tuple[datetime, timedelta] | None = None
    raises: Exception | None = None
    stale_after: timedelta | None = None
    lost_reads: int = 0
    counts: int = 0
    first_pages: dict[str, datetime] = field(default_factory=dict[str, datetime])
    intervals: list[tuple[datetime, datetime]] = field(
        default_factory=list[tuple[datetime, datetime]]
    )
    edge_scopes: list[object] = field(default_factory=list[object])
    zone: timedelta = timedelta(0)
    fault: _Fault | None = None
    fault_page: int = 0
    fault_only_wide: bool = False
    sweep_delay: float = 0
    sweeps: list[GetEnterpriseEventPage] = field(
        default_factory=list[GetEnterpriseEventPage]
    )
    listed: set[UUID] = field(default_factory=set[UUID])

    def __post_init__(self) -> None:
        self.rows.sort(key=lambda row: row.event_time)

    def clock(self) -> datetime:
        return self.now

    def reads(self) -> EventReads:
        return EventReads(page=self.page, count=self.count, sweep_page=self.sweep_page)

    def _recent(self, when: datetime) -> bool:
        return self.now - when < _RETENTION

    def _filed(
        self, row: GetEnterpriseEventsItem, start: datetime, end: datetime
    ) -> bool:
        if not self._recent(row.event_time):
            return True
        received = _month(row.created + self.zone)
        return _month(start + self.zone) <= received <= _month(end + self.zone)

    async def _arrive(self, request: GetEnterpriseEvents) -> dict[str, Any]:
        if self.delays is not None:
            await asyncio.sleep(self.delays.random() / 500)
        self.now += self.tick
        params = request.model_dump(mode="json", by_alias=True)
        self.edge_scopes.append(params.get("edgeId"))
        return params

    def _selected(
        self, params: dict[str, Any], *, end_inclusive: bool | None = None
    ) -> list[GetEnterpriseEventsItem]:
        start, end = _interval(params)
        self.intervals.append((start, end))
        inclusive = self._recent(end) if end_inclusive is None else end_inclusive
        edges = params.get("edgeId")
        edge_set = {edges} if isinstance(edges, int) else edges
        clauses: list[dict[str, Any]] = params.get("filters", {}).get("and", [])
        assert {c["field"] for c in clauses} <= {"event", "severity"}
        return [
            row
            for row in self.rows
            if start <= row.event_time
            and (row.event_time <= end if inclusive else row.event_time < end)
            and self._filed(row, start, end)
            and (edge_set is None or row.edge_id in edge_set)
            and all(_field(row, c["field"]) in _wire_values(c) for c in clauses)
        ]

    async def page(
        self, request: GetEnterpriseEvents
    ) -> PaginatedResult[GetEnterpriseEventsItem]:
        params = await self._arrive(request)
        if self.raises is not None:
            raise self.raises
        if self.fail_within is not None:
            moment, widest = self.fail_within
            start, end = _interval(params)
            if start <= moment < end and end - start <= widest:
                raise VcoOperationError("event/getEnterpriseEventsList", "boom")
        selected = self._selected(params)
        spans = not self._recent(selected[0].event_time) if selected else False
        spans = spans and self._recent(selected[-1].event_time)
        recent_first = sorted(
            selected, key=lambda row: not self._recent(row.event_time)
        )
        offset = int(params.get("nextPageLink", 0))
        size = min(params["limit"], self.page_size)
        data = recent_first[offset : offset + size]
        more = offset + size < len(selected)
        if spans and offset:
            self.lost_reads += 1
            data, more = [], False
        data = self._aged(params, offset, data)
        self.listed.update(row.logical_id for row in data)
        return PaginatedResult[GetEnterpriseEventsItem](
            metadata=PaginationMetadata(
                more=more, next_page_link=str(offset + size) if more else None
            ),
            data=data,
        )

    def _aged(
        self,
        params: dict[str, Any],
        offset: int,
        data: list[GetEnterpriseEventsItem],
    ) -> list[GetEnterpriseEventsItem]:
        key = str({name: v for name, v in params.items() if name != "nextPageLink"})
        if offset == 0:
            self.first_pages[key] = self.now
        if self.stale_after is None or not data:
            return data
        if self.now <= self.first_pages[key] + self.stale_after:
            return data
        outside = _interval(params)[0] - timedelta(days=1)
        return [*data[:-1], event_item(event_time=outside)]

    async def count(self, request: GetEnterpriseEvents) -> int:
        self.counts += 1
        return len(self._selected(await self._arrive(request), end_inclusive=True))

    def _swept_rows(
        self, request: GetEnterpriseEventPage
    ) -> list[GetEnterpriseEventsItem]:
        start = request.interval.start
        end = missing_or(request.interval.end, self.now)
        types = _sweep_types(request)
        edges = _sweep_edges(request)
        received = _received_from(request)
        selected = [
            row
            for row in self.rows
            if start <= row.event_time <= end
            and self._filed(row, start, end)
            and row.created >= received
            and (types is None or row.event in types)
            and (edges is None or row.edge_id in edges)
        ]
        selected.sort(key=lambda row: row.event_time, reverse=True)
        selected.sort(key=lambda row: not self._recent(row.event_time))
        return [
            row.model_copy(
                update={"edge_id": MISSING}
                | ({} if self._recent(row.event_time) else {"id_": MISSING})
            )
            for row in selected
        ]

    def _fault_of(self, request: GetEnterpriseEventPage, offset: int) -> _Fault | None:
        wide = (
            len(_sweep_types(request) or ()) > 1 or len(_sweep_edges(request) or ()) > 1
        )
        if offset != self.fault_page * request.filter.limit:
            return None
        return self.fault if wide or not self.fault_only_wide else None

    async def sweep_page(
        self, request: GetEnterpriseEventPage
    ) -> PaginatedResult[GetEnterpriseEventsItem]:
        await asyncio.sleep(self.sweep_delay)
        self.sweeps.append(request)
        rows = self._swept_rows(request)
        limit = request.filter.limit
        offset = int(missing_or(request.next_page_link, "0"))
        data = rows[offset : offset + limit]
        more = offset + limit < len(rows)
        meta = PaginationMetadata(
            limit=limit, more=more, next_page_link=str(offset + limit) if more else None
        )
        match self._fault_of(request, offset):
            case None:
                pass
            case "slow":
                self.now += timedelta(minutes=3)
            case "error":
                raise VcoOperationError("event/getEnterpriseEvents", "boom")
            case page_fault:
                data, meta = _PAGE_FAULTS[page_fault](
                    data, meta, rows[max(offset - 1, 0) : offset]
                )
        return PaginatedResult[GetEnterpriseEventsItem](metadata=meta, data=data)


async def _read(  # noqa: PLR0913 (the read's knobs, all keyword-only)
    vco: _FakeVco,
    *,
    start: datetime,
    end: datetime = _NOW,
    types: Sequence[EventType] | None = None,
    edge_ids: Sequence[int] | None = None,
    filters: Filter | None = None,
    bracket: AgeBracket | None = _BRACKET,
    max_items: int | None = None,
) -> EnterpriseEvents:
    scope = None if edge_ids is None else F.edge_id.in_(list(edge_ids))
    parts = [part for part in (scope, filters) if part is not None]

    async def known_bracket() -> AgeBracket | None:
        return bracket

    return await read_sliced_events(
        vco.reads(),
        7,
        start=start,
        end=end,
        types=types,
        filters=All(all=parts) if parts else None,
        bracket=known_bracket,
        clock=vco.clock,
        max_items=max_items,
    )


def _truth(
    rows: Iterable[GetEnterpriseEventsItem], start: datetime, end: datetime
) -> list[tuple[datetime, str]]:
    return sorted(
        (row.event_time, str(row.logical_id))
        for row in rows
        if start <= row.event_time < end
    )


def _keys(result: EnterpriseEvents) -> list[tuple[datetime, str]]:
    times = [row.event_time for row in result.rows]
    assert times == sorted(times)
    return sorted((row.event_time, str(row.logical_id)) for row in result.rows)


def _span_rows() -> list[GetEnterpriseEventsItem]:
    return [
        *_rows(_ago(33), _NOW, timedelta(minutes=20)),
        *_burst(_ago(20).replace(microsecond=0), 25),
        *_burst(_ago(31).replace(microsecond=0), 25),
    ]


async def test_every_event_once_across_the_retention_age() -> None:
    vco = _FakeVco(_span_rows())
    result = await _read(vco, start=_ago(33))
    assert _keys(result) == _truth(vco.rows, _ago(33), _NOW)
    assert result.unresolved == ()
    assert result.stopped_at is None


async def test_window_edges_are_whole_seconds_start_in_end_out() -> None:
    rows = _rows(_ago(2), _ago(1), timedelta(minutes=5), at=0)
    vco = _FakeVco(rows, page_size=3)
    start, end = rows[10].event_time, rows[40].event_time
    result = await _read(vco, start=start - timedelta(milliseconds=500), end=end)
    assert _keys(result) == _truth(rows, start, end)


async def test_a_slice_whose_counts_fail_is_split_not_trusted() -> None:
    wrong = AgeBracket(
        _RETENTION - timedelta(days=1), _RETENTION - timedelta(hours=12), None
    )
    vco = _FakeVco(_span_rows())
    result = await _read(vco, start=_ago(33), bracket=wrong)
    assert vco.lost_reads > 0
    assert _keys(result) == _truth(vco.rows, _ago(33), _NOW)
    assert result.unresolved == ()


async def test_a_slow_read_is_split_not_trusted() -> None:
    vco = _FakeVco(
        _rows(_ago(3), _ago(1), timedelta(minutes=13)),
        tick=timedelta(seconds=50),
        stale_after=timedelta(seconds=70),
    )
    result = await _read(vco, start=_ago(3), end=_ago(1))
    assert _keys(result) == _truth(vco.rows, _ago(3), _ago(1))
    assert result.unresolved == ()


async def test_without_a_bracket_slices_are_split_and_never_counted() -> None:
    vco = _FakeVco(_rows(_ago(40), _ago(1), timedelta(hours=7)))
    result = await _read(vco, start=_ago(40), end=_ago(1), bracket=None)
    assert vco.counts == 0
    assert _keys(result) == _truth(vco.rows, _ago(40), _ago(1))


async def test_an_archived_window_keeps_its_last_second() -> None:
    rows = _rows(_ago(41), _ago(40), timedelta(hours=2))
    vco = _FakeVco(rows)
    end = rows[-1].event_time + timedelta(seconds=1)
    result = await _read(vco, start=_ago(41), end=end)
    assert _keys(result) == _truth(rows, _ago(41), end)
    assert result.rows[-1].event_time == end - timedelta(seconds=1)


async def test_a_slice_routed_recent_that_holds_archived_rows_keeps_its_end() -> None:
    stale = AgeBracket(_RETENTION + 2 * DAY, _RETENTION + 3 * DAY, None)
    rows = _rows(_ago(31), _ago(30.5), timedelta(hours=1), at=0)
    vco = _FakeVco(rows)
    end = rows[-1].event_time + SECOND
    result = await _read(vco, start=_ago(31), end=end, bracket=stale)
    assert _keys(result) == _truth(rows, _ago(31), end)
    assert result.unresolved == ()


async def test_a_slice_routed_archived_that_holds_recent_rows_is_checked_once() -> None:
    stale = AgeBracket(_RETENTION - 3 * DAY, _RETENTION - 2 * DAY, None)
    rows = _rows(_ago(29.5), _ago(29), timedelta(minutes=5), at=0)
    vco = _FakeVco(rows)
    end = rows[100].event_time
    result = await _read(vco, start=_ago(29.5), end=end, bracket=stale)
    assert _keys(result) == _truth(rows, _ago(29.5), end)
    assert result.unresolved == ()
    assert vco.counts == 2
    assert vco.sweeps == []


async def test_a_client_fault_reaches_the_caller_as_itself() -> None:
    vco = _FakeVco([], raises=VcoReadOnlyError("event/getEnterpriseEventsList"))
    with pytest.raises(VcoReadOnlyError):
        await _read(vco, start=_ago(1))


@pytest.mark.parametrize("seed", [1, 2, 3])
async def test_the_result_does_not_depend_on_completion_order(seed: int) -> None:
    rows = _span_rows()
    calm = await _read(_FakeVco(rows), start=_ago(33))
    jittery = await _read(_FakeVco(rows, delays=random.Random(seed)), start=_ago(33))
    assert jittery == calm


@pytest.mark.parametrize("max_items", [1, 40, 333, 900])
async def test_max_items_keeps_the_earliest_events(max_items: int) -> None:
    rows = _span_rows()
    whole = await _read(_FakeVco(rows), start=_ago(33))
    cut = await _read(
        _FakeVco(rows, delays=random.Random(max_items)),
        start=_ago(33),
        max_items=max_items,
    )
    assert cut.rows == whole.rows[:max_items]
    assert cut.stopped_at == whole.rows[max_items - 1].event_time


async def test_max_items_above_the_events_cuts_nothing() -> None:
    vco = _FakeVco(_rows(_ago(2), _ago(1), timedelta(hours=1)))
    result = await _read(vco, start=_ago(2), end=_ago(1), max_items=24)
    assert (len(result.rows), result.stopped_at) == (24, None)


async def test_a_full_second_that_cannot_be_counted_is_unresolved() -> None:
    second = _ago(30).replace(microsecond=0)
    vco = _FakeVco(
        [*_rows(_ago(31), _ago(29), timedelta(hours=1)), *_burst(second, 100)]
    )
    result = await _read(vco, start=_ago(31), end=_ago(29))
    [unresolved] = result.unresolved
    assert (unresolved.start, unresolved.end) == (
        second,
        second + timedelta(seconds=1),
    )
    assert unresolved.reason == Unverified.CROWDED_SECOND
    assert sum(row.event_time == second for row in result.rows) == vco.page_size
    others = [key for key in _keys(result) if key[0] != second]
    assert others == [k for k in _truth(vco.rows, _ago(31), _ago(29)) if k[0] != second]


@pytest.mark.parametrize(
    ("types", "edge_ids"),
    [((EventType.EDGE_DOWN, EventType.EDGE_UP), None), (None, (1, 2))],
)
async def test_a_full_second_is_split_by_type_then_edge(
    types: tuple[EventType, ...] | None, edge_ids: tuple[int, ...] | None
) -> None:
    second = _ago(30).replace(microsecond=0)
    vco = _FakeVco(_burst(second, 70))
    result = await _read(
        vco, start=_ago(31), end=_ago(29), types=types, edge_ids=edge_ids
    )
    assert _keys(result) == _truth(vco.rows, _ago(31), _ago(29))
    assert result.unresolved == ()


async def test_an_error_leaves_its_slice_unresolved_and_the_rest_read() -> None:
    moment = _ago(9.7).replace(microsecond=0)
    vco = _FakeVco(
        _rows(_ago(12), _ago(8), timedelta(minutes=9)),
        fail_within=(moment, timedelta(days=1)),
    )
    result = await _read(vco, start=_ago(12), end=_ago(8), bracket=None)
    [unresolved] = result.unresolved
    assert unresolved.start <= moment < unresolved.end
    assert unresolved.reason == ReadFailed("VcoOperationError", "boom")
    missing = _truth(vco.rows, unresolved.start, unresolved.end)
    assert missing
    assert _keys(result) == [
        k for k in _truth(vco.rows, _ago(12), _ago(8)) if k not in missing
    ]


async def test_types_edges_and_filters_select_rows() -> None:
    vco = _FakeVco(_rows(_ago(3), _ago(1), timedelta(minutes=7)))
    types = (EventType.EDGE_DOWN, EventType.EDGE_UP)
    system = Condition(field="category", op="==", value="SYSTEM")
    result = await _read(
        vco, start=_ago(3), end=_ago(1), types=types, edge_ids=(1, 2), filters=system
    )
    expected = [
        row
        for row in vco.rows
        if row.event in types and row.edge_id in {1, 2} and row.category == "SYSTEM"
    ]
    assert expected
    assert _keys(result) == _truth(expected, _ago(3), _ago(1))
    assert {str(scope) for scope in vco.edge_scopes} == {"[1, 2]"}


async def test_a_future_end_is_clamped_to_the_read_start() -> None:
    vco = _FakeVco(_rows(_ago(1), _NOW, timedelta(minutes=10)))
    result = await _read(vco, start=_ago(1), end=_NOW + timedelta(days=1))
    assert result.end == _NOW
    assert max(end for _, end in vco.intervals) <= _NOW


@pytest.mark.parametrize(
    ("scope", "message"),
    [
        (F.edge_id == 0, "positive edge IDs"),
        (F.edge_id.in_([3, -1]), "positive edge IDs"),
        (F.edge_id.in_(["3"]), "takes an integer"),
        (F.edge_id.in_([1, True]), "takes an integer"),
    ],
)
async def test_an_edge_scope_takes_positive_edge_ids(
    scope: Filter, message: str
) -> None:
    vco = _FakeVco([])
    with pytest.raises(FilterError, match=message):
        await _read(vco, start=_ago(1), filters=scope)
    assert vco.intervals == []


@pytest.mark.parametrize(
    ("filters", "message"),
    [
        (F.edge_id != 1, "edge_id"),
        (F.edge_id.not_in([1]), "edge_id"),
        ((F.category == "SYSTEM") & (F.edge_id > 1), "edge_id"),
        ((F.edge_id == 1) | (F.severity == "INFO"), "one edge_id == or in"),
        ((F.edge_id == 1) & (F.edge_id.in_([1, 2])), "one edge_id == or in"),
    ],
)
async def test_edge_id_is_taken_only_as_one_anded_scope(
    filters: Filter, message: str
) -> None:
    vco = _FakeVco([])
    with pytest.raises(FilterError, match=message):
        await _read(vco, start=_ago(1), filters=filters)
    assert vco.intervals == []


async def test_an_edge_scope_nested_in_an_and_is_taken() -> None:
    vco = _FakeVco(_rows(_ago(3), _ago(1), timedelta(minutes=7)))
    nested = All(all=[All(all=[F.edge_id == 2, F.category == "SYSTEM"])])
    result = await _read(vco, start=_ago(3), end=_ago(1), filters=nested)
    expected = [r for r in vco.rows if r.edge_id == 2 and r.category == "SYSTEM"]
    assert expected
    assert _keys(result) == _truth(expected, _ago(3), _ago(1))
    assert {str(scope) for scope in vco.edge_scopes} == {"[2]"}


async def test_one_edge_scope_reads_that_edge() -> None:
    vco = _FakeVco(_rows(_ago(3), _ago(1), timedelta(minutes=7)))
    result = await _read(vco, start=_ago(3), end=_ago(1), filters=F.edge_id == 2)
    assert _keys(result) == _truth(
        [row for row in vco.rows if row.edge_id == 2], _ago(3), _ago(1)
    )
    assert {str(scope) for scope in vco.edge_scopes} == {"[2]"}


async def test_the_report_names_the_edge_scope_as_sent_and_what_pyvelo_applied() -> (
    None
):
    scope = F.edge_id.in_([1, 2])
    system = F.category == "SYSTEM"
    vco = _FakeVco(_rows(_ago(3), _ago(1), timedelta(minutes=7)))
    result = await _read(
        vco,
        start=_ago(3),
        end=_ago(1),
        types=(EventType.EDGE_UP,),
        filters=scope & system,
    )
    report = result.filter_report
    assert report.sent == (scope, F.event.in_(["EDGE_UP"]))
    assert report.local == (system,)
    assert report.sort_sent == (S.event_time.asc(),)


async def test_scanned_counts_every_row_the_vco_returned() -> None:
    vco = _FakeVco(_rows(_ago(3), _ago(1), timedelta(minutes=7)))
    result = await _read(
        vco, start=_ago(3), end=_ago(1), filters=F.category == "SYSTEM"
    )
    assert result.scanned == len(vco.rows)
    assert len(result.rows) < result.scanned


async def test_scanned_counts_the_rows_of_split_slices_again() -> None:
    vco = _FakeVco(_rows(_ago(40), _ago(1), timedelta(hours=7)))
    result = await _read(vco, start=_ago(40), end=_ago(1), bracket=None)
    assert _keys(result) == _truth(vco.rows, _ago(40), _ago(1))
    assert result.scanned > len(result.rows)


async def test_an_empty_type_set_is_refused() -> None:
    with pytest.raises(ValueError, match="at least one type"):
        await _read(_FakeVco([]), start=_ago(1), types=())


_JUNE = datetime(2026, 6, 1, tzinfo=UTC)
_MAY_END = _JUNE - timedelta(minutes=1)


_LAG = timedelta(minutes=8)


class _LateFields(TypedDict, total=False):
    event: str
    edge_id: int
    category: str


def _late(
    event_time: datetime, *, lag: timedelta = _LAG, **fields: Unpack[_LateFields]
) -> GetEnterpriseEventsItem:
    return event_item(event_time=event_time, created=event_time + lag, **fields)


def _found(result: EnterpriseEvents, *rows: GetEnterpriseEventsItem) -> bool:
    kept = {row.logical_id for row in result.rows}
    return all(row.logical_id in kept for row in rows)


async def test_a_late_arrival_is_found_only_by_the_sweep() -> None:
    late = _late(_JUNE - timedelta(minutes=2))
    rows = [*_rows(_JUNE - DAY, _JUNE, timedelta(minutes=30)), late]
    vco = _FakeVco(rows)
    may = GetEnterpriseEvents(
        enterprise_id=7,
        interval=ApiInterval(start=_JUNE - DAY, end=_MAY_END),
        limit=EVENT_PAGE_LIMIT,
    )
    assert late.logical_id not in {row.logical_id for row in (await vco.page(may)).data}
    result = await _read(vco, start=_JUNE - DAY, end=_MAY_END)
    assert late.logical_id not in vco.listed
    assert _keys(result) == _truth(rows, _JUNE - DAY, _MAY_END)
    listed = [row for row in result.rows if row.logical_id != late.logical_id]
    assert all(row.edge_id is not MISSING for row in listed)


@pytest.mark.parametrize(
    ("zone", "now", "event_time"),
    [
        (
            timedelta(hours=2),
            datetime(2026, 6, 30, 22, 30, tzinfo=UTC),
            datetime(2026, 6, 30, 21, 50, tzinfo=UTC),
        ),
        (timedelta(hours=-5), _NOW, datetime(2026, 6, 1, 4, 55, tzinfo=UTC)),
    ],
    ids=["vco-ahead-of-utc", "vco-behind-utc"],
)
async def test_a_late_arrival_is_found_whatever_the_vco_time_zone(
    zone: timedelta, now: datetime, event_time: datetime
) -> None:
    late = _late(event_time, lag=timedelta(minutes=13))
    end = event_time + timedelta(minutes=4)
    rows = [*_rows(end - DAY, end, timedelta(minutes=30)), late]
    vco = _FakeVco(rows, now=now, zone=zone)
    result = await _read(vco, start=end - DAY, end=end)
    assert late.logical_id not in vco.listed
    assert _keys(result) == _truth(rows, end - DAY, end)


@pytest.mark.parametrize(
    ("start", "end"),
    [(_ago(5), _ago(1)), (datetime(2026, 4, 20, tzinfo=UTC), _JUNE - 22 * DAY)],
    ids=["no-month-end", "month-end-only-among-archived-rows"],
)
async def test_no_sweep_without_a_month_end_among_recent_rows(
    start: datetime, end: datetime
) -> None:
    vco = _FakeVco(_rows(start, end, timedelta(hours=3)))
    result = await _read(vco, start=start, end=end)
    assert vco.sweeps == []
    assert _keys(result) == _truth(vco.rows, start, end)


@pytest.mark.parametrize(
    ("before_month_end", "swept"), [(2 * DAY, False), (2 * DAY - SECOND, True)]
)
async def test_a_read_ending_two_days_before_a_month_end_reads_no_late_arrivals(
    before_month_end: timedelta,
    swept: bool,  # noqa: FBT001 (a parameter of the test)
) -> None:
    end = _JUNE - before_month_end
    vco = _FakeVco(_rows(end - 3 * DAY, end, timedelta(hours=3)))
    result = await _read(vco, start=end - 3 * DAY, end=end)
    assert bool(vco.sweeps) is swept
    assert _keys(result) == _truth(vco.rows, end - 3 * DAY, end)


async def test_the_sweep_reads_the_month_and_a_day_received_from_its_last_day() -> None:
    vco = _FakeVco([])
    types = (EventType.EDGE_DOWN, EventType.EDGE_UP)
    await _read(
        vco, start=_JUNE - 12 * DAY, end=_JUNE + 2 * DAY, types=types, edge_ids=(1, 2)
    )
    assert [r.model_dump(mode="json", by_alias=True) for r in vco.sweeps] == [
        {
            "enterpriseId": 7,
            "interval": {
                "start": "2026-05-20T00:00:00Z",
                "end": "2026-06-02T00:00:00Z",
            },
            "edgeId": [1, 2],
            "filter": {
                "rules": [
                    {"field": "event", "op": "is", "values": ["EDGE_DOWN", "EDGE_UP"]},
                    {
                        "field": "created",
                        "op": "greaterOrEquals",
                        "values": ["2026-05-31 00:00:00"],
                    },
                ],
                "limit": EVENT_PAGE_LIMIT,
            },
        }
    ]


_LATE_ROWS = tuple(_late(_JUNE - timedelta(minutes=m)) for m in (3, 4, 5))
_BUSY_MAY_END = (
    *_rows(_JUNE - timedelta(hours=18), _JUNE, timedelta(seconds=30))[:2100],
    *_LATE_ROWS,
)


@pytest.mark.parametrize(
    ("fault", "page", "cause", "keeps_late_rows"),
    [
        ("swapped", 0, "out of order", False),
        ("archived_first", 0, "out of order", False),
        ("newer_than_last_page", 1, "out of order", True),
        ("repeated_in_page", 0, "came back twice", False),
        ("repeated_from_last_page", 1, "came back twice", True),
        ("short", 0, "did not hold its page size", False),
        ("long", 0, "did not hold its page size", False),
        ("page_size", 1, "did not report the page size", True),
        ("no_page_size", 0, "did not report the page size", False),
        ("no_cursor", 0, "named no next page", True),
        ("slow", 0, "not read within the time allowed", False),
    ],
)
async def test_a_sweep_page_that_fails_a_check_is_reported(
    fault: _Fault,
    page: int,
    cause: str,
    keeps_late_rows: bool,  # noqa: FBT001 (a parameter of the test)
    caplog: pytest.LogCaptureFixture,
) -> None:
    start = _JUNE - 2 * DAY
    vco = _FakeVco(
        list(_BUSY_MAY_END), page_size=EVENT_PAGE_LIMIT, fault=fault, fault_page=page
    )
    with caplog.at_level(logging.DEBUG, logger=_SLICES_LOGGER):
        result = await _read(vco, start=start, end=_MAY_END)
    assert result.unresolved == (
        UnresolvedRange(start, _MAY_END, Unverified.LATE_ARRIVALS),
    )
    [record] = [r for r in caplog.records if r.name == _SLICES_LOGGER]
    assert cause in record.getMessage()
    assert _found(result, *_LATE_ROWS) is keeps_late_rows
    others = [row for row in vco.rows if row not in _LATE_ROWS]
    assert _found(result, *others)


async def test_a_sweep_read_that_fails_is_reported_with_its_error() -> None:
    start = _JUNE - 2 * DAY
    vco = _FakeVco(
        list(_BUSY_MAY_END), page_size=EVENT_PAGE_LIMIT, fault="error", fault_page=1
    )
    result = await _read(vco, start=start, end=_MAY_END)
    assert result.unresolved == (
        UnresolvedRange(start, _MAY_END, ReadFailed("VcoOperationError", "boom")),
    )
    assert not _found(result, *_LATE_ROWS)


@pytest.mark.parametrize(
    ("types", "edge_ids"),
    [((EventType.EDGE_DOWN, EventType.EDGE_UP), None), (None, (1, 2))],
)
async def test_a_failed_sweep_is_split_by_type_then_edge(
    types: tuple[EventType, ...] | None, edge_ids: tuple[int, ...] | None
) -> None:
    late = [
        _late(_JUNE - timedelta(minutes=3), event="EDGE_DOWN", edge_id=1),
        _late(_JUNE - timedelta(minutes=2), event="EDGE_UP", edge_id=2),
    ]
    rows = [*_rows(_JUNE - DAY, _JUNE, timedelta(minutes=10)), *late]
    vco = _FakeVco(rows, fault="swapped", fault_only_wide=True)
    result = await _read(
        vco, start=_JUNE - DAY, end=_MAY_END, types=types, edge_ids=edge_ids
    )
    assert result.unresolved == ()
    assert _found(result, *late)
    assert len({id(request) for request in vco.sweeps}) == 3
    late_ids = {row.logical_id for row in late}
    swept_edges = {row.edge_id for row in result.rows if row.logical_id in late_ids}
    assert swept_edges == ({MISSING} if edge_ids is None else {1, 2})


async def test_caller_filters_apply_to_late_arrivals() -> None:
    system = _late(_JUNE - timedelta(minutes=3), category="SYSTEM")
    network = _late(_JUNE - timedelta(minutes=2), category="NETWORK")
    vco = _FakeVco([*_rows(_JUNE - DAY, _JUNE, timedelta(hours=1)), system, network])
    result = await _read(
        vco,
        start=_JUNE - DAY,
        end=_JUNE,
        filters=Condition(field="category", op="==", value="SYSTEM"),
    )
    assert _found(result, system)
    assert not _found(result, network)


async def test_a_sweep_holds_the_max_items_cut_at_its_month_start() -> None:
    start = _JUNE - timedelta(minutes=30)
    late = _late(_JUNE - timedelta(minutes=9), lag=timedelta(minutes=13))
    rows = [*_rows(start, _JUNE, timedelta(seconds=30)), late]
    whole = await _read(_FakeVco(rows), start=start, end=_MAY_END)
    cut = await _read(
        _FakeVco(rows, sweep_delay=0.05), start=start, end=_MAY_END, max_items=45
    )
    assert late.logical_id in {row.logical_id for row in whole.rows[:45]}
    assert cut.rows == whole.rows[:45]


async def test_each_month_end_in_the_window_is_swept() -> None:
    late = [
        _late(datetime(2026, m, 1, tzinfo=UTC) - timedelta(minutes=4)) for m in (2, 3)
    ]
    start, end = datetime(2026, 1, 31, tzinfo=UTC), datetime(2026, 3, 2, tzinfo=UTC)
    rows = [*_rows(start, end, timedelta(hours=1)), *late]
    vco = _FakeVco(rows, now=end + timedelta(hours=12))
    result = await _read(vco, start=start, end=end)
    assert _keys(result) == _truth(rows, start, end)
    assert [_received_from(request) for request in vco.sweeps] == [
        datetime(2026, 1, 31, tzinfo=UTC),
        datetime(2026, 2, 28, tzinfo=UTC),
    ]


async def test_a_cut_before_a_month_start_sends_no_sweep_for_that_month() -> None:
    start, end = datetime(2026, 1, 31, tzinfo=UTC), datetime(2026, 3, 2, tzinfo=UTC)
    vco = _FakeVco(_rows(start, end, timedelta(hours=1)), now=end + timedelta(hours=12))
    result = await _read(vco, start=start, end=end, max_items=5)
    assert len(result.rows) == 5
    assert [_received_from(request) for request in vco.sweeps] == [
        datetime(2026, 1, 31, tzinfo=UTC)
    ]


async def test_a_late_arrival_from_december_is_found_in_january() -> None:
    new_year = datetime(2027, 1, 1, tzinfo=UTC)
    late = _late(new_year - timedelta(minutes=3))
    start = new_year - 2 * DAY
    rows = [*_rows(start, new_year, timedelta(hours=1)), late]
    vco = _FakeVco(rows, now=new_year + 9 * DAY)
    result = await _read(vco, start=start, end=new_year - timedelta(minutes=1))
    assert late.logical_id not in vco.listed
    assert _keys(result) == _truth(rows, start, new_year - timedelta(minutes=1))
    [sweep] = vco.sweeps
    assert sweep.interval.end == new_year + DAY
    assert _received_from(sweep) == new_year - DAY
