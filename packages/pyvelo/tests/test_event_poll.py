import json
import random
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from uuid import UUID

import httpx2
import pytest
from event_poll_vco import PollVco
from event_rows import EventsVco, event_item, event_wire
from pydantic import MISSING
from pyvelo.client import EventBatch, StreamCursorError, VcoClient
from pyvelo.client import _event_poll as event_poll
from pyvelo.client._event_age import (
    AgeBracket,
    AgeEstimate,
    EventAgeCache,
    NoBracket,
)
from pyvelo.client._event_pages import PageFault
from pyvelo.client._event_poll import PollResult, poll_from_cursor
from pyvelo.client._event_slices import ReadFailed, Unverified
from pyvelo.client._stream_cursor import StreamCursor
from pyvelo.client.enums.event import EventType
from pyvelo.client.exceptions import VcoOperationError
from pyvelo.client.schemas.event import (
    EVENT_PAGE_LIMIT,
    CreatedRule,
    GetEnterpriseEventPage,
    GetEnterpriseEventsItem,
    IdRule,
)
from pyvelo.core import HOUR, missing_or
from pyvelo.core.filters import F, Filter
from pyvelo.testing import MockVcoClientFactory, make_transport

_T0 = datetime(2026, 12, 31, 23, 50, tzinfo=UTC)
_CLIENT = VcoClient("vco.example.net", "test-token")
_BRACKET = AgeBracket(
    lower=timedelta(days=29), upper=timedelta(days=31), likely_days=30
)
_TYPES = (EventType.EDGE_DOWN, EventType.EDGE_UP, EventType.LINK_DEAD)
_BURST = EVENT_PAGE_LIMIT + 52
_BEFORE_RECEIPT = timedelta(minutes=-3)


def _at(seconds: float) -> datetime:
    return _T0 + timedelta(seconds=seconds)


def _cursor(
    *,
    start: datetime = _T0,
    event_types: Sequence[EventType] | None = None,
    filters: Filter | None = None,
    last_id: int | None = None,
    window: timedelta = HOUR,
) -> StreamCursor:
    cursor = StreamCursor.events(
        _CLIENT, 7, event_types=event_types, filters=filters, start=start
    )
    if last_id is None:
        return cursor
    return cursor.advance(
        through=start, last_id=last_id, repair_through=start, seen=(), window=window
    )


def _row(
    received: datetime,
    *,
    happened: timedelta = _BEFORE_RECEIPT,
    event: EventType = EventType.EDGE_DOWN,
    edge_id: int = 1,
    severity: str = "CRITICAL",
) -> GetEnterpriseEventsItem:
    return event_item(
        created=received,
        event_time=received + happened,
        event=event,
        edge_id=edge_id,
        severity=severity,
    )


def _burst(received: datetime, size: int = _BURST) -> list[GetEnterpriseEventsItem]:
    return [_row(received, event=_TYPES[i % 2], edge_id=1 + i % 2) for i in range(size)]


@dataclass
class _Ages:
    outcome: AgeEstimate | Exception = _BRACKET
    cache: EventAgeCache = field(default_factory=EventAgeCache)
    runs: int = 0

    async def run(self) -> AgeEstimate:
        self.runs += 1
        if isinstance(self.outcome, Exception):
            raise self.outcome
        return self.outcome


async def _poll(
    vco: PollVco, cursor: StreamCursor, ages: _Ages | None = None
) -> PollResult:
    ages = _Ages() if ages is None else ages
    return await poll_from_cursor(
        vco.read_page, cursor, ages=ages.cache, run_estimate=ages.run, clock=vco.clock
    )


async def _poll_at(
    vco: PollVco, cursor: StreamCursor, times: Iterable[float]
) -> list[PollResult]:
    batches: list[PollResult] = []
    for seconds in times:
        vco.now = _at(seconds)
        batch = await _poll(vco, cursor)
        batches.append(batch)
        cursor = batch.cursor
    return batches


def _ids(batches: Iterable[EventBatch | PollResult]) -> list[UUID]:
    return [row.logical_id for batch in batches for row in batch.events]


def _crowd_first_ninety_seconds(vco: PollVco) -> None:
    for bucket in range(0, 90, 10):
        vco.add(*_burst(_at(bucket + 3), size=400))


def _random_rows(rng: random.Random, vco: PollVco) -> list[GetEnterpriseEventsItem]:
    rows: list[GetEnterpriseEventsItem] = []
    for _ in range(300):
        row = _row(
            _at(rng.randrange(900)),
            happened=timedelta(seconds=rng.randrange(-8 * 3600, 43 * 60)),
            event=rng.choice(_TYPES),
            edge_id=rng.randrange(1, 4),
        )
        vco.add(row, shown_after=timedelta(seconds=rng.choice((0, 3, 6, 11, 40))))
        rows.append(row)
    burst = _burst(_at(rng.randrange(900)))
    vco.add(*burst, shown_after=timedelta(seconds=5))
    return [*rows, *burst]


@pytest.mark.parametrize("seed", range(3))
async def test_many_polls_return_every_event_once(seed: int) -> None:
    rng = random.Random(seed)
    vco = PollVco(now=_T0)
    rows = _random_rows(rng, vco)
    cursor = _cursor()
    batches: list[PollResult] = []
    while vco.now < _at(20 * 60):
        vco.now += timedelta(seconds=rng.randrange(3, 40))
        batch = await _poll(vco, cursor)
        assert batch.gaps == ()
        keys = [(row.created, row.logical_id) for row in batch.events]
        assert keys == sorted(keys)
        batches.append(batch)
        cursor = (
            StreamCursor.from_compact(batch.cursor.to_compact())
            if rng.random() < 0.5
            else StreamCursor.from_json(batch.cursor.to_json())
        )
    returned = _ids(batches)
    assert len(returned) == len(set(returned))
    assert set(returned) == {row.logical_id for row in rows}


async def test_a_saved_cursor_goes_on_where_it_stopped_on_a_new_client() -> None:
    times = (40, 110, 112, 300, 420)
    shared = PollVco(now=_T0)
    _ = _random_rows(random.Random(7), shared)
    _crowd_first_ninety_seconds(shared)
    kept = await _poll_at(PollVco(now=_T0, stored=shared.stored), _cursor(), times)
    forms = [
        (StreamCursor.to_json, StreamCursor.from_json),
        (StreamCursor.to_compact, StreamCursor.from_compact),
    ]
    cursor = _cursor()
    saved: list[PollResult] = []
    for index, seconds in enumerate(times):
        dump, load = forms[index % 2]
        new_client = PollVco(now=_at(seconds), stored=shared.stored)
        batch = await _poll(new_client, load(dump(cursor)))
        saved.append(batch)
        cursor = batch.cursor
    assert _ids(saved) == _ids(kept)
    assert [batch.cursor for batch in saved] == [batch.cursor for batch in kept]


async def test_an_event_that_happened_after_it_was_received_is_returned() -> None:
    vco = PollVco(now=_T0)
    row = _row(_at(5), happened=timedelta(minutes=43))
    vco.add(row)
    [batch] = await _poll_at(vco, _cursor(), [30])
    assert _ids([batch]) == [row.logical_id]


async def test_an_event_received_after_the_month_it_happened_is_returned() -> None:
    vco = PollVco(now=_T0)
    row = _row(_at(620), happened=timedelta(hours=-7))
    vco.add(row)
    batches = await _poll_at(vco, _cursor(), [300, 700])
    assert (row.event_time.month, row.created.month) == (12, 1)
    assert _ids(batches) == [row.logical_id]


async def test_an_event_shown_late_is_returned_by_a_later_poll() -> None:
    vco = PollVco(now=_T0)
    row = _row(_at(5))
    vco.add(row, shown_after=timedelta(seconds=40))
    first, later = await _poll_at(vco, _cursor(), [30, 200])
    assert first.events == ()
    assert _ids([later]) == [row.logical_id]


async def test_events_already_returned_are_not_returned_again() -> None:
    vco = PollVco(now=_T0)
    vco.add(*(_row(_at(seconds)) for seconds in (1, 12, 59, 61)))
    batches = await _poll_at(vco, _cursor(), [30, 80, 200, 400])
    assert len(_ids(batches)) == len(set(_ids(batches))) == 4


async def test_a_burst_bigger_than_a_page_in_one_second_comes_back_whole() -> None:
    vco = PollVco(now=_T0)
    burst = _burst(_at(13))
    vco.add(*burst)
    [batch] = await _poll_at(vco, _cursor(), [40])
    assert batch.gaps == ()
    assert sorted(_ids([batch])) == sorted(row.logical_id for row in burst)


async def test_a_new_cursor_seeds_its_last_id_from_the_page_before_its_start() -> None:
    vco = PollVco(now=_T0)
    before = vco.add(*(_row(_T0 - timedelta(seconds=s)) for s in (90, 30)))
    after = vco.add(_row(_at(5)), _row(_at(12)))
    [batch] = await _poll_at(vco, _cursor(), [30])
    seed = vco.requests[0]
    assert (seed.filter.rules, seed.interval.start, seed.interval.end) == (
        [CreatedRule.at("lesserThan", _T0)],
        _T0 - timedelta(days=1),
        _T0 + timedelta(days=1),
    )
    assert _ids([batch]) == [row.logical_id for row in after]
    assert batch.cursor.last_id == after[-1].id_
    seed_id = missing_or(before[-1].id_, 0)
    assert vco.requests[1].filter.rules[1] == IdRule.of("greaterThan", seed_id)


async def test_an_event_after_the_start_with_an_id_below_the_seed_is_repaired() -> None:
    vco = PollVco(now=_T0)
    vco.add(_row(_T0 - timedelta(seconds=30)))
    low = vco.add(_row(_at(5)), numbered_at=_T0 - timedelta(seconds=60))
    batches = await _poll_at(vco, _cursor(), [30, 200, 400])
    assert [_ids([batch]) for batch in batches] == [[], [low[0].logical_id], []]


async def test_a_failed_seed_read_is_a_gap_and_the_cursor_stays() -> None:
    vco = PollVco(now=_T0)
    vco.add(_row(_at(5)))
    vco.failing[None] = 1
    cursor = _cursor()
    [failed] = await _poll_at(vco, cursor, [30])
    assert [(gap.start, gap.end, gap.reason) for gap in failed.gaps] == [
        (_T0, _at(15), ReadFailed("VcoOperationError", "boom"))
    ]
    assert (failed.events, failed.cursor) == ((), cursor)
    assert vco.requests[0].filter.rules == [CreatedRule.at("lesserThan", _T0)]


def _live_ceilings(requests: Iterable[GetEnterpriseEventPage]) -> list[str]:
    return [
        rule.values[0]
        for request in requests
        if any(
            isinstance(rule, IdRule) and rule.op == "greaterThan"
            for rule in request.filter.rules
        )
        for rule in request.filter.rules
        if isinstance(rule, CreatedRule)
    ]


async def test_a_sparse_backlog_is_read_in_windows_that_double_up_to_a_day() -> None:
    start = _T0 - timedelta(days=3)
    vco = PollVco(now=_T0)
    rows = vco.add(*(_row(start + timedelta(hours=h)) for h in range(0, 72, 2)))
    [batch] = await _poll_at(vco, _cursor(start=start), [15])
    assert batch.gaps == ()
    assert _ids([batch]) == [row.logical_id for row in rows]
    assert _live_ceilings(vco.requests) == [
        CreatedRule.at("lesserThan", start + timedelta(hours=h)).values[0]
        for h in (1, 3, 7, 15, 31, 55, 72)
    ]
    assert batch.cursor.window == timedelta(days=1)


async def test_a_window_too_dense_for_one_poll_halves_until_polls_move_on() -> None:
    start = _T0 - timedelta(hours=2)
    vco = PollVco(now=_T0, tick_per_row=timedelta(milliseconds=100))
    rows = vco.add(*(_row(start + timedelta(seconds=s)) for s in range(2 * 3600)))
    cursor = _cursor(start=start, last_id=1)
    batches: list[PollResult] = []
    while cursor.through <= rows[-1].created:
        assert len(batches) < 20
        vco.now += timedelta(seconds=20)
        batch = await _poll(vco, cursor)
        batches.append(batch)
        cursor = batch.cursor
    assert [batch.cursor.window for batch in batches[:3]] == [
        timedelta(minutes=30),
        timedelta(minutes=15),
        timedelta(minutes=15),
    ]
    assert [gap.reason for gap in batches[0].gaps] == [Unverified.TIME_LIMIT]
    assert all(batch.gaps == () for batch in batches[2:])
    assert sorted(_ids(batches)) == sorted(row.logical_id for row in rows)


async def test_a_wide_window_halves_from_the_backlog_it_tried() -> None:
    start = _T0 - timedelta(hours=6)
    vco = PollVco(now=_T0, tick_per_row=timedelta(milliseconds=100))
    vco.add(*(_row(start + timedelta(seconds=s)) for s in range(0, 6 * 3600, 2)))
    cursor = _cursor(start=start, last_id=1, window=timedelta(days=1))
    [batch] = await _poll_at(vco, cursor, [15])
    assert [gap.reason for gap in batch.gaps] == [Unverified.TIME_LIMIT]
    assert batch.cursor.window == timedelta(hours=3)


async def test_a_poll_out_of_time_keeps_the_last_window_a_step_finished_in() -> None:
    start = _T0 - timedelta(hours=10)
    vco = PollVco(now=_T0, tick_per_row=timedelta(milliseconds=100))
    vco.add(*(_row(start + timedelta(hours=h, minutes=30)) for h in range(3)))
    vco.add(*(_row(start + timedelta(hours=3, seconds=s)) for s in range(3600)))
    [batch] = await _poll_at(vco, _cursor(start=start, last_id=1), [15])
    assert batch.gaps == ()
    assert batch.cursor.through == start + timedelta(hours=3)
    assert batch.cursor.window == timedelta(hours=2)


async def test_a_window_halves_no_lower_than_a_minute() -> None:
    vco = PollVco(now=_T0, tick=timedelta(minutes=3))
    cursor = _cursor(last_id=0, window=timedelta(seconds=90))
    [batch] = await _poll_at(vco, cursor, [600])
    assert [gap.reason for gap in batch.gaps] == [Unverified.TIME_LIMIT]
    assert batch.cursor.window == timedelta(minutes=1)


async def test_a_backlog_too_big_for_one_poll_clears_over_several() -> None:
    start = _T0 - timedelta(hours=6)
    vco = PollVco(now=_T0, tick_per_row=timedelta(milliseconds=100))
    rows = vco.add(
        *(_row(start + timedelta(seconds=s)) for s in range(0, 6 * 3600, 10))
    )
    cursor = _cursor(start=start)
    batches: list[PollResult] = []
    while cursor.through <= rows[-1].created:
        vco.now += timedelta(seconds=20)
        started = vco.now
        batch = await _poll(vco, cursor)
        assert batch.events
        assert batch.gaps == ()
        if batch.cursor.through <= rows[-1].created:
            assert batch.poll_after == started
        assert batch.cursor.through > cursor.through
        assert (batch.cursor.last_id or 0) > (cursor.last_id or 0)
        batches.append(batch)
        cursor = batch.cursor
    assert len(batches) > 1
    keys = [(row.created, row.logical_id) for batch in batches for row in batch.events]
    assert keys == sorted(keys)
    assert _ids(batches) == [row.logical_id for row in rows]


async def test_a_poll_out_of_time_between_windows_has_no_gap_and_polls_again_now() -> (
    None
):
    start = _T0 - timedelta(hours=5)
    vco = PollVco(now=_T0, tick=timedelta(seconds=20))
    [batch] = await _poll_at(vco, _cursor(start=start, last_id=1), [0])
    assert batch.gaps == ()
    assert batch.cursor.through == start + timedelta(hours=3)
    assert batch.poll_after == _T0
    assert batch.behind == timedelta(hours=2, seconds=-15)


@pytest.mark.parametrize(
    ("event_types", "gaps"),
    [(_TYPES[:2], 0), (None, 1)],
    ids=["split-by-type", "every-type"],
)
async def test_a_read_too_crowded_to_check_is_split_by_type_else_a_gap(
    event_types: Sequence[EventType] | None, gaps: int
) -> None:
    vco = PollVco(now=_T0, pages_end_for_wide_reads=True)
    vco.add(*_burst(_at(13)))
    cursor = _cursor(event_types=event_types)
    [batch] = await _poll_at(vco, cursor, [40])
    assert [gap.reason for gap in batch.gaps] == [PageFault.PAGES_ENDED] * gaps
    assert len(batch.events) == (_BURST if gaps == 0 else 0)
    if gaps:
        assert (batch.cursor.through, batch.cursor.repair_through) == (_T0, _T0)


async def test_a_live_read_too_crowded_to_check_is_split_by_type() -> None:
    vco = PollVco(now=_T0, pages_end_for_wide_reads=True)
    burst = vco.add(*_burst(_at(13)))
    [batch] = await _poll_at(vco, _cursor(event_types=_TYPES[:2], last_id=1), [40])
    assert batch.gaps == ()
    assert sorted(_ids([batch])) == sorted(row.logical_id for row in burst)
    assert batch.cursor.through == _at(25)


async def test_new_events_are_read_by_id_and_returned_once() -> None:
    vco = PollVco(now=_T0)
    first = vco.add(_row(_at(5)))
    [bootstrap] = await _poll_at(vco, _cursor(), [30])
    second = vco.add(_row(_at(20)), _row(_at(28)))
    batches = await _poll_at(vco, bootstrap.cursor, [40, 50, 300])
    assert _ids([bootstrap]) == [row.logical_id for row in first]
    assert [_ids([batch]) for batch in batches] == [
        [second[0].logical_id],
        [second[1].logical_id],
        [],
    ]
    assert batches[1].cursor.last_id == second[1].id_


async def test_an_event_shown_after_a_higher_id_is_returned_by_the_repair_once() -> (
    None
):
    vco = PollVco(now=_T0)
    hidden = vco.add(_row(_at(5)), shown_after=timedelta(seconds=40))
    shown = vco.add(_row(_at(10)))
    batches = await _poll_at(vco, _cursor(), [30, 60, 200, 300, 500])
    assert [_ids([batch]) for batch in batches] == [
        [shown[0].logical_id],
        [],
        [hidden[0].logical_id],
        [],
        [],
    ]
    assert [batch.cursor.repair_through for batch in batches] == [
        _T0,
        _T0,
        _at(65),
        _at(165),
        _at(365),
    ]


async def test_a_failed_live_read_is_a_gap_and_holds_the_cursor_back() -> None:
    vco = PollVco(now=_T0)
    vco.add(_row(_at(5)))
    [bootstrap] = await _poll_at(vco, _cursor(), [30])
    rows = vco.add(_row(_at(20)), _row(_at(25)))
    vco.failing["greaterThan"] = 1
    failed, retried = await _poll_at(vco, bootstrap.cursor, [60, 80])
    [gap] = failed.gaps
    assert (gap.start, gap.end) == (_at(15), _at(45))
    assert gap.reason == ReadFailed("VcoOperationError", "boom")
    assert failed.cursor == bootstrap.cursor
    assert failed.poll_after == _at(75)
    assert _ids([retried]) == [row.logical_id for row in rows]


@pytest.mark.parametrize(
    ("without_ids", "reason"),
    [(True, Unverified.UNCHECKABLE), (False, PageFault.ORDER)],
    ids=["without-ids", "out-of-order"],
)
async def test_a_page_without_ids_or_out_of_order_is_a_gap_and_holds_the_cursor(
    *, without_ids: bool, reason: Unverified | PageFault
) -> None:
    vco = PollVco(now=_T0)
    vco.add(_row(_at(5)))
    [bootstrap] = await _poll_at(vco, _cursor(), [30])
    rows = vco.add(_row(_at(35)), _row(_at(36), happened=timedelta(minutes=-9)))
    vco.rows_without_ids, vco.rows_out_of_order = without_ids, not without_ids
    [failed] = await _poll_at(vco, bootstrap.cursor, [60])
    assert [(gap.start, gap.end, gap.reason) for gap in failed.gaps] == [
        (_at(15), _at(45), reason)
    ]
    assert (failed.events, failed.cursor) == ((), bootstrap.cursor)
    vco.rows_without_ids = vco.rows_out_of_order = False
    [retried] = await _poll_at(vco, failed.cursor, [70])
    assert _ids([retried]) == [row.logical_id for row in rows]


async def test_rows_that_cannot_be_checked_are_a_gap() -> None:
    vco = PollVco(now=_T0, retention=timedelta(hours=1))
    vco.add(_row(_at(5), happened=timedelta(hours=-2)))
    [batch] = await _poll_at(vco, _cursor(), [30])
    assert [gap.reason for gap in batch.gaps] == [Unverified.UNCHECKABLE]
    assert (batch.events, batch.cursor.through) == ((), _T0)


async def test_rows_received_outside_the_times_asked_for_are_a_gap() -> None:
    vco = PollVco(now=_T0, zone=timedelta(hours=-1))
    vco.add(_row(_at(5) - timedelta(hours=1)), _row(_at(5)))
    [batch] = await _poll_at(vco, _cursor(), [30])
    assert [gap.reason for gap in batch.gaps] == [Unverified.NOT_ASKED_FOR]
    assert (batch.events, batch.cursor.through) == ((), _T0)


async def test_live_rows_received_after_the_window_asked_for_are_a_gap() -> None:
    start = _T0 - timedelta(hours=2)
    vco = PollVco(now=_T0, zone=timedelta(hours=-1))
    vco.add(_row(start + timedelta(minutes=90)))
    cursor = _cursor(start=start, last_id=1)
    [batch] = await _poll_at(vco, cursor, [0])
    assert [(gap.start, gap.reason) for gap in batch.gaps] == [
        (start, Unverified.NOT_ASKED_FOR)
    ]
    assert (batch.events, batch.cursor.through) == ((), start)


async def test_rows_outside_the_ids_asked_for_are_a_gap() -> None:
    vco = PollVco(now=_T0)
    vco.add(_row(_at(5)))
    [bootstrap] = await _poll_at(vco, _cursor(), [30])
    vco.ignores_id_rules = True
    [batch] = await _poll_at(vco, bootstrap.cursor, [60])
    assert [gap.reason for gap in batch.gaps] == [Unverified.NOT_ASKED_FOR]
    assert batch.cursor == bootstrap.cursor


async def test_a_quiet_first_poll_seeds_zero_and_moves_the_repair_point() -> None:
    vco = PollVco(now=_T0)
    [batch] = await _poll_at(vco, _cursor(), [300])
    cursor = batch.cursor
    assert (cursor.through, cursor.repair_through, cursor.last_id) == (
        _at(285),
        _at(165),
        0,
    )


@pytest.mark.parametrize("last_id", [None, 1], ids=["first-read", "live-read"])
async def test_a_slow_poll_stops_at_the_time_limit_with_a_gap(
    last_id: int | None,
) -> None:
    vco = PollVco(now=_T0, tick=timedelta(minutes=3))
    [batch] = await _poll_at(vco, _cursor(last_id=last_id), [600])
    [gap] = batch.gaps
    assert (gap.start, gap.end, gap.reason) == (_T0, _at(585), Unverified.TIME_LIMIT)
    assert batch.cursor.through == _T0


async def test_a_poll_with_nothing_to_read_sends_nothing() -> None:
    vco = PollVco(now=_T0)
    cursor = _cursor()

    ages = _Ages(AssertionError())
    vco.now = _at(15)
    batch = await _poll(vco, cursor, ages)
    assert (batch.cursor, batch.poll_after, vco.requests) == (cursor, _at(30), [])
    assert (batch.behind, batch.headroom) == (timedelta(0), None)
    assert ages.runs == 0


async def test_a_caught_up_cursor_polls_again_no_sooner_than_fifteen_seconds() -> None:
    vco = PollVco(now=_T0)
    [batch] = await _poll_at(vco, _cursor(), [37])
    assert batch.cursor.through == _at(22)
    assert (batch.behind, batch.poll_after) == (timedelta(0), _at(52))
    assert batch.cursor.window == HOUR


async def test_headroom_shrinks_while_a_cursor_stands_still_until_it_is_refused() -> (
    None
):
    vco = PollVco(now=_T0)
    vco.failing.update({"greaterThan": 100, "lesserOrEquals": 100})
    cursor = _cursor(start=_T0 - timedelta(days=2), last_id=1)
    [first] = await _poll_at(vco, cursor, [0])
    headroom = first.headroom
    assert headroom is not None
    assert (first.cursor, first.at_risk) == (cursor, False)
    days = timedelta(days=24)
    [later] = await _poll_at(vco, cursor, [days.total_seconds()])
    assert later.headroom == headroom - days
    assert later.at_risk
    [edge] = await _poll_at(vco, cursor, [headroom.total_seconds()])
    assert (edge.headroom, edge.at_risk) == (timedelta(0), True)
    with pytest.raises(StreamCursorError, match="historical"):
        _ = await _poll_at(vco, cursor, [headroom.total_seconds() + 1])


async def test_a_cursor_further_behind_than_its_headroom_is_at_risk() -> None:
    vco = PollVco(now=_T0)
    vco.failing.update({"greaterThan": 100, "lesserOrEquals": 100})
    [batch] = await _poll_at(vco, _cursor(start=_T0 - timedelta(days=15)), [0])
    assert batch.headroom is not None
    assert batch.behind > batch.headroom > timedelta(days=1)
    assert batch.at_risk


async def test_a_vco_whose_events_cannot_be_checked_is_refused() -> None:
    vco = PollVco(now=_at(60))
    with pytest.raises(StreamCursorError, match="historical"):
        _ = await _poll(vco, _cursor(), _Ages(NoBracket.UNKNOWN))
    assert vco.requests == []


@pytest.mark.parametrize(
    "estimate",
    [
        NoBracket.NO_ROWS,
        NoBracket.OLD_ROWS_ONLY,
        AgeBracket(timedelta(days=1), None, None),
        AgeBracket(timedelta(days=1), timedelta(days=8), None),
    ],
    ids=["no-rows", "old-rows-only", "open-bracket", "bracket-past-seven-days"],
)
@pytest.mark.parametrize(("days", "refused"), [(5, False), (6, True)])
async def test_without_evidence_a_cursor_reaching_past_seven_days_is_refused(
    estimate: AgeEstimate, days: int, *, refused: bool
) -> None:
    vco = PollVco(now=_T0, tick=timedelta(minutes=1))
    cursor = _cursor(start=_T0 - timedelta(days=days))
    ages = _Ages(estimate)
    if refused:
        with pytest.raises(StreamCursorError, match="historical"):
            _ = await _poll(vco, cursor, ages)
        assert vco.requests == []
    else:
        _ = await _poll(vco, cursor, ages)
        assert vco.requests


@pytest.mark.parametrize(("days", "refused"), [(1, False), (2, True)])
async def test_a_bracket_below_seven_days_limits_the_cursor(
    days: int, *, refused: bool
) -> None:
    vco = PollVco(now=_T0, tick=timedelta(minutes=1))
    cursor = _cursor(start=_T0 - timedelta(days=days))
    ages = _Ages(AgeBracket(timedelta(days=3), timedelta(days=5), None))
    if refused:
        with pytest.raises(StreamCursorError, match="historical"):
            _ = await _poll(vco, cursor, ages)
    else:
        _ = await _poll(vco, cursor, ages)


async def test_a_failed_estimate_is_a_gap_and_the_cursor_stays() -> None:
    vco = PollVco(now=_at(30))
    vco.add(_row(_at(5)))
    cursor = _cursor()
    failure = VcoOperationError("event/getEnterpriseEvents", "boom")
    batch = await _poll(vco, cursor, _Ages(failure))
    [gap] = batch.gaps
    assert (gap.start, gap.end, gap.reason) == (
        _T0,
        _at(15),
        ReadFailed("VcoOperationError", "boom"),
    )
    assert (batch.events, batch.cursor, batch.poll_after) == ((), cursor, _at(45))


@pytest.mark.parametrize("no_evidence", [NoBracket.NO_ROWS, NoBracket.OLD_ROWS_ONLY])
async def test_no_evidence_is_estimated_again_only_after_fifteen_minutes(
    no_evidence: NoBracket,
) -> None:
    vco = PollVco(now=_T0)
    ages = _Ages(no_evidence)
    cursor = _cursor()
    for seconds in (30, 300, 30 + 15 * 60):
        vco.now = _at(seconds)
        cursor = (await _poll(vco, cursor, ages)).cursor
    assert ages.runs == 2


async def test_a_failed_repair_holds_the_cursor_and_a_later_poll_returns_it() -> None:
    vco = PollVco(now=_T0)
    hidden = vco.add(_row(_at(5)), shown_after=timedelta(seconds=40))
    vco.add(_row(_at(10)))
    [first] = await _poll_at(vco, _cursor(), [30])
    vco.failing["lesserOrEquals"] = 1
    sent = len(vco.requests)
    [failed] = await _poll_at(vco, first.cursor, [200])
    assert len(vco.requests) == sent + 1
    [retried] = await _poll_at(vco, failed.cursor, [300])
    [gap] = failed.gaps
    assert (gap.start, gap.end) == (_T0, _at(65))
    assert gap.reason == ReadFailed("VcoOperationError", "boom")
    assert failed.cursor == first.cursor
    assert retried.cursor.through == _at(285)
    assert (failed.events, _ids([retried])) == ((), [hidden[0].logical_id])


async def test_a_repair_that_succeeds_moves_on_when_the_live_read_fails() -> None:
    vco = PollVco(now=_T0)
    vco.add(_row(_at(5)))
    [first] = await _poll_at(vco, _cursor(), [30])
    vco.failing["greaterThan"] = 1
    [failed] = await _poll_at(vco, first.cursor, [200])
    assert [gap.start for gap in failed.gaps] == [_at(15)]
    assert (failed.cursor.through, failed.cursor.repair_through) == (_at(15), _at(15))


async def test_the_seen_limit_adds_no_gap_over_a_failed_repair(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    vco = PollVco(now=_T0)
    vco.add(*(_row(_at(seconds)) for seconds in range(1, 9)))
    [first] = await _poll_at(vco, _cursor(), [30])
    monkeypatch.setattr(event_poll, "_SEEN_LIMIT", 5)
    vco.failing["lesserOrEquals"] = 1
    [failed] = await _poll_at(vco, first.cursor, [200])
    assert [(gap.start, gap.end) for gap in failed.gaps] == [(_T0, _at(65))]
    assert failed.cursor.repair_through == _at(4)


@pytest.mark.parametrize(("days", "refused"), [(27, False), (28, True)])
async def test_a_cursor_stopped_too_long_ago_is_refused(
    days: int, *, refused: bool
) -> None:
    vco = PollVco(now=_T0, tick=timedelta(minutes=1))
    cursor = _cursor(start=_T0 - timedelta(days=days))
    if refused:
        with pytest.raises(StreamCursorError, match="historical"):
            _ = await _poll(vco, cursor)
        assert vco.requests == []
    else:
        _ = await _poll(vco, cursor)
        assert vco.requests


async def test_seen_events_past_the_limit_end_their_repair_with_a_gap(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(event_poll, "_SEEN_LIMIT", 5)
    vco = PollVco(now=_T0)
    vco.add(*(_row(_at(seconds)) for seconds in range(1, 9)))
    [batch] = await _poll_at(vco, _cursor(), [30])
    assert len(batch.events) == 8
    assert [event.created for event in batch.cursor.seen] == [
        _at(seconds) for seconds in range(4, 9)
    ]
    assert batch.cursor.repair_through == _at(4)
    [gap] = batch.gaps
    assert (gap.start, gap.end, gap.reason) == (_T0, _at(4), Unverified.REPAIR_LIMIT)


async def test_the_scope_sends_its_types_and_edge_and_filters_the_rest() -> None:
    vco = PollVco(now=_T0)
    wanted = _row(_at(3), edge_id=2, severity="ALERT", event=EventType.LINK_DEAD)
    vco.add(
        wanted,
        _row(_at(4), edge_id=2, severity="CRITICAL", event=EventType.LINK_DEAD),
        _row(_at(5), edge_id=1, severity="ALERT", event=EventType.LINK_DEAD),
        _row(_at(6), edge_id=2, severity="ALERT", event=EventType.EDGE_UP),
    )
    cursor = _cursor(
        event_types=[EventType.LINK_DEAD],
        filters=(F.edge_id == 2) & (F.severity == "ALERT"),
    )
    [batch] = await _poll_at(vco, cursor, [30])
    assert [(row.logical_id, row.edge_id) for row in batch.events] == [
        (wanted.logical_id, 2)
    ]
    assert {str(r.edge_id) for r in vco.requests} == {"[2]"}


async def test_a_client_polls_a_saved_cursor_on_any_client_of_its_vco(
    mock_vco_client: MockVcoClientFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    vco = PollVco(now=_T0)
    monkeypatch.setattr("pyvelo.client.groups.event.utc_now", vco.clock)
    rows = [_row(_at(seconds)) for seconds in (3, 47, 95, 160, 230)]
    vco.add(_row(_T0 - timedelta(days=29)), *rows[:4])
    vco.add(rows[4], shown_after=timedelta(seconds=40))
    client = await mock_vco_client(vco.handler, read_only=True)
    cursor = StreamCursor.events(client, 7, start=_T0)
    vco.now = _at(120)
    first = await client.event.poll_events(cursor.to_json())
    vco.now = _at(400)
    forms = {
        "json": StreamCursor.from_compact(first.cursor).to_json(),
        "compact": first.cursor,
    }
    later: dict[str, EventBatch] = {}
    for form, saved in forms.items():
        new_client = await mock_vco_client(vco.handler, read_only=True)
        later[form] = await new_client.event.poll_events(saved)

    assert later["json"] == later["compact"]
    assert _ids([first]) == [row.logical_id for row in rows[:3]]
    assert _ids([first, later["json"]]) == [row.logical_id for row in rows]
    other = VcoClient(
        "other.example.net", "test-token", transport=make_transport(vco.handler)
    )
    with pytest.raises(StreamCursorError, match="another VCO"):
        await other.event.poll_events(first.cursor)


async def test_a_cursor_a_day_behind_catches_up_without_a_repair_gap(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(event_poll, "_SEEN_LIMIT", 50)
    start = _T0 - timedelta(days=1)
    vco = PollVco(now=_T0)
    vco.add(
        *(_row(start + timedelta(minutes=minutes)) for minutes in range(0, 1440, 5))
    )
    cursor = _cursor(start=start)
    batches: list[PollResult] = []
    for seconds in (0, 120, 240):
        vco.now = _at(seconds)
        sent = len(vco.requests)
        batch = await _poll(vco, cursor)
        batches.append(batch)
        cursor = batch.cursor
        assert batch.gaps == ()
        assert len(cursor.seen) < 10
        if seconds:
            assert len(vco.requests) - sent < 30
    assert len(_ids(batches)) == 288


async def test_a_polled_event_has_its_edge_when_its_read_named_one() -> None:
    vco = PollVco(now=_T0, pages_end_for_wide_reads=True)
    burst = vco.add(*_burst(_at(13)))
    cursor = _cursor(filters=F.edge_id.in_([1, 2]))
    [split] = await _poll_at(vco, cursor, [50])
    calm = vco.add(_row(_at(60), edge_id=2))
    [whole] = await _poll_at(vco, split.cursor, [90])
    assert (split.gaps, whole.gaps) == ((), ())
    edges = {row.logical_id: row.edge_id for row in (*split.events, *whole.events)}
    assert edges == {row.logical_id: row.edge_id for row in burst} | {
        calm[0].logical_id: MISSING
    }


async def test_a_page_of_the_wrong_size_is_a_gap_that_names_it() -> None:
    vco = PollVco(now=_T0, reported_limit=EVENT_PAGE_LIMIT - 1)
    vco.add(_row(_at(5)))
    [batch] = await _poll_at(vco, _cursor(last_id=1), [30])
    assert [gap.reason for gap in batch.gaps] == [PageFault.PAGE_SIZE]
    assert len(vco.requests) == 1


@pytest.mark.parametrize("own_enterprise", [None, 7])
async def test_stream_retries_and_resumes_after_consumer_demand(
    mock_vco_client: MockVcoClientFactory,
    monkeypatch: pytest.MonkeyPatch,
    own_enterprise: int | None,
) -> None:
    vco = PollVco(now=_at(30))
    monkeypatch.setattr("pyvelo.client.groups.event.utc_now", vco.clock)
    delays: list[float] = []

    async def wait(seconds: float) -> None:
        delays.append(seconds)
        vco.now += timedelta(seconds=seconds)

    monkeypatch.setattr("pyvelo.client.groups.event.sleep", wait)
    rows = vco.add(_row(_at(1)), _row(_at(20)), _row(_at(22), event=EventType.EDGE_UP))
    vco.failing["greaterThan"] = 1
    client = await mock_vco_client(vco.handler, read_only=True)
    client.event.enterprise_id = own_enterprise
    stream = client.event.stream_events(7, event_types="EDGE_DOWN", start=_T0)
    first = await anext(stream)
    assert [e.logical_id for e in first.events] == [rows[0].logical_id]
    assert not delays
    assert isinstance(first.cursor, str)
    second = await anext(stream)
    assert delays == [15]
    assert [e.logical_id for e in second.events] == [rows[1].logical_id]
    await stream.aclose()
    resumed = client.event.stream_events(7, cursor=first.cursor)
    assert await anext(resumed) == second
    await resumed.aclose()


@pytest.mark.parametrize("overflow", [True, False], ids=["repair-limit", "failed-live"])
async def test_automatic_repair_delivers_overlapping_events_once(
    mock_vco_client: MockVcoClientFactory,
    monkeypatch: pytest.MonkeyPatch,
    *,
    overflow: bool,
) -> None:
    vco = PollVco(now=_at(30))
    monkeypatch.setattr("pyvelo.client.groups.event.utc_now", vco.clock)
    first, late, second, third = [_row(_at(s)) for s in (1, 2, 20, 21)]
    vco.add(first, second, third)
    history = EventsVco(
        [
            event_wire(
                logical_id=row.logical_id,
                created=row.created,
                event_time=row.event_time,
            )
            for row in (first, late, second, third)
        ]
    )

    def handler(request: httpx2.Request) -> httpx2.Response:
        if json.loads(request.content)["method"] == "event/getEnterpriseEventsList":
            return history.handler(request)
        return vco.handler(request)

    client = await mock_vco_client(handler, read_only=True)
    initial = await client.event.poll_events(enterprise_id=7, start=_T0)
    assert _ids([initial]) == [first.logical_id]
    if overflow:
        monkeypatch.setattr(event_poll, "_SEEN_LIMIT", 1)
    else:
        vco.failing["greaterThan"] = 2
    vco.now = _at(60)
    repaired = await client.event.poll_events(initial.cursor)
    assert bool(history.requests) != overflow
    if overflow:
        # Re-read the overlap before dropping IDs.
        assert not repaired.events
        assert repaired.cursor == initial.cursor
        vco.now = repaired.poll_after
        vco.add(late, numbered_at=_at(2))
        repaired = await client.event.poll_events(repaired.cursor)
    assert _ids([repaired]) == [late.logical_id, second.logical_id, third.logical_id]
    vco.now = _at(300)
    if not overflow:
        vco.add(late, numbered_at=_at(2))
    resumed = await client.event.poll_events(repaired.cursor)
    assert not resumed.events


async def test_burst_keeps_the_settled_prefix_and_replays_the_tail(
    mock_vco_client: MockVcoClientFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(event_poll, "_SEEN_LIMIT", 1)
    vco = PollVco(now=_at(240))
    monkeypatch.setattr("pyvelo.client.groups.event.utc_now", vco.clock)
    rows = vco.add(*(_row(_at(s)) for s in (1, 2, 120, 121)))
    client = await mock_vco_client(vco.handler)
    prefix = await client.event.poll_events(enterprise_id=7, start=_T0)
    assert _ids([prefix]) == [row.logical_id for row in rows[:2]]
    vco.now = _at(420)
    tail = await client.event.poll_events(prefix.cursor)
    assert _ids([prefix, tail]) == [row.logical_id for row in rows]
