import random
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from uuid import UUID

import pytest
from event_poll_vco import PollVco
from event_rows import event_item
from pydantic import MISSING
from pyvelo.client import EventBatch, StreamCursor, StreamCursorError, VcoClient
from pyvelo.client import _event_poll as event_poll
from pyvelo.client._event_age import (
    AgeBracket,
    AgeEstimate,
    EventAgeCache,
    NoBracket,
)
from pyvelo.client._event_poll import poll_from_cursor
from pyvelo.client._event_slices import PageFault, ReadFailed, Unverified
from pyvelo.client.enums.event import EventType
from pyvelo.client.exceptions import VcoOperationError
from pyvelo.client.schemas.event import (
    EVENT_PAGE_LIMIT,
    CreatedRule,
    GetEnterpriseEventsItem,
)
from pyvelo.client.stream_cursor import vco_fingerprint
from pyvelo.core.filters import F, Filter
from pyvelo.testing import MockVcoClientFactory, make_transport

_T0 = datetime(2026, 12, 31, 23, 50, tzinfo=UTC)
_VCO = vco_fingerprint("vco.example.net")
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
) -> StreamCursor:
    return StreamCursor(
        vco=_VCO,
        enterprise_id=7,
        event_types=None if event_types is None else tuple(event_types),
        filters=filters,
        through=start,
        complete_before=start,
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
) -> EventBatch:
    ages = _Ages() if ages is None else ages
    return await poll_from_cursor(
        vco.read_page, cursor, ages=ages.cache, run_estimate=ages.run, clock=vco.clock
    )


async def _poll_at(
    vco: PollVco, cursor: StreamCursor, times: Iterable[float]
) -> list[EventBatch]:
    batches: list[EventBatch] = []
    for seconds in times:
        vco.now = _at(seconds)
        batch = await _poll(vco, cursor)
        batches.append(batch)
        cursor = batch.cursor
    return batches


def _ten_seconds(seconds: int) -> str:
    return CreatedRule.within(_at(seconds), 10).values[0]


def _minute(seconds: int) -> str:
    return CreatedRule.within(_at(seconds), 60).values[0]


def _ids(batches: Iterable[EventBatch]) -> list[UUID]:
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
    batches: list[EventBatch] = []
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
    saved: list[EventBatch] = []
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


@pytest.mark.parametrize("cut_wider_than", [None, 1])
async def test_a_burst_bigger_than_a_page_in_one_second_comes_back_whole(
    cut_wider_than: int | None,
) -> None:
    vco = PollVco(now=_T0, paging_cut_wider_than=cut_wider_than)
    burst = _burst(_at(13))
    vco.add(*burst)
    [batch] = await _poll_at(vco, _cursor(), [40])
    assert batch.gaps == ()
    assert sorted(_ids([batch])) == sorted(row.logical_id for row in burst)


@pytest.mark.parametrize(
    ("event_types", "gaps"),
    [(_TYPES[:2], 0), (None, 1)],
    ids=["split-by-type", "every-type"],
)
async def test_a_second_too_crowded_to_check_is_split_by_type_else_a_gap(
    event_types: Sequence[EventType] | None, gaps: int
) -> None:
    vco = PollVco(now=_T0, paging_cut_wider_than=0)
    vco.add(*_burst(_at(13)))
    [batch] = await _poll_at(vco, _cursor(event_types=event_types), [40])
    assert [gap.reason for gap in batch.gaps] == [Unverified.CROWDED_SECOND] * gaps
    assert len(batch.events) == (_BURST if gaps == 0 else 0)


async def test_a_crowded_poll_rechecks_ten_seconds_at_a_time_until_calm() -> None:
    vco = PollVco(now=_T0)
    _crowd_first_ninety_seconds(vco)
    cursor = _cursor()
    steps: list[int] = []
    rechecked: list[str] = []
    for seconds in (40, 110, 400):
        vco.now = _at(seconds)
        sent = len(vco.requests)
        batch = await _poll(vco, cursor)
        cursor = batch.cursor
        steps.append(cursor.recheck_step)
        if seconds == 110:
            rechecked = [
                vco.received_rule(r).values[0]
                for r in vco.requests[sent:]
                if r.next_page_link is MISSING
            ][-2:]
    assert steps == [10, 10, 60]
    assert rechecked == [_ten_seconds(0), _ten_seconds(10)]


async def test_a_failed_bucket_is_a_gap_and_holds_the_cursor_back() -> None:
    vco = PollVco(now=_T0, failing={_ten_seconds(10): 1})
    rows = [_row(_at(seconds)) for seconds in (5, 15, 25)]
    vco.add(*rows)
    failed, retried = await _poll_at(vco, _cursor(), [60, 70])
    [gap] = failed.gaps
    assert (gap.start, gap.end) == (_at(10), _at(40))
    assert gap.reason == ReadFailed("VcoOperationError", "boom")
    assert failed.cursor.through == _at(10)
    assert failed.poll_after == _at(75)
    assert _ids([failed, retried]) == [row.logical_id for row in rows]


async def test_rows_that_cannot_be_checked_are_a_gap() -> None:
    vco = PollVco(
        now=_T0, retention=timedelta(hours=1), prefix_reads_drop_archived=False
    )
    vco.add(_row(_at(5), happened=timedelta(hours=-2)))
    [batch] = await _poll_at(vco, _cursor(), [30])
    assert [gap.reason for gap in batch.gaps] == [Unverified.UNCHECKABLE]
    assert (batch.events, batch.cursor.through) == ((), _T0)


async def test_rows_received_outside_their_bucket_are_a_gap() -> None:
    vco = PollVco(now=_T0, zone=timedelta(hours=1))
    vco.add(_row(_at(5) - timedelta(hours=1)), _row(_at(5)))
    [batch] = await _poll_at(vco, _cursor(), [30])
    assert [gap.reason for gap in batch.gaps] == [Unverified.WRONG_TIMES]
    assert (batch.events, batch.cursor.through) == ((), _T0)


async def test_a_slow_poll_stops_at_the_time_limit_with_a_gap() -> None:
    vco = PollVco(now=_T0, tick=timedelta(seconds=50))
    [batch] = await _poll_at(vco, _cursor(), [600])
    [gap] = batch.gaps
    assert (gap.start, gap.end, gap.reason) == (
        _at(20),
        _at(580),
        Unverified.TIME_LIMIT,
    )
    assert batch.cursor.through == _at(20)


async def test_a_poll_with_nothing_to_read_sends_nothing() -> None:
    vco = PollVco(now=_T0)
    cursor = _cursor()

    ages = _Ages(AssertionError())
    vco.now = _at(24)
    batch = await _poll(vco, cursor, ages)
    assert (batch.cursor, batch.poll_after, vco.requests) == (cursor, _at(25), [])
    assert ages.runs == 0


async def test_poll_after_is_when_the_next_bucket_settles() -> None:
    vco = PollVco(now=_T0)
    [batch] = await _poll_at(vco, _cursor(), [37])
    assert batch.cursor.through == _at(20)
    assert batch.poll_after == _at(45)


async def test_a_vco_whose_events_cannot_be_checked_is_refused() -> None:
    vco = PollVco(now=_at(60))
    with pytest.raises(StreamCursorError, match="collect_events"):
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
        with pytest.raises(StreamCursorError, match="collect_events"):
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
        with pytest.raises(StreamCursorError, match="collect_events"):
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
        _at(30),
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


async def test_a_cursor_off_the_minute_grid_rechecks_nothing_before_its_start() -> None:
    vco = PollVco(now=_T0)
    [batch] = await _poll_at(vco, _cursor(start=_at(50)), [140])
    minute = CreatedRule.within(_T0, 60).values
    assert vco.requests
    assert all(vco.received_rule(r).values != minute for r in vco.requests)
    assert batch.cursor.complete_before == _at(60)


async def test_a_failed_recheck_holds_the_cursor_and_a_later_poll_returns_it() -> None:
    vco = PollVco(now=_T0, failing={_minute(0): 1})
    row = _row(_at(5))
    vco.add(row, shown_after=timedelta(seconds=40))
    first, failed, retried = await _poll_at(vco, _cursor(), [30, 200, 300])
    [gap] = failed.gaps
    assert (gap.start, gap.end) == (_T0, _at(10))
    assert gap.reason == ReadFailed("VcoOperationError", "boom")
    assert failed.cursor.complete_before == _T0
    assert _ids([first, failed, retried]) == [row.logical_id]


async def test_the_seen_limit_adds_no_gap_over_a_failed_recheck(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    vco = PollVco(now=_T0)
    vco.add(*(_row(_at(seconds)) for seconds in range(1, 9)))
    [first] = await _poll_at(vco, _cursor(), [30])
    monkeypatch.setattr(event_poll, "_SEEN_LIMIT", 5)
    vco.failing[_minute(0)] = 1
    [failed] = await _poll_at(vco, first.cursor, [200])
    assert [(gap.start, gap.end) for gap in failed.gaps] == [(_T0, _at(10))]
    assert failed.cursor.complete_before == _at(4)


@pytest.mark.parametrize(("days", "refused"), [(27, False), (28, True)])
async def test_a_cursor_stopped_too_long_ago_is_refused(
    days: int, *, refused: bool
) -> None:
    vco = PollVco(now=_T0, tick=timedelta(minutes=1))
    cursor = _cursor(start=_T0 - timedelta(days=days))
    if refused:
        with pytest.raises(StreamCursorError, match="collect_events"):
            _ = await _poll(vco, cursor)
        assert vco.requests == []
    else:
        _ = await _poll(vco, cursor)
        assert vco.requests


async def test_seen_events_past_the_limit_end_their_recheck_with_a_gap(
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
    assert batch.cursor.complete_before == _at(4)
    [gap] = batch.gaps
    assert (gap.start, gap.end, gap.reason) == (_T0, _at(4), Unverified.RECHECK_LIMIT)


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
    monkeypatch.setattr("pyvelo.client.operations.event.utc_now", vco.clock)
    rows = [_row(_at(seconds)) for seconds in (3, 47, 95, 160, 230)]
    vco.add(_row(_T0 - timedelta(days=29)), *rows[:4])
    vco.add(rows[4], shown_after=timedelta(seconds=40))
    client = await mock_vco_client(vco.handler, read_only=True)
    cursor = StreamCursor.events(client, 7, start=_T0)
    vco.now = _at(120)
    first = await client.poll_events(cursor)
    vco.now = _at(400)
    forms = {
        "json": StreamCursor.from_json(first.cursor.to_json()),
        "compact": StreamCursor.from_compact(first.cursor.to_compact()),
    }
    later: dict[str, EventBatch] = {}
    for form, saved in forms.items():
        new_client = await mock_vco_client(vco.handler, read_only=True)
        later[form] = await new_client.poll_events(saved)

    assert later["json"] == later["compact"]
    assert (first.gaps, later["json"].gaps) == ((), ())
    assert _ids([first]) == [row.logical_id for row in rows[:3]]
    assert _ids([first, later["json"]]) == [row.logical_id for row in rows]
    other = VcoClient(
        "other.example.net", "test-token", transport=make_transport(vco.handler)
    )
    with pytest.raises(StreamCursorError, match="another VCO"):
        await other.poll_events(first.cursor)


async def test_a_cursor_a_day_behind_catches_up_without_a_recheck_gap(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(event_poll, "_SEEN_LIMIT", 50)
    start = _T0 - timedelta(days=1)
    vco = PollVco(now=_T0)
    vco.add(
        *(_row(start + timedelta(minutes=minutes)) for minutes in range(0, 1440, 5))
    )
    cursor = _cursor(start=start)
    batches: list[EventBatch] = []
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
    vco = PollVco(now=_T0, paging_cut_wider_than=0)
    burst = _burst(_at(13))
    calm = _row(_at(25), edge_id=2)
    vco.add(*burst, calm)
    cursor = _cursor(filters=F.edge_id.in_([1, 2]))
    [batch] = await _poll_at(vco, cursor, [50])
    assert batch.gaps == ()
    edges = {row.logical_id: row.edge_id for row in batch.events}
    assert edges == {row.logical_id: row.edge_id for row in burst} | {
        calm.logical_id: MISSING
    }


async def test_a_page_of_the_wrong_size_is_a_gap_that_names_it() -> None:
    vco = PollVco(now=_T0, reported_limit=EVENT_PAGE_LIMIT - 1)
    vco.add(_row(_at(5)))
    [batch] = await _poll_at(vco, _cursor(), [30])
    assert [gap.reason for gap in batch.gaps] == [PageFault.PAGE_SIZE]
    assert len(vco.requests) == 1
