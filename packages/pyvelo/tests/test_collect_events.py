from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any, TypedDict, Unpack

import polars as pl
import pytest
from event_rows import EventRowFields, EventsVco, event_wire
from pyvelo.client import EventRecoveryError, StreamCursorError
from pyvelo.client._event_slices import (
    EnterpriseEvents,
    ReadFailed,
    UnresolvedRange,
)
from pyvelo.client.enums.event import EventType
from pyvelo.client.filters.report import FilterReport
from pyvelo.client.filters.spec import FilterError
from pyvelo.client.schemas.event import CreatedRule, EventTypeInput
from pyvelo.core import ApiInterval
from pyvelo.core.filters import F, Filter, S
from pyvelo.frames._events import (
    EVENT_COLUMNS,
    event_read_filter,
    event_read_warnings,
)
from pyvelo.frames.frame import Frame
from pyvelo.frames.reader import FrameReader

from ._replay import recorded_rows
from ._type_support import CALLER_TAG, CallerTagObserver

if TYPE_CHECKING:
    from pathlib import Path

    from pyvelo.frames.meta import FrameMeta
    from pyvelo.testing import MockVcoClientFactory

FOLDER = "flows_events"
PAGES = ("events_page1", "events_page2")
LIST = "event/getEnterpriseEventsList"
OLDER = "event/getEnterpriseEvents"
RECORDED_START = datetime(2026, 12, 3, 6, tzinfo=UTC)
LAST_MONTH = (
    datetime.now(UTC).replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    - timedelta(days=1)
).replace(day=1)
START = LAST_MONTH - timedelta(days=4)
END = LAST_MONTH + timedelta(days=3)
WINDOW = ApiInterval(start=START, end=END)


def _meta(frame: Frame) -> FrameMeta:
    assert frame.meta is not None
    return frame.meta


def _moved(wire_time: str) -> str:
    return (datetime.fromisoformat(wire_time) + (START - RECORDED_START)).isoformat()


def _recorded() -> list[dict[str, Any]]:
    rows = [
        {
            **row,
            "eventTime": _moved(row["eventTime"]),
            "created": _moved(row["created"]),
        }
        for row in recorded_rows(FOLDER, *PAGES)
    ]
    return sorted(rows, key=lambda row: row["eventTime"])


def _hourly(count: int, **fields: Unpack[EventRowFields]) -> list[dict[str, Any]]:
    return [
        event_wire(**{**fields, "event_time": START + timedelta(hours=1 + i)})
        for i in range(count)
    ]


class _ReadOptions(TypedDict, total=False):
    event_types: EventTypeInput
    filters: Filter
    max_items: int | None


async def _collect(
    mock_vco_client: MockVcoClientFactory,
    vco: EventsVco,
    interval: ApiInterval = WINDOW,
    **options: Unpack[_ReadOptions],
) -> Frame:
    reader = FrameReader(await mock_vco_client(vco.handler), enterprise_id=1)
    return await reader.collect_events(interval, **options)


async def test_events_frame_from_recorded_rows_oldest_first(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    raw = _recorded()
    frame = await _collect(mock_vco_client, EventsVco(raw))
    df = frame.to_polars()
    assert frame.columns == [c.name for c in EVENT_COLUMNS]
    assert df["event_logical_id"].to_list() == [e["logicalId"] for e in raw]
    assert df["event_id"].to_list() == [e["id"] for e in raw]
    assert df["ts"].dtype == pl.Datetime("us", "UTC")
    assert df["ts"].to_list() == [datetime.fromisoformat(e["eventTime"]) for e in raw]
    assert df["created"].to_list() == [
        datetime.fromisoformat(e["created"]) for e in raw
    ]
    for column in ("event", "category", "severity", "message", "detail"):
        assert df[column].to_list() == [e[column] for e in raw]
    assert df["enterprise_id"].to_list() == [1] * len(raw)
    assert df["edge_id"].to_list() == [e["edgeId"] or None for e in raw]
    assert df["edge_name"].to_list() == [e["edgeName"] or None for e in raw]
    assert df["segment_name"].null_count() == len(raw)


async def test_events_frame_is_described(
    mock_vco_client: MockVcoClientFactory, tmp_path: Path
) -> None:
    frame = await _collect(mock_vco_client, EventsVco(_recorded()))
    meta = _meta(frame)
    assert [c.name for c in meta.columns] == frame.columns
    assert (meta.kind, meta.entity, meta.grain) == (
        "events",
        "event",
        ["event_logical_id"],
    )
    assert (meta.bucket_s, meta.vantage, meta.enterprise_id) == (None, None, 1)
    assert (meta.interval_start, meta.interval_end) == (START, END)
    assert meta.source.method == "collect_events"
    assert meta.column("detail").role == "attribute"
    assert meta.warnings == []
    path = tmp_path / "frame.parquet"
    frame.write_parquet(path)
    back = Frame.read_parquet(path)
    assert back.to_polars().equals(frame.to_polars())
    assert back.meta == frame.meta


async def test_events_zero_rows_schema(mock_vco_client: MockVcoClientFactory) -> None:
    frame = await _collect(mock_vco_client, EventsVco([]))
    assert len(frame) == 0
    assert {c.name: c.dtype for c in EVENT_COLUMNS} == dict(frame.to_polars().schema)


@pytest.mark.parametrize("numbered", [0, 1])
async def test_rows_without_an_id_keep_their_logical_id(
    mock_vco_client: MockVcoClientFactory, numbered: int
) -> None:
    rows = [
        event_wire(
            event_time=START + timedelta(hours=i), id_=100 + i if i < numbered else None
        )
        for i in range(3)
    ]
    frame = await _collect(mock_vco_client, EventsVco(rows))
    df = frame.to_polars()
    assert df["event_id"].null_count() == 3 - numbered
    assert df["event_logical_id"].to_list() == [row["logicalId"] for row in rows]


async def test_every_request_is_observed_in_the_callers_context(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    observer = CallerTagObserver()
    vco = EventsVco(_recorded())
    client = await mock_vco_client(vco.handler, request_observer=observer)
    token = CALLER_TAG.set("events-read")
    try:
        _ = await FrameReader(client, enterprise_id=1).collect_events(WINDOW)
    finally:
        CALLER_TAG.reset(token)
    assert len(observer.seen) == len(vco.requests) > 0
    assert {seen.caller_tag for seen in observer.seen} == {"events-read"}


@pytest.mark.parametrize(
    "types", [[EventType.EDGE_DOWN], "EDGE_DOWN", EventType.EDGE_DOWN]
)
async def test_event_types_and_filters_are_sent_or_applied_and_recorded(
    mock_vco_client: MockVcoClientFactory,
    types: EventTypeInput,
) -> None:
    rows = [
        *_hourly(3, event="EDGE_DOWN", category="SYSTEM", edge_id=5),
        *_hourly(2, event="EDGE_DOWN", category="NETWORK", edge_id=5),
        *_hourly(2, event="EDGE_UP", category="SYSTEM", edge_id=5),
        *_hourly(2, event="EDGE_DOWN", category="SYSTEM", edge_id=6),
    ]
    vco = EventsVco(rows)
    scope, system = F.edge_id == 5, F.category == "SYSTEM"
    frame = await _collect(
        mock_vco_client, vco, event_types=types, filters=scope & system
    )
    assert len(frame) == 3
    [listed, *_] = vco.sent(LIST)
    assert listed["edgeId"] == [5]
    assert listed["filters"] == {
        "and": [{"field": "event", "operator": "in", "value": ["EDGE_DOWN"]}]
    }
    applied = _meta(frame).filters
    assert applied is not None
    assert applied.sent == [scope, F.event.in_(["EDGE_DOWN"])]
    assert applied.local == [system]
    assert applied.sort_sent == [S.event_time.asc()]
    assert (applied.scanned, applied.matched) == (5, 3)
    assert applied.truncated_reason is None
    assert _meta(frame).source.params["event_types"] == ["EDGE_DOWN"]


async def test_an_edge_id_test_other_than_one_scope_is_refused(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    vco = EventsVco([])
    with pytest.raises(FilterError, match="edge_id"):
        await _collect(mock_vco_client, vco, filters=F.edge_id != 5)
    assert vco.requests == []


async def test_sort_is_no_longer_accepted(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    reader = FrameReader(await mock_vco_client(EventsVco([]).handler), enterprise_id=1)
    with pytest.raises(TypeError, match="sort"):
        await reader.collect_events(WINDOW, sort=[S.event_time.asc()])  # pyright: ignore[reportCallIssue] (the removed keyword)


async def test_max_items_keeps_the_earliest_and_warns_where_it_stopped(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    rows = _hourly(6)
    frame = await _collect(mock_vco_client, EventsVco(rows), max_items=4)
    assert frame.to_polars()["event_logical_id"].to_list() == [
        row["logicalId"] for row in rows[:4]
    ]
    stopped = (START + timedelta(hours=4)).isoformat()
    assert _meta(frame).warnings == [
        f"truncated at max_items=4; the last event kept is from {stopped}"
    ]
    applied = _meta(frame).filters
    assert applied is not None
    assert applied.truncated_reason == "max_items"


@pytest.mark.parametrize("max_items", [6, None])
async def test_a_read_that_is_not_cut_has_no_warning(
    mock_vco_client: MockVcoClientFactory, max_items: int | None
) -> None:
    frame = await _collect(mock_vco_client, EventsVco(_hourly(6)), max_items=max_items)
    assert len(frame) == 6
    assert _meta(frame).warnings == []
    applied = _meta(frame).filters
    assert applied is not None
    assert applied.truncated_reason is None


async def test_a_part_that_could_not_be_read_is_a_warning(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    frame = await _collect(mock_vco_client, EventsVco(_hourly(3), failing=True))
    assert len(frame) == 0
    span = f"{START.isoformat()} to {END.isoformat()}"
    failure = "VcoOperationError: boom"
    assert _meta(frame).warnings == [
        f"events from {span} may be incomplete: the read failed ({failure})"
    ]
    applied = _meta(frame).filters
    assert applied is not None
    assert applied.truncated_reason == "unverified"


async def test_the_frame_starts_on_the_whole_second_read(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    asked = ApiInterval(start=START - timedelta(milliseconds=250), end=END)
    frame = await _collect(mock_vco_client, EventsVco([]), asked)
    assert _meta(frame).interval_start == START


@pytest.mark.parametrize(
    "interval",
    [
        ApiInterval(start=START),
        ApiInterval(start=START, end=START + timedelta(days=900)),
    ],
    ids=["open", "future"],
)
async def test_the_frame_ends_when_the_read_started(
    mock_vco_client: MockVcoClientFactory, interval: ApiInterval
) -> None:
    before = datetime.now(UTC).replace(microsecond=0)
    frame = await _collect(mock_vco_client, EventsVco([]), interval)
    end = _meta(frame).interval_end
    assert end is not None
    assert before <= end <= datetime.now(UTC)
    assert end.microsecond == 0


async def test_a_reader_without_an_enterprise_sends_no_enterprise_id(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    vco = EventsVco(_hourly(3))
    reader = FrameReader(await mock_vco_client(vco.handler))
    frame = await reader.collect_events(WINDOW)
    assert len(frame) == 3
    methods = {body["method"] for body in vco.requests}
    assert methods >= {LIST, OLDER}
    assert not [body for body in vco.requests if "enterpriseId" in body["params"]]


async def test_a_window_over_a_month_end_also_reads_late_arrivals(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    vco = EventsVco(_hourly(3))
    frame = await _collect(mock_vco_client, vco)
    assert len(frame) == 3
    received = [
        rule["values"]
        for params in vco.sent(OLDER)
        for rule in params["filter"]["rules"]
        if rule["field"] == "created"
    ]
    day_before = LAST_MONTH - timedelta(days=1)
    assert received == [list(CreatedRule.at("greaterOrEquals", day_before).values)]


def test_a_read_cut_at_max_items_reports_max_items_and_every_warning() -> None:
    stopped = START + timedelta(hours=2)
    gap = UnresolvedRange(
        START + timedelta(hours=1), END, ReadFailed("VcoOperationError", "boom")
    )
    result = EnterpriseEvents(
        rows=(),
        unresolved=(gap,),
        start=START,
        end=END,
        stopped_at=stopped,
        filter_report=FilterReport((), ()),
        scanned=0,
    )
    assert event_read_filter(result).truncated_reason == "max_items"
    assert event_read_warnings(result, 4) == [
        f"truncated at max_items=4; the last event kept is from {stopped.isoformat()}",
        gap.text,
    ]


async def test_recovery_selects_by_receipt_and_preserves_scope(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    start = START + timedelta(hours=2)
    end = start + timedelta(days=1)
    earlier = start - timedelta(minutes=7)
    vco = EventsVco(
        [
            event_wire(event_time=earlier, created=start, edge_id=1),
            event_wire(event_time=start, created=end, edge_id=1),
            event_wire(event_time=start, created=start, edge_id=2),
            event_wire(event_time=start, created=start, edge_id=1, event="EDGE_UP"),
        ]
    )
    client = await mock_vco_client(vco.handler)
    result = await client.event.poll_events(
        enterprise_id=1, filters=F.edge_id == 1, event_types="EDGE_DOWN", start=start
    )
    assert [row.event_time for row in result.events] == [earlier]
    assert isinstance(result.cursor, str)
    assert result.behind > timedelta(0)
    next_batch = await client.event.poll_events(result.cursor)
    assert [row.created for row in next_batch.events] == [end]
    assert next_batch.behind < result.behind


async def test_recovery_reports_unverified_history(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    vco = EventsVco([event_wire(event_time=START)], failing=True)
    client = await mock_vco_client(vco.handler)
    with pytest.raises(EventRecoveryError) as failed:
        await client.event.poll_events(enterprise_id=1, start=START)
    assert failed.value.unresolved
    vco.failing = False
    retried = await client.event.poll_events(failed.value.cursor)
    assert [row.event_time for row in retried.events] == [START]


async def test_resume_refuses_scope_changes_before_reading(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    vco = EventsVco([])
    client = await mock_vco_client(vco.handler)
    batch = await client.event.poll_events(enterprise_id=1)
    with pytest.raises(StreamCursorError):
        await client.event.poll_events(batch.cursor, enterprise_id=2)
    with pytest.raises(StreamCursorError):
        await client.event.poll_events(batch.cursor, filters=F.edge_id == 1)
    with pytest.raises(StreamCursorError):
        await client.event.poll_events("bad checkpoint")
    assert not vco.requests
