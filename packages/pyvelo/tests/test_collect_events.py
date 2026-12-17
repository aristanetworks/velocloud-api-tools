from __future__ import annotations

import itertools
import json
import logging
import uuid
from datetime import UTC, datetime
from functools import reduce
from operator import and_
from typing import TYPE_CHECKING, Any

import httpx2
import polars as pl
import pytest
from pydantic import MISSING
from pyvelo.client import paged as paged_module
from pyvelo.client.schemas.event import GetEnterpriseEvents, GetEnterpriseEventsItem
from pyvelo.core import ApiInterval
from pyvelo.core.filters import F, S
from pyvelo.frames import _time
from pyvelo.frames._collect import scan_budget_warning
from pyvelo.frames._events import EVENT_COLUMNS
from pyvelo.frames.frame import Frame
from pyvelo.frames.reader import FrameReader

from ._replay import Replay, recording, recording_document
from ._type_support import CALLER_TAG, CallerTagObserver, MockPaginatedClient

if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path

    from pyvelo.frames.meta import FrameMeta
    from pyvelo.testing import MockVcoClientFactory


_IDS = itertools.count(1)


def _meta(frame: Frame) -> FrameMeta:
    assert frame.meta is not None
    return frame.meta


def _make_event(
    event: str = "EDGE_DOWN",
    severity: str = "CRITICAL",
    edge_name: str = "edge-1",
    edge_id: int = 100,
    message: str = "Edge went down",
) -> GetEnterpriseEventsItem:
    return GetEnterpriseEventsItem(
        id_=next(_IDS),
        logical_id=uuid.uuid4(),
        enterprise_name="test-ent",
        created=datetime.now(UTC),
        event_time=datetime.now(UTC),
        event=event,
        category="SYSTEM",
        severity=severity,
        message=message,
        detail="{}",
        edge_name=edge_name,
        edge_id=edge_id,
    )


def _make_client(
    pages: list[list[GetEnterpriseEventsItem]],
    *,
    on_page: Callable[[int], None] | None = None,
) -> MockPaginatedClient[GetEnterpriseEvents, GetEnterpriseEventsItem]:
    return MockPaginatedClient(pages, on_page=on_page)


@pytest.fixture
def interval() -> ApiInterval:
    return ApiInterval(
        start=datetime(2024, 1, 1, tzinfo=UTC),
        end=datetime(2024, 1, 2, tzinfo=UTC),
    )


class TestCollectEventsFilterPushdown:
    @pytest.mark.anyio
    async def test_no_filters(self, interval: ApiInterval) -> None:
        client = _make_client([[_make_event()]])
        reader = FrameReader(client.protocol, enterprise_id=1)
        result = await reader.collect_events(interval)
        assert len(result) == 1
        req = client.captured_requests[0]
        assert req.filters is MISSING

    @pytest.mark.anyio
    async def test_edge_id_condition_fills_the_request_field(
        self, interval: ApiInterval
    ) -> None:
        client = _make_client([[_make_event()]])
        reader = FrameReader(client.protocol, enterprise_id=1)
        _ = await reader.collect_events(interval, filters=F.edge_id.in_([100, 200]))
        req = client.captured_requests[0]
        assert req.edge_id == [100, 200]
        assert req.filters is MISSING

    @pytest.mark.anyio
    async def test_conditions_are_recorded_in_meta(self, interval: ApiInterval) -> None:
        client = _make_client([[_make_event()]])
        reader = FrameReader(client.protocol, enterprise_id=1)
        wanted = [F.event.in_(["EDGE_DOWN"]), F.severity == "CRITICAL"]
        frame = await reader.collect_events(interval, filters=reduce(and_, wanted))
        applied = _meta(frame).filters
        assert applied is not None
        assert applied.sent == wanted
        assert applied.local == []
        assert _meta(frame).source.params["filters"] is not None

    @pytest.mark.anyio
    async def test_sort_is_recorded_in_meta(self, interval: ApiInterval) -> None:
        client = _make_client([[_make_event()]])
        reader = FrameReader(client.protocol, enterprise_id=1)
        frame = await reader.collect_events(interval, sort=[S.event_time.asc()])
        applied = _meta(frame).filters
        assert applied is not None
        assert applied.sort_sent == [S.event_time.asc()]
        assert client.captured_requests[0].sort_by is not MISSING


class TestCollectEventsEarlyTermination:
    @pytest.mark.anyio
    async def test_stops_at_max_items(self, interval: ApiInterval) -> None:
        page1 = [_make_event(edge_name=f"e{i}") for i in range(5)]
        page2 = [_make_event(edge_name=f"e{i}") for i in range(5, 10)]
        page3 = [_make_event(edge_name=f"e{i}") for i in range(10, 15)]

        pages_yielded: list[int] = []
        client = _make_client([page1, page2, page3], on_page=pages_yielded.append)

        reader = FrameReader(client.protocol, enterprise_id=1)
        result = await reader.collect_events(interval, max_items=7)

        assert len(result) == 7
        assert len(pages_yielded) == 2

    @pytest.mark.anyio
    async def test_exact_max_items(self, interval: ApiInterval) -> None:
        page = [_make_event() for _ in range(5)]
        client = _make_client([page])
        reader = FrameReader(client.protocol, enterprise_id=1)
        result = await reader.collect_events(interval, max_items=5)
        assert len(result) == 5

    @pytest.mark.anyio
    async def test_fewer_than_max(self, interval: ApiInterval) -> None:
        page = [_make_event() for _ in range(3)]
        client = _make_client([page])
        reader = FrameReader(client.protocol, enterprise_id=1)
        result = await reader.collect_events(interval, max_items=100)
        assert len(result) == 3


class TestCollectEventsPaging:
    @pytest.mark.anyio
    async def test_page_size_follows_max_items(self, interval: ApiInterval) -> None:
        small = _make_client([[_make_event()]])
        _ = await FrameReader(small.protocol, enterprise_id=1).collect_events(
            interval, max_items=50
        )
        assert small.captured_requests[0].limit == 50

        default = _make_client([[_make_event()]])
        _ = await FrameReader(default.protocol, enterprise_id=1).collect_events(
            interval
        )
        assert default.captured_requests[0].limit == GetEnterpriseEvents.max_page_size

    @pytest.mark.anyio
    async def test_truncation_is_a_warning(
        self, interval: ApiInterval, caplog: pytest.LogCaptureFixture
    ) -> None:
        pages = [[_make_event() for _ in range(3)] for _ in range(2)]
        client = _make_client(pages)
        reader = FrameReader(client.protocol, enterprise_id=1)
        with caplog.at_level(logging.WARNING):
            result = await reader.collect_events(interval, max_items=4)
        assert len(result) == 4
        assert _meta(result).warnings == ["truncated at max_items=4"]
        assert not [r for r in caplog.records if r.levelno == logging.WARNING]

    @pytest.mark.anyio
    async def test_exact_end_has_no_warning(self, interval: ApiInterval) -> None:
        client = _make_client([[_make_event() for _ in range(4)]])
        reader = FrameReader(client.protocol, enterprise_id=1)
        result = await reader.collect_events(interval, max_items=4)
        assert len(result) == 4
        assert _meta(result).warnings == []


def _without_id(item: GetEnterpriseEventsItem) -> GetEnterpriseEventsItem:
    return item.model_copy(update={"id_": MISSING})


class TestCollectEventsOutput:
    @pytest.mark.anyio
    async def test_returns_metric_frame_with_expected_columns(
        self, interval: ApiInterval
    ) -> None:
        client = _make_client([[_make_event()]])
        reader = FrameReader(client.protocol, enterprise_id=1)
        result = await reader.collect_events(interval)
        assert result.columns == [c.name for c in EVENT_COLUMNS]
        assert result.columns[:3] == ["event_logical_id", "ts", "event_id"]

    @pytest.mark.anyio
    @pytest.mark.parametrize("numbered", [0, 1])
    async def test_rows_without_an_id_keep_their_logical_id(
        self, interval: ApiInterval, numbered: int
    ) -> None:
        items = [_make_event() for _ in range(3)]
        items = items[:numbered] + [_without_id(i) for i in items[numbered:]]
        client = _make_client([items])
        reader = FrameReader(client.protocol, enterprise_id=1)
        frame = await reader.collect_events(interval)
        df = frame.to_polars()
        assert df["event_id"].null_count() == 3 - numbered
        assert df["event_logical_id"].to_list() == [str(i.logical_id) for i in items]
        assert not df.select(_meta(frame).grain).is_duplicated().any()

    @pytest.mark.anyio
    async def test_event_values_are_strings(self, interval: ApiInterval) -> None:
        client = _make_client([[_make_event(event="EDGE_DOWN", severity="CRITICAL")]])
        reader = FrameReader(client.protocol, enterprise_id=1)
        result = await reader.collect_events(interval)
        row = result.rows[0]
        assert row["event"] == "EDGE_DOWN"
        assert row["severity"] == "CRITICAL"
        assert row["category"] == "SYSTEM"

    @pytest.mark.anyio
    async def test_chainable_with_frame_ops(self, interval: ApiInterval) -> None:
        events = [
            _make_event(event="EDGE_DOWN", severity="CRITICAL"),
            _make_event(event="EDGE_UP", severity="INFO"),
            _make_event(event="EDGE_DOWN", severity="CRITICAL"),
        ]
        client = _make_client([events])
        reader = FrameReader(client.protocol, enterprise_id=1)
        result = await reader.collect_events(interval)
        grouped = result.group_by("event").agg(count="n")
        assert len(grouped) == 2
        top = result.top_n(1, by="event", descending=True)
        assert len(top) == 1


FOLDER = "flows_events"
METHOD = "event/getEnterpriseEventsList"
PAGES = ["events_page1", "events_page2"]
LAST_CURSOR = recording(PAGES[1], FOLDER)["metaData"]["nextPageLink"]


def _raw_events() -> list[dict[str, Any]]:
    return [item for name in PAGES for item in recording(name, FOLDER)["data"]]


def _window() -> ApiInterval:
    raw = recording_document(PAGES[0], FOLDER)["params"]["interval"]
    return ApiInterval(
        start=datetime.fromtimestamp(raw["start"] / 1000, tz=UTC),
        end=datetime.fromtimestamp(raw["end"] / 1000, tz=UTC),
    )


def _with_last_page(replay: Replay) -> Callable[[httpx2.Request], httpx2.Response]:
    def handler(request: httpx2.Request) -> httpx2.Response:
        body = json.loads(request.content)
        if (body["params"].get("nextPageLink")) != LAST_CURSOR:
            return replay.handler(request)
        replay.requests.append(body)
        result = {"data": [], "metaData": {"limit": 50, "more": False}}
        return httpx2.Response(
            200, json={"jsonrpc": "2.0", "id": body["id"], "result": result}
        )

    return handler


async def _replayed(
    mock_vco_client: MockVcoClientFactory,
    interval: ApiInterval | None = None,
    **kwargs: Any,
) -> tuple[Frame, Replay]:
    replay = Replay({METHOD: PAGES}, folder=FOLDER)
    client = await mock_vco_client(_with_last_page(replay))
    reader = FrameReader(client, enterprise_id=1)
    frame = await reader.collect_events(interval or _window(), **kwargs)
    return frame, replay


def _utc(text: str) -> datetime:
    return datetime.fromisoformat(text)


async def test_events_frame_from_pages(mock_vco_client: MockVcoClientFactory) -> None:
    frame, replay = await _replayed(mock_vco_client)
    raw = _raw_events()
    df = frame.to_polars()
    assert len(replay.requests) == 3
    assert df["event_id"].to_list() == [e["id"] for e in raw]
    assert df["event_id"].is_unique().all()
    assert df["event_logical_id"].to_list() == [e["logicalId"] for e in raw]
    assert df["ts"].dtype == pl.Datetime("us", "UTC")
    assert df["ts"].to_list() == [_utc(e["eventTime"]) for e in raw]
    assert df["created"].to_list() == [_utc(e["created"]) for e in raw]
    assert df["event"].to_list() == [e["event"] for e in raw]
    assert df["category"].to_list() == [e["category"] for e in raw]
    assert df["severity"].to_list() == [e["severity"] for e in raw]
    assert df["message"].to_list() == [e["message"] for e in raw]
    assert df["detail"].to_list() == [e["detail"] for e in raw]
    assert df["enterprise_id"].to_list() == [1] * len(raw)
    expected_edges = [e["edgeId"] or None for e in raw]
    assert df["edge_id"].to_list() == expected_edges
    assert df["edge_name"].to_list() == [e["edgeName"] or None for e in raw]
    assert None in expected_edges
    assert df["segment_name"].null_count() == len(raw)


async def test_every_page_is_observed_in_the_callers_context(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    observer = CallerTagObserver()
    replay = Replay({METHOD: PAGES}, folder=FOLDER)
    reply = _with_last_page(replay)

    def observed_before_next_page(request: httpx2.Request) -> httpx2.Response:
        assert len(observer.seen) == len(replay.requests)
        return reply(request)

    client = await mock_vco_client(observed_before_next_page, request_observer=observer)
    token = CALLER_TAG.set("events-read")
    try:
        _ = await FrameReader(client, enterprise_id=1).collect_events(_window())
    finally:
        CALLER_TAG.reset(token)
    assert len(observer.seen) == len(replay.requests) == 3
    assert [seen.caller_tag for seen in observer.seen] == ["events-read"] * 3
    assert [seen.observation.has_cursor for seen in observer.seen] == [
        False,
        True,
        True,
    ]


async def test_events_truncation_is_a_warning(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    frame, replay = await _replayed(mock_vco_client, max_items=10)
    assert len(frame) == 10
    assert len(replay.requests) == 2
    assert "truncated at max_items=10" in _meta(frame).warnings


async def test_events_zero_rows_schema() -> None:
    client = _make_client([[]])
    reader = FrameReader(client.protocol, enterprise_id=1)
    frame = await reader.collect_events(_window())
    meta = _meta(frame)
    assert len(frame) == 0
    assert frame.columns == [c.name for c in EVENT_COLUMNS]
    assert [c.name for c in meta.columns] == frame.columns
    schema = frame.to_polars().schema
    assert {c.name: c.dtype for c in EVENT_COLUMNS} == dict(schema)
    assert meta.interval_start == _window().start
    assert meta.interval_end == _window().end


async def test_events_open_interval_runs_to_now(
    mock_vco_client: MockVcoClientFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    now = datetime(2026, 12, 10, 6, 7, 13, tzinfo=UTC)
    monkeypatch.setattr(_time, "utc_now", lambda: now)
    frame, _ = await _replayed(mock_vco_client, ApiInterval(start=_window().start))
    meta = _meta(frame)
    assert meta.interval_end == now
    assert meta.interval_start == _window().start
    assert meta.warnings == []


async def test_events_frame_is_described(
    mock_vco_client: MockVcoClientFactory, tmp_path: Path
) -> None:
    frame, _ = await _replayed(mock_vco_client)
    meta = _meta(frame)
    assert [c.name for c in meta.columns] == frame.columns
    assert meta.kind == "events"
    assert meta.entity == "event"
    assert meta.grain == ["event_logical_id"]
    assert meta.bucket_s is None
    assert meta.vantage is None
    assert meta.enterprise_id == 1
    assert meta.interval_start == _window().start
    assert meta.interval_end == _window().end
    assert len(frame) > 0
    assert not frame.to_polars().select(meta.grain).is_duplicated().any()
    assert meta.source.method == "collect_events"
    assert meta.column("detail").role == "attribute"
    path = tmp_path / "frame.parquet"
    frame.write_parquet(path)
    back = Frame.read_parquet(path)
    assert back.to_polars().equals(frame.to_polars())
    assert back.meta == frame.meta


async def test_collect_events_sends_conditions_under_an_and_root(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    _, replay = await _replayed(mock_vco_client, filters=F.event.in_(["EDGE_DOWN"]))
    assert replay.requests[0]["params"]["filters"] == {
        "and": [{"field": "event", "operator": "in", "value": ["EDGE_DOWN"]}]
    }


async def test_collect_events_records_local_conditions_in_meta(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    frame, _ = await _replayed(mock_vco_client, filters=F.category == "SYSTEM")
    meta = _meta(frame)
    assert meta.filters is not None
    assert meta.filters.local == [F.category == "SYSTEM"]
    assert 0 < len(frame) < len(_raw_events())
    assert set(frame.to_polars()["category"]) == {"SYSTEM"}


async def test_collect_events_without_filters_records_the_sent_tie_key(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    frame, _ = await _replayed(mock_vco_client)
    applied = _meta(frame).filters
    assert applied is not None
    assert applied.sent == []
    assert applied.local == []
    assert applied.sort_sent == [S.event_time.desc()]


async def test_collect_events_records_how_far_the_read_got(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    frame, _ = await _replayed(mock_vco_client, filters=F.category == "SYSTEM")
    applied = _meta(frame).filters
    assert applied is not None
    assert applied.scanned == len(_raw_events())
    assert applied.matched == len(frame)


async def test_collect_events_scan_budget_stop_warns_with_the_budget(
    monkeypatch: pytest.MonkeyPatch, interval: ApiInterval
) -> None:
    monkeypatch.setattr(paged_module, "COLLECT_SCAN_FACTOR", 2)
    client = _make_client([[_make_event() for _ in range(10)], [_make_event()]])
    frame = await FrameReader(client.protocol, enterprise_id=1).collect_events(
        interval, filters=F.category == "USER", max_items=1
    )
    applied = _meta(frame).filters
    assert applied is not None
    assert applied.truncated_reason == "scan_budget"
    assert _meta(frame).warnings == [scan_budget_warning(10)]
