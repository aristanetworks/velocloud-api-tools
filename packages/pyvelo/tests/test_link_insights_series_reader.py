import asyncio
import json
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, cast

import anyio
import httpx2
import pytest
from pyvelo.client.enums.monitoring import DegradationViewBy, DegradationWith
from pyvelo.client.exceptions import VcoOperationError
from pyvelo.client.filters.report import Reported
from pyvelo.client.groups.monitoring import MonitoringGroup
from pyvelo.client.schemas.monitoring import (
    GetLinkDegradationSummary,
    GetLinkDegradationSummaryResult,
)
from pyvelo.core.envelopes import ApiInterval
from pyvelo.core.errors import VcoError
from pyvelo.core.filters import F, Filter
from pyvelo.frames._buckets import SERIES_IN_FLIGHT
from pyvelo.frames._link_insights_series import NARROWED, ZERO_FILLED
from pyvelo.frames.frame import Frame
from pyvelo.frames.meta import FrameMeta
from pyvelo.frames.reader import FrameReader
from pyvelo.testing import MockVcoClientFactory
from pyvelo.testing.operations import stub

from ._display import check_golden
from ._type_support import CALLER_TAG, CallerTagObserver

T0 = datetime(2026, 11, 1, tzinfo=UTC)
DAY = timedelta(days=1)
SUMMARY = "monitoring/getLinkDegradationSummary"
FLAPS = "monitoring/getLinkFlapSummary"
EDGES = "enterprise/getEnterpriseEdges"
E1 = "e0000001-0001-4000-8000-000000000001"
E2 = "e0000002-0002-4000-8000-000000000002"
E3 = "e0000003-0003-4000-8000-000000000003"
L1 = "00000003-0001-4000-8000-000000000001"
L2 = "00000003-0002-4000-8000-000000000002"
CHOSEN = [E1, E2]
GOLDEN = Path(__file__).parent / "data" / "link_insights_series" / "edge_daily.jsonl"
BOTH = [DegradationWith.BEFORE, DegradationWith.AFTER]


def _days(n: int) -> ApiInterval:
    return ApiInterval(start=T0, end=T0 + n * DAY)


def _minutes(total: float, with_: list[DegradationWith] | None) -> dict[str, Any]:
    flat = {
        "totalMinutes": total,
        "criticalMinutes": total / 2,
        "fairMinutes": total / 2,
    }
    if with_ is not None and len(with_) == 2:
        return {"before": flat, "after": {**flat, "totalMinutes": total / 4}}
    return flat


def _edge(
    key: str, name: str, total: float, with_: list[DegradationWith] | None = None
) -> dict[str, Any]:
    return {"edgeLogicalId": key, "edgeName": name,
            "detail": {"numLinks": 2, "numDegradedLinks": 1},
            "degradation": _minutes(total, with_)}  # fmt: skip


def _link(
    key: str, edge: str, name: str, total: float, with_: list[DegradationWith] | None
) -> dict[str, Any]:
    return {"linkLogicalId": key, "edgeLogicalId": edge, "linkName": name,
            "edgeName": "edge-1", "interface": "GE3", "linkIpAddress": "192.0.2.1",
            "isp": name, "wanLinkType": "WIRED", "wanLinkMode": "PUBLIC",
            "detail": {}, "degradation": _minutes(total, with_)}  # fmt: skip


def _isp(
    name: str, total: float, with_: list[DegradationWith] | None
) -> dict[str, Any]:
    return {"isp": name, "degradation": _minutes(total, with_),
            "detail": {"numLinks": 2, "numEdges": 1, "numDegradedLinks": 1,
                       "numDegradedEdges": 1}}  # fmt: skip


def _flap(key: str, name: str, flaps: int) -> dict[str, Any]:
    return {"edgeLogicalId": key, "edgeName": name, "totalFlaps": flaps,
            "isOther": False,
            "detail": {"numLinks": 2, "numFlappingLinks": 1}}  # fmt: skip


def _items(
    view: DegradationViewBy, with_: list[DegradationWith] | None
) -> list[dict[str, Any]]:
    match view:
        case DegradationViewBy.LINK:
            return [
                _link(L1, E1, "isp-a", 40, with_),
                _link(L2, E2, "isp-b", 20, with_),
            ]
        case DegradationViewBy.EDGE:
            return [_edge(E1, "edge-1", 40, with_), _edge(E2, "edge-2", 20, with_)]
        case DegradationViewBy.ISP:
            return [_isp("isp-a", 40, with_), _isp("isp-b", 20, with_)]


EDGE_RECORDS = {
    "metaData": {"limit": 2000, "more": False},
    "data": [
        {"id": 101, "name": "edge-1", "logicalId": E1, "enterpriseId": 1,
         "links": [{"id": 501, "edgeId": 101, "logicalId": "02:00:00:00:00:01:0000",
                    "internalId": L1, "interface": "GE3", "displayName": "isp-a",
                    "isp": "isp-a"}]},
        {"id": 102, "name": "edge-2", "logicalId": E2, "enterpriseId": 1,
         "links": [{"id": 502, "edgeId": 102, "logicalId": "02:00:00:00:00:02:0000",
                    "internalId": L2, "interface": "GE3", "displayName": "isp-b",
                    "isp": "isp-b"}]},
        {"id": 103, "name": "edge-3", "logicalId": E3, "enterpriseId": 1, "links": []},
    ],
}  # fmt: skip


def _when(text: str) -> datetime:
    return datetime.fromisoformat(text)


class _Vco:
    def __init__(
        self,
        ranking: list[dict[str, Any]],
        buckets: dict[int, list[dict[str, Any]]] | None = None,
        *,
        fail_on: tuple[int, ...] = (),
    ) -> None:
        self.ranking: list[dict[str, Any]] = ranking
        self.buckets: dict[int, list[dict[str, Any]]] = buckets or {}
        self.fail_on: tuple[int, ...] = fail_on
        self.requests: list[dict[str, Any]] = []

    def handler(self, request: httpx2.Request) -> httpx2.Response:
        body = cast("dict[str, Any]", json.loads(request.content))
        self.requests.append(body)
        reply: dict[str, Any] = {"jsonrpc": "2.0", "id": body.get("id")}
        if body["method"] == EDGES:
            return httpx2.Response(200, json={**reply, "result": EDGE_RECORDS})
        interval = body["params"]["interval"]
        start, end = _when(interval["start"]), _when(interval["end"])
        if end - start > DAY:
            return httpx2.Response(
                200, json={**reply, "result": {"data": self.ranking}}
            )
        day = (start - T0) // DAY
        if day in self.fail_on:
            error = {"code": -32603, "message": f"bucket {day} unavailable"}
            return httpx2.Response(200, json={**reply, "error": error})
        data = self.buckets.get(day, [])
        return httpx2.Response(200, json={**reply, "result": {"data": data}})

    def summaries(self) -> list[dict[str, Any]]:
        return [b for b in self.requests if b["method"] in (SUMMARY, FLAPS)]


async def _reader(mock_vco_client: MockVcoClientFactory, vco: _Vco) -> FrameReader:
    return FrameReader(await mock_vco_client(vco.handler), enterprise_id=1)


def _meta(frame: Frame) -> FrameMeta:
    assert frame.meta is not None
    return frame.meta


def _in_values(body: dict[str, Any], field: str) -> list[str]:
    condition = body["params"]["filters"]
    assert condition["field"] == field
    assert condition["operator"] == "in"
    return condition["value"]


async def test_ranking_then_filtered_bucket_calls(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    vco = _Vco(_items(DegradationViewBy.EDGE, None))
    reader = await _reader(mock_vco_client, vco)
    frame = await reader.get_link_degradation_series(
        _days(3), DegradationViewBy.EDGE, bucket=DAY, limit=5
    )
    ranking, *buckets = vco.summaries()
    assert ranking["params"]["limit"] == 5
    assert "filters" not in ranking["params"]
    assert len(buckets) == 3
    assert all(b["params"]["limit"] == 100 for b in buckets)
    assert all(_in_values(b, "edgeLogicalId") == CHOSEN for b in buckets)
    starts = sorted(_when(b["params"]["interval"]["start"]) for b in buckets)
    assert starts == [T0, T0 + DAY, T0 + 2 * DAY]
    meta = _meta(frame)
    assert meta.kind == "series"
    assert (meta.interval_start, meta.interval_end) == (T0, T0 + 3 * DAY)
    assert len(frame.rows) == 6
    assert [b["method"] for b in vco.requests].count(EDGES) == 2


async def test_every_bucket_call_is_observed_in_the_callers_context(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    vco = _Vco(_items(DegradationViewBy.EDGE, None))
    observer = CallerTagObserver()
    client = await mock_vco_client(vco.handler, request_observer=observer)
    token = CALLER_TAG.set("series-read")
    try:
        _ = await FrameReader(client, enterprise_id=1).get_link_degradation_series(
            _days(3), DegradationViewBy.EDGE, bucket=DAY
        )
    finally:
        CALLER_TAG.reset(token)
    assert len(vco.summaries()) == 4
    assert len(observer.seen) == len(vco.requests)
    assert [seen.caller_tag for seen in observer.seen] == ["series-read"] * len(
        vco.requests
    )


@pytest.mark.parametrize(
    ("view", "field", "keys"),
    [
        (DegradationViewBy.LINK, "linkLogicalId", [L1, L2]),
        (DegradationViewBy.ISP, "isp", ["isp-a", "isp-b"]),
    ],
)
async def test_bucket_calls_filter_on_the_view_key(
    mock_vco_client: MockVcoClientFactory,
    view: DegradationViewBy,
    field: str,
    keys: list[str],
) -> None:
    vco = _Vco(_items(view, None))
    reader = await _reader(mock_vco_client, vco)
    _ = await reader.get_link_degradation_series(_days(2), view, bucket=DAY)
    _, *buckets = vco.summaries()
    assert [_in_values(b, field) for b in buckets] == [keys, keys]


async def test_bucket_calls_respect_series_limit(
    mock_vco_client: MockVcoClientFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    client = await mock_vco_client(_Vco([]).handler)
    running = 0
    peak = 0
    calls = 0
    days = SERIES_IN_FLIGHT + 1

    async def summary(
        request: GetLinkDegradationSummary, **_kwargs: object
    ) -> Reported[GetLinkDegradationSummaryResult]:
        nonlocal running, peak, calls
        calls += 1
        if request.interval.end - request.interval.start == DAY:
            running += 1
            peak = max(peak, running)
            await anyio.lowlevel.checkpoint()
            running -= 1
        data = _items(DegradationViewBy.ISP, None)
        result = GetLinkDegradationSummaryResult.model_validate({"data": data})
        return Reported(result, None)

    monkeypatch.setattr(
        client.monitoring,
        "get_link_degradation_summary",
        stub(MonitoringGroup.get_link_degradation_summary, summary),
    )
    reader = FrameReader(client, enterprise_id=1)
    frame = await reader.get_link_degradation_series(
        _days(days), DegradationViewBy.ISP, bucket=DAY
    )
    assert calls == days + 1
    assert peak == SERIES_IN_FLIGHT
    assert len(frame.rows) == days * 2


async def test_failed_bucket_raises_the_error(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    vco = _Vco(_items(DegradationViewBy.ISP, None), fail_on=(3,))
    reader = await _reader(mock_vco_client, vco)
    with pytest.raises(VcoOperationError, match="bucket 3 unavailable") as raised:
        _ = await reader.get_link_degradation_series(
            _days(6), DegradationViewBy.ISP, bucket=DAY
        )
    assert isinstance(raised.value.__context__, ExceptionGroup)


async def test_two_failed_buckets_are_catchable_as_a_vco_error(
    mock_vco_client: MockVcoClientFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("pyvelo.frames.reader.SERIES_IN_FLIGHT", 2)
    vco = _Vco(_items(DegradationViewBy.ISP, None), fail_on=(0, 1))
    reader = await _reader(mock_vco_client, vco)
    with pytest.raises(VcoError) as raised:
        _ = await reader.get_link_degradation_series(
            _days(2), DegradationViewBy.ISP, bucket=DAY
        )
    group = raised.value.__context__
    assert isinstance(group, ExceptionGroup)
    assert raised.value is group.exceptions[0]
    assert {
        error.error
        for error in group.exceptions
        if isinstance(error, VcoOperationError)
    } == {"bucket 0 unavailable", "bucket 1 unavailable"}


async def test_no_items_makes_no_bucket_calls(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    vco = _Vco([])
    reader = await _reader(mock_vco_client, vco)
    frame = await reader.get_link_degradation_series(
        _days(3), DegradationViewBy.ISP, bucket=DAY
    )
    assert len(vco.summaries()) == 1
    assert frame.rows == []
    assert _meta(frame).kind == "series"
    assert not any(w.startswith("each bucket read") for w in _meta(frame).warnings)
    flaps = await reader.get_link_flap_series(
        _days(3), DegradationViewBy.ISP, bucket=DAY
    )
    assert len(vco.summaries()) == 2
    assert flaps.rows == []


async def test_bucket_filter_ands_outside_a_caller_any(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    vco = _Vco(_items(DegradationViewBy.EDGE, None))
    reader = await _reader(mock_vco_client, vco)
    filters = (F.isp == "isp-a") | (F.isp == "isp-b")
    frame = await reader.get_link_degradation_series(
        _days(2), DegradationViewBy.EDGE, bucket=DAY, filters=filters
    )
    caller = {
        "or": [
            {"field": "isp", "operator": "is", "value": "isp-a"},
            {"field": "isp", "operator": "is", "value": "isp-b"},
        ]
    }
    ranking, *buckets = vco.summaries()
    assert ranking["params"]["filters"] == caller
    condition = {"field": "edgeLogicalId", "operator": "in", "value": CHOSEN}
    assert [b["params"]["filters"] for b in buckets] == [
        {"and": [caller, condition]}
    ] * 2
    applied = _meta(frame).filters
    assert applied is not None
    assert "edge_logical_id" not in json.dumps(applied.model_dump(mode="json"))


@pytest.mark.parametrize(
    ("limit", "bucket", "tz", "message"),
    [
        (0, DAY, "UTC", "^limit: "),
        (100, DAY, "UTC", "^limit: "),
        (10, timedelta(hours=5), "UTC", "^bucket: "),
        (10, DAY, "Asia/Kolkata", "^tz: "),
    ],
)
async def test_bad_arguments_refused_before_any_call(
    mock_vco_client: MockVcoClientFactory,
    limit: int,
    bucket: timedelta,
    tz: str,
    message: str,
) -> None:
    vco = _Vco(_items(DegradationViewBy.EDGE, None))
    reader = await _reader(mock_vco_client, vco)
    with pytest.raises(ValueError, match=message):
        _ = await reader.get_link_degradation_series(
            _days(3), DegradationViewBy.EDGE, bucket=bucket, limit=limit, tz=tz
        )
    with pytest.raises(ValueError, match=message):
        _ = await reader.get_link_flap_series(
            _days(3), DegradationViewBy.EDGE, bucket=bucket, limit=limit, tz=tz
        )
    assert vco.requests == []


@pytest.mark.parametrize(
    "filters",
    [F.degradation_min_before_fair > 5, (F.isp == "isp-a") & (F.uptime_pct < 99)],
)
async def test_degradation_series_refuses_a_measure_filter_before_any_call(
    mock_vco_client: MockVcoClientFactory, filters: Filter
) -> None:
    vco = _Vco(_items(DegradationViewBy.EDGE, None))
    reader = await _reader(mock_vco_client, vco)
    with pytest.raises(ValueError, match=r"^no filter field '\w+'"):
        _ = await reader.get_link_degradation_series(
            _days(3), DegradationViewBy.EDGE, bucket=DAY, filters=filters
        )
    assert vco.requests == []


async def test_traffic_type_filter_kept_on_every_bucket(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    vco = _Vco(_items(DegradationViewBy.EDGE, None))
    reader = await _reader(mock_vco_client, vco)
    frame = await reader.get_link_degradation_series(
        _days(2),
        DegradationViewBy.EDGE,
        bucket=DAY,
        filters=F.traffic_type == "VOICE",
    )
    caller = {"field": "trafficType", "operator": "is", "value": "VOICE"}
    ranking, *buckets = vco.summaries()
    assert ranking["params"]["filters"] == caller
    condition = {"field": "edgeLogicalId", "operator": "in", "value": CHOSEN}
    assert [b["params"]["filters"] for b in buckets] == [
        {"and": [caller, condition]}
    ] * 2
    assert len(frame.rows) == 4


async def test_flap_series_refuses_a_measure_filter_before_any_call(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    vco = _Vco([_flap(E1, "edge-1", 5)])
    reader = await _reader(mock_vco_client, vco)
    with pytest.raises(ValueError, match=r"^no filter field 'total_flaps'"):
        _ = await reader.get_link_flap_series(
            _days(3), DegradationViewBy.EDGE, bucket=DAY, filters=F.total_flaps > 2
        )
    assert vco.requests == []


async def test_flap_series_zero_fills_total_flaps(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    ranking = [_flap(E1, "edge-1", 5), _flap(E2, "edge-2", 3)]
    vco = _Vco(ranking, {0: [_flap(E1, "edge-1", 2)], 1: ranking})
    reader = await _reader(mock_vco_client, vco)
    frame = await reader.get_link_flap_series(
        _days(2), DegradationViewBy.EDGE, bucket=DAY
    )
    assert all(b["method"] == FLAPS for b in vco.summaries())
    picked = [
        (r["edge_logical_id"], r["total_flaps"], r["num_links"]) for r in frame.rows
    ]
    assert picked == [(E1, 2, 2), (E2, 0, None), (E1, 5, 2), (E2, 3, 2)]
    assert ZERO_FILLED in _meta(frame).warnings
    assert _meta(frame).source.method == "get_link_flap_series"


@pytest.mark.parametrize("view", list(DegradationViewBy))
@pytest.mark.parametrize("with_", [None, [DegradationWith.AFTER], BOTH])
async def test_columns_per_view_and_stage(
    mock_vco_client: MockVcoClientFactory,
    view: DegradationViewBy,
    with_: list[DegradationWith] | None,
) -> None:
    items = _items(view, with_)
    vco = _Vco(items, {0: items})
    reader = await _reader(mock_vco_client, vco)
    series = await reader.get_link_degradation_series(
        _days(2), view, bucket=DAY, with_=with_
    )
    summary = await reader.get_link_degradation_summary(_days(2), view, with_=with_)
    assert series.columns == ["ts", "bucket_end", *summary.columns]
    _, *buckets = [b for b in vco.summaries() if b["method"] == SUMMARY][:3]
    sent = None if with_ is None else [str(w) for w in with_]
    assert all(b["params"].get("with") == sent for b in buckets)
    zeroed = [r for r in series.rows if r["ts"] == T0 + DAY]
    measures = [c for c in summary.columns if c.startswith("degradation_min_")]
    assert measures
    assert all(r[c] == 0 for r in zeroed for c in measures)


async def test_source_records_bucket_and_tz(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    vco = _Vco([])
    reader = await _reader(mock_vco_client, vco)
    interval = ApiInterval(start=T0 + timedelta(minutes=10), end=T0 + 2 * DAY)
    frame = await reader.get_link_degradation_series(
        interval,
        DegradationViewBy.ISP,
        bucket=timedelta(hours=6),
        limit=7,
        with_=BOTH,
        tz="America/Chicago",
    )
    meta = _meta(frame)
    assert meta.source.method == "get_link_degradation_series"
    params = meta.source.params
    assert (params["bucket"], params["tz"], params["limit"]) == (
        "PT6H",
        "America/Chicago",
        7,
    )
    assert params["with_"] == ["before", "after"]
    assert params["view_by"] == "isp"
    assert meta.bucket_s == 6 * 3600
    assert (meta.interval_start, meta.interval_end) == (T0, T0 + 2 * DAY)
    assert "interval widened to whole hours" in meta.warnings
    ranking = vco.summaries()[0]["params"]["interval"]
    assert (_when(ranking["start"]), _when(ranking["end"])) == (T0, T0 + 2 * DAY)


def _golden_lines(frame: Frame) -> list[str]:
    return [json.dumps(row, default=str) for row in frame.rows]


async def test_edge_daily_golden(mock_vco_client: MockVcoClientFactory) -> None:
    ranking = [_edge(E1, "edge-1", 300), _edge(E2, "edge-2", 200),
               _edge(E3, "edge-3", 50)]  # fmt: skip
    days = {
        day: [
            _edge(E1, "edge-1", 40 + day),
            *([] if day == 3 else [_edge(E2, "edge-2", 30 - day)]),
            *([_edge(E3, "edge-3", 10 + day)] if day % 2 == 0 else []),
        ]
        for day in range(7)
    }
    vco = _Vco(ranking, days)
    reader = await _reader(mock_vco_client, vco)
    frame = await reader.get_link_degradation_series(
        _days(7), DegradationViewBy.EDGE, bucket=DAY, limit=3
    )
    lines = _golden_lines(frame)
    if os.environ.get("PYVELO_WRITE_GOLDEN") == "1":
        GOLDEN.parent.mkdir(exist_ok=True)
        _ = GOLDEN.write_text("\n".join(lines) + "\n")
    assert lines == GOLDEN.read_text().splitlines()
    assert _meta(frame).warnings == [
        NARROWED.format(key="edge_logical_id", count=3),
        ZERO_FILLED,
    ]


async def test_series_display_names(mock_vco_client: MockVcoClientFactory) -> None:
    link = DegradationViewBy.LINK
    vco = _Vco(_items(link, None))
    reader = await _reader(mock_vco_client, vco)
    check_golden(
        "get_link_degradation_series",
        await reader.get_link_degradation_series(_days(2), link, bucket=DAY),
    )
    flaps = [{**_flap(E1, "edge-1", 2), "linkLogicalId": L1, "linkName": "isp-a"}]
    reader = await _reader(mock_vco_client, _Vco(flaps))
    check_golden(
        "get_link_flap_series",
        await reader.get_link_flap_series(_days(2), link, bucket=DAY),
    )


async def test_limit_99_sent_on_the_ranking(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    vco = _Vco(_items(DegradationViewBy.EDGE, None))
    reader = await _reader(mock_vco_client, vco)
    _ = await reader.get_link_degradation_series(
        _days(2), DegradationViewBy.EDGE, bucket=DAY, limit=99
    )
    ranking, *buckets = vco.summaries()
    assert ranking["params"]["limit"] == 99
    assert {b["params"]["limit"] for b in buckets} == {100}


async def test_series_keeps_bucket_order_when_second_finishes_first(
    mock_vco_client: MockVcoClientFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    client = await mock_vco_client(_Vco([]).handler)
    monkeypatch.setattr("pyvelo.frames.reader.SERIES_IN_FLIGHT", 2)
    second = asyncio.Event()

    async def summary(
        request: GetLinkDegradationSummary, **_kwargs: object
    ) -> Reported[GetLinkDegradationSummaryResult]:
        interval = request.interval
        if interval.end - interval.start == DAY:
            if interval.start == T0:
                await second.wait()
            else:
                second.set()
        data = _items(DegradationViewBy.ISP, None)
        return Reported(
            GetLinkDegradationSummaryResult.model_validate({"data": data}), None
        )

    monkeypatch.setattr(
        client.monitoring,
        "get_link_degradation_summary",
        stub(MonitoringGroup.get_link_degradation_summary, summary),
    )
    async with asyncio.timeout(2):
        frame = await FrameReader(client).get_link_degradation_series(
            _days(2), DegradationViewBy.ISP, bucket=DAY
        )
    assert [row["ts"] for row in frame.rows] == [T0, T0, T0 + DAY, T0 + DAY]


@pytest.mark.parametrize("caller", ["asyncio", "anyio"])
async def test_cancel_series_joins_active_buckets_and_skips_queued_reads(
    mock_vco_client: MockVcoClientFactory, monkeypatch: pytest.MonkeyPatch, caller: str
) -> None:
    client = await mock_vco_client(_Vco([]).handler)
    busy = asyncio.Event()
    started = closed = 0

    async def summary(
        request: GetLinkDegradationSummary, **_kwargs: object
    ) -> Reported[GetLinkDegradationSummaryResult]:
        nonlocal started, closed
        if request.interval.end - request.interval.start > DAY:
            data = _items(DegradationViewBy.ISP, None)
            return Reported(
                GetLinkDegradationSummaryResult.model_validate({"data": data}), None
            )
        started += 1
        if started == SERIES_IN_FLIGHT:
            busy.set()
        try:
            await anyio.sleep_forever()
            raise AssertionError
        finally:
            closed += 1

    monkeypatch.setattr(
        client.monitoring,
        "get_link_degradation_summary",
        stub(MonitoringGroup.get_link_degradation_summary, summary),
    )

    async def read() -> None:
        _ = await FrameReader(client).get_link_degradation_series(
            _days(SERIES_IN_FLIGHT + 1), DegradationViewBy.ISP, bucket=DAY
        )
        pytest.fail("cancelled series returned a partial frame")

    async with asyncio.timeout(2):
        if caller == "asyncio":
            task = asyncio.create_task(read())
            await busy.wait()
            _ = task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
        else:
            async with anyio.create_task_group() as group:
                group.start_soon(read)
                await busy.wait()
                group.cancel_scope.cancel()
    assert started == closed == SERIES_IN_FLIGHT
