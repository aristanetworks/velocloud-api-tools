from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, cast

import polars as pl
import pytest
from pyvelo.client.schemas.metrics import EdgeAppSeriesItem, EdgeSegmentMetricsItem
from pyvelo.core import ApiInterval
from pyvelo.core.filters import F
from pyvelo.frames import _time as time_module
from pyvelo.frames._flow import (
    FlowContext,
    edge_flow_series_frame,
    edge_flow_totals_frame,
    measure_columns,
)
from pyvelo.frames._names import Names
from pyvelo.frames._time import (
    INTERVAL_ALIGNED,
    INTERVAL_ALIGNED_DAYS,
    INTERVAL_ALIGNED_HOURS,
    IRREGULAR,
    align_interval,
)
from pyvelo.frames.enums import FlowGroupBy, FlowMetric
from pyvelo.frames.frame import Frame
from pyvelo.frames.meta import FrameMeta, Source, Vantage
from pyvelo.frames.reader import FrameReader
from pyvelo.testing import MockVcoClientFactory

from ._replay import Replay, recording, recording_document, recording_names

FOLDER = "flows_events"
APPS = "configuration/getApplications"
SEGMENTS = "enterprise/getEnterpriseNetworkSegments"
EDGES = "enterprise/getEnterpriseEdges"
GROUPS = {
    "App": FlowGroupBy.APP,
    "Device": FlowGroupBy.SOURCE,
    "Category": FlowGroupBy.CATEGORY,
    "Segment": FlowGroupBy.SEGMENT,
    "AppLink": FlowGroupBy.APP_LINK,
}
DESTS = {
    "destIp": FlowGroupBy.DEST_IP,
    "destFQDN": FlowGroupBy.DEST_FQDN,
    "destDomain": FlowGroupBy.DEST_DOMAIN,
}
EDGE_FLOW_RECORDINGS = [
    name
    for name in recording_names(FOLDER)
    if name.startswith(("e1_m_", "e2_m_", "e3_m_", "e1_s_", "e2_s_"))
    and name != "e1_s_app_resolve"
]


@pytest.fixture(autouse=True)
def _recorded_clock(monkeypatch: pytest.MonkeyPatch) -> None:
    now = datetime(2026, 12, 10, 6, 7, 13, tzinfo=UTC)
    monkeypatch.setattr(time_module, "utc_now", lambda: now)


def _doc(name: str) -> dict[str, Any]:
    return recording_document(name, FOLDER)


def _items(name: str) -> list[dict[str, Any]]:
    return cast("list[dict[str, Any]]", cast("object", recording(name, FOLDER)))


def _interval(name: str) -> ApiInterval:
    raw = _doc(name)["params"]["interval"]
    return ApiInterval(
        start=datetime.fromtimestamp(raw["start"] / 1000, tz=UTC),
        end=datetime.fromtimestamp(raw["end"] / 1000, tz=UTC),
    )


def _edge(name: str) -> int:
    params = _doc(name)["params"]
    return params.get("edgeId", params.get("id"))


def _group(name: str) -> FlowGroupBy:
    doc = _doc(name)
    method: str = doc["method"].removeprefix("metrics/getEdge")
    kind = method.removesuffix("Metrics").removesuffix("Series")
    if kind == "Dest":
        return DESTS[doc["params"]["attribute"]]
    return GROUPS[kind]


def _series(name: str) -> bool:
    return _doc(name)["method"].endswith("Series")


async def _frame(
    mock_vco_client: MockVcoClientFactory,
    name: str,
    *,
    interval: ApiInterval | None = None,
    **kwargs: Any,
) -> tuple[Frame, Replay]:
    replay = Replay(
        {_doc(name)["method"]: name, APPS: "applications", SEGMENTS: "segments"}
        | {EDGES: "edges"},
        folder=FOLDER,
    )
    reader = FrameReader(await mock_vco_client(replay.handler), enterprise_id=1)
    method = (
        reader.get_edge_flow_series if _series(name) else reader.get_edge_flow_metrics
    )
    frame = await method(
        _edge(name), interval or _interval(name), _group(name), **kwargs
    )
    return frame, replay


def _meta(frame: Frame) -> FrameMeta:
    assert frame.meta is not None
    return frame.meta


def _sent(replay: Replay, method: str) -> dict[str, Any]:
    return next(r["params"] for r in replay.requests if r["method"] == method)


async def test_app_totals_columns_and_names(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    frame, _ = await _frame(mock_vco_client, "e1_m_app")
    df = frame.to_polars()
    assert df["app_id"].to_list() == [4094, 4095]
    assert df["app_name"].to_list() == ["SD-WAN Control", "SD-WAN Management"]
    assert set(df["app_category"].to_list()) == {"SD-WAN"}
    assert "name" not in frame.columns
    meta = _meta(frame)
    assert meta.grain == ["enterprise_id", "edge_id", "app_id"]
    assert meta.kind == "totals"
    assert meta.entity == "app"
    assert meta.vantage == Vantage(entity="edge", id=101)
    assert df["edge_id"].to_list() == [101, 101]
    assert df["enterprise_id"].to_list() == [1, 1]
    assert meta.warnings == ["interval as requested"]
    assert meta.interval_start == _interval("e1_m_app").start
    assert meta.column("bytes_rx").facets.direction == "rx"
    assert meta.column("bytes_rx").metric == "bytes"
    assert meta.column("flow_count").unit == "count"


async def test_other_goes_to_meta(mock_vco_client: MockVcoClientFactory) -> None:
    frame, _ = await _frame(mock_vco_client, "e1_m_app_limit1")
    other = _items("e1_m_app_limit1")[-1]
    assert len(frame) == 1
    others = _meta(frame).others
    assert others is not None
    assert others["count"] == other["count"]
    assert others["bytes_rx"] == other["metrics"]["bytesRx"]


async def test_device_totals_keep_ip_or_mac(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    by_ip, _ = await _frame(mock_vco_client, "e1_m_device")
    by_mac, _ = await _frame(mock_vco_client, "e2_m_device")
    ip, mac = by_ip.to_polars(), by_mac.to_polars()
    assert ip["source_ip"].null_count() == 0
    assert ip["source_mac"].null_count() == len(ip)
    assert mac["source_mac"].null_count() == 0
    assert mac["source_ip"].null_count() == len(mac)
    info = _items("e1_m_device")[0]["info"]
    assert ip["host_name"][0] == info["hostName"]
    assert ip["segment_id"][0] == info["segmentId"]
    assert {"os_name", "device_type", "device_model"} <= set(by_ip.columns)
    meta = _meta(by_ip)
    assert meta.grain == ["enterprise_id", "edge_id", "source_ip", "source_mac"]
    assert meta.entity == "source_ip"


@pytest.mark.parametrize(
    ("name", "column"),
    [
        ("e1_m_dest_destIp", "dest_ip"),
        ("e1_m_dest_destFQDN", "dest_fqdn"),
        ("e1_m_dest_destDomain", "dest_domain"),
    ],
)
async def test_dest_totals_by_attribute(
    mock_vco_client: MockVcoClientFactory, name: str, column: str
) -> None:
    frame, _ = await _frame(mock_vco_client, name)
    dest_columns = [c for c in frame.columns if c.startswith("dest_")]
    assert dest_columns == [column]
    raw = _items(name)
    key = _doc(name)["params"]["attribute"]
    assert frame.to_polars()[column].to_list() == [item[key] for item in raw]
    assert _meta(frame).entity == column


async def test_app_link_rows_are_links(mock_vco_client: MockVcoClientFactory) -> None:
    frame, _ = await _frame(mock_vco_client, "e1_m_applink_app")
    df = frame.to_polars()
    assert df["link_id"].to_list() == [501]
    assert df["link_name"].to_list() == ["link-h"]
    assert df["edge_name"].to_list() == ["edge-5"]
    assert df.schema["service_groups"] == pl.List(pl.Utf8)
    assert df["service_groups"].to_list() == [["PUBLIC_WIRED"]]
    meta = _meta(frame)
    assert meta.grain == ["enterprise_id", "edge_id", "link_id"]
    assert meta.entity == "link"
    assert "app_id" not in frame.columns
    unfiltered, replay = await _frame(mock_vco_client, "e1_m_applink")
    assert unfiltered.to_polars()["link_name"].to_list() == ["link-h"]
    assert _sent(replay, "metrics/getEdgeAppLinkMetrics").get("filters") is None


async def test_app_link_filter_is_sent_as_values_and_reported(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    frame, replay = await _frame(
        mock_vco_client, "e1_m_applink_app", filters=F.app_id == 4094
    )
    assert _sent(replay, "metrics/getEdgeAppLinkMetrics")["filters"] == [
        {"field": "application", "op": "is", "values": [4094]}
    ]
    applied = _meta(frame).filters
    assert applied is not None
    assert applied.sent == [F.app_id == 4094]
    assert applied.sort_sent == []


async def test_segment_totals_empty_have_full_schema(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    empty, _ = await _frame(mock_vco_client, "e1_m_segment")
    assert len(empty) == 0
    item = EdgeSegmentMetricsItem.model_validate(
        {"name": 0, "segment": 0, "bytesRx": 1, "bytesTx": 2, "flowCount": 3}
    )
    ctx = FlowContext(
        enterprise_id=1,
        edge_id=101,
        interval=align_interval(_interval("e1_m_segment")),
        source=Source(method="get_edge_flow_metrics", params={}),
        vantage=Vantage(entity="edge", id=101),
    )
    full = edge_flow_totals_frame(
        [item],
        FlowGroupBy.SEGMENT,
        None,
        ctx=ctx,
        names=Names(ids=None, apps=None, segments=None),
    )
    assert len(full) == 1
    assert empty.to_arrow().schema.equals(full.to_arrow().schema, check_metadata=False)
    assert _meta(empty).entity == "segment"
    assert _meta(empty).grain == ["enterprise_id", "edge_id", "segment_id"]


async def test_series_ts_and_bucket(mock_vco_client: MockVcoClientFactory) -> None:
    frame, replay = await _frame(mock_vco_client, "e1_s_app_1d")
    assert _sent(replay, "metrics/getEdgeAppSeries")["maxSamples"] == 288
    df = frame.to_polars()
    assert df.schema["ts"] == pl.Datetime("us", "UTC")
    start = _interval("e1_s_app_1d").start
    first = df.filter(pl.col("app_id") == 4094)["ts"].to_list()
    assert first[0] == start
    assert first[1] - first[0] == timedelta(seconds=300)
    assert len(first) == 288
    meta = _meta(frame)
    assert meta.kind == "series"
    assert meta.bucket_s == 300
    assert meta.grain == ["enterprise_id", "edge_id", "app_id", "ts"]
    assert meta.interval_start == start
    assert meta.interval_end == start + timedelta(days=1)
    assert not df.select(meta.grain).is_duplicated().any()
    assert meta.warnings == []
    raw = _items("e1_s_app_1d")[0]["series"]
    bytes_rx = next(s for s in raw if s["metric"] == "bytesRx")["data"]
    assert first == sorted(first)
    assert df.filter(pl.col("app_id") == 4094)["bytes_rx"].to_list() == bytes_rx


async def test_series_max_samples_is_a_cap(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    _, replay = await _frame(mock_vco_client, "e1_s_app_1d", max_samples=100)
    assert _sent(replay, "metrics/getEdgeAppSeries")["maxSamples"] == 96


async def test_series_unaligned_interval_is_aligned(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    frame, replay = await _frame(mock_vco_client, "e1_s_app_odd")
    aligned = align_interval(_interval("e1_s_app_odd"))
    assert aligned.changed
    sent = _sent(replay, "metrics/getEdgeAppSeries")["interval"]
    assert sent == {"start": "2026-12-09T06:05:00Z", "end": "2026-12-10T06:00:00Z"}
    assert aligned.start == datetime(2026, 12, 9, 6, 5, tzinfo=UTC)
    assert _meta(frame).warnings.count(INTERVAL_ALIGNED) == 1


async def test_series_of_hours_is_aligned_to_hours(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    start = datetime(2026, 12, 9, 6, 10, tzinfo=UTC)
    interval = ApiInterval(start=start, end=start + timedelta(days=1))
    frame, replay = await _frame(
        mock_vco_client, "e1_s_app_1d", interval=interval, max_samples=25
    )
    sent = _sent(replay, "metrics/getEdgeAppSeries")
    assert sent["interval"] == {
        "start": "2026-12-09T06:00:00Z",
        "end": "2026-12-10T07:00:00Z",
    }
    assert sent["maxSamples"] == 25
    warnings = _meta(frame).warnings
    assert warnings.count(INTERVAL_ALIGNED_HOURS) == 1
    assert INTERVAL_ALIGNED not in warnings


async def test_series_of_old_data_is_aligned_to_days(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    start = datetime(2026, 8, 1, 6, 10, tzinfo=UTC)
    interval = ApiInterval(start=start, end=start + timedelta(days=7))
    frame, replay = await _frame(
        mock_vco_client, "e1_s_app_1d", interval=interval, max_samples=8
    )
    sent = _sent(replay, "metrics/getEdgeAppSeries")
    assert sent["interval"] == {
        "start": "2026-08-01T00:00:00Z",
        "end": "2026-08-09T00:00:00Z",
    }
    assert sent["maxSamples"] == 8
    assert _meta(frame).warnings.count(INTERVAL_ALIGNED_DAYS) == 1


async def test_app_link_series_sends_whole_hour_samples(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    start = datetime(2026, 11, 20, 6, 10, tzinfo=UTC)
    interval = ApiInterval(start=start, end=start + timedelta(days=20))
    frame, replay = await _frame(mock_vco_client, "e1_s_applink_1d", interval=interval)
    sent = _sent(replay, "metrics/getEdgeAppLinkSeries")
    assert sent["interval"] == {
        "start": "2026-11-20T06:00:00Z",
        "end": "2026-12-10T07:00:00Z",
    }
    assert sent["maxSamples"] == 481
    assert INTERVAL_ALIGNED_HOURS in _meta(frame).warnings


async def test_series_group_without_its_last_sample_is_padded(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    full, _ = await _frame(mock_vco_client, "e1_s_app_1d")
    items = _items("e1_s_app_1d")
    for series in items[0]["series"]:
        series["data"] = series["data"][:-1]
    ctx = FlowContext(
        enterprise_id=1,
        edge_id=101,
        interval=align_interval(_interval("e1_s_app_1d")),
        source=Source(method="get_edge_flow_series", params={}),
        vantage=Vantage(entity="edge", id=101),
    )
    short = edge_flow_series_frame(
        [EdgeAppSeriesItem.model_validate(item) for item in items],
        FlowGroupBy.APP,
        None,
        ctx=ctx,
        names=Names(ids=None, apps=None, segments=None),
        expected_steps=1,
    )
    assert len(short) == len(full)
    assert _meta(short).bucket_s == 300
    assert IRREGULAR not in _meta(short).warnings
    first = short.to_polars().filter(pl.col("app_id") == items[0]["name"])
    assert first["bytes_rx"].to_list()[-1] is None


async def test_series_open_week_widens_start(
    mock_vco_client: MockVcoClientFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    now = datetime(2026, 12, 10, 6, 7, 13, tzinfo=UTC)
    monkeypatch.setattr(time_module, "utc_now", lambda: now)
    frame, replay = await _frame(
        mock_vco_client, "e1_s_app", interval=ApiInterval(start=now - timedelta(days=7))
    )
    sent = _sent(replay, "metrics/getEdgeAppSeries")
    assert sent["maxSamples"] == 1009
    assert sent["interval"] == {
        "start": "2026-12-03T06:00:00Z",
        "end": "2026-12-10T06:10:00Z",
    }
    assert INTERVAL_ALIGNED in _meta(frame).warnings


async def test_series_irregular_tick(mock_vco_client: MockVcoClientFactory) -> None:
    frame, replay = await _frame(mock_vco_client, "e1_s_app")
    assert _sent(replay, "metrics/getEdgeAppSeries")["maxSamples"] == 1008
    meta = _meta(frame)
    assert meta.bucket_s is None
    assert IRREGULAR in meta.warnings
    ts = frame.to_polars().filter(pl.col("app_id") == 4094)["ts"].to_list()
    assert ts[1] - ts[0] == timedelta(milliseconds=590625)
    assert meta.interval_end == ts[0] + timedelta(milliseconds=590625 * 1024)


async def test_segment_series_bug_row_is_skipped(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    frame, _ = await _frame(mock_vco_client, "e1_s_segment_ms10", max_samples=10)
    assert len(frame) == 0
    assert _meta(frame).kind == "series"


async def test_device_series_split_ip_and_mac(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    by_ip, _ = await _frame(mock_vco_client, "e1_s_device_1d")
    by_mac, _ = await _frame(mock_vco_client, "e2_s_device")
    assert by_ip.to_polars()["source_mac"].null_count() == len(by_ip)
    assert by_mac.to_polars()["source_ip"].null_count() == len(by_mac)
    assert "host_name" not in by_ip.columns


@pytest.mark.parametrize("name", EDGE_FLOW_RECORDINGS)
async def test_every_edge_flow_frame_is_described(
    mock_vco_client: MockVcoClientFactory, name: str, tmp_path: Path
) -> None:
    kwargs: dict[str, Any] = {}
    params = _doc(name)["params"]
    if "maxSamples" in params:
        kwargs["max_samples"] = params["maxSamples"]
    frame, _ = await _frame(mock_vco_client, name, **kwargs)
    meta = _meta(frame)
    assert [c.name for c in meta.columns] == frame.columns
    assert frame.columns[:2] == ["enterprise_id", "edge_id"]
    assert not frame.to_polars().select(meta.grain).is_duplicated().any()
    assert meta.vantage == Vantage(entity="edge", id=_edge(name))
    path = tmp_path / "frame.parquet"
    frame.write_parquet(path)
    back = Frame.read_parquet(path)
    assert back.to_polars().equals(frame.to_polars())
    assert back.meta == frame.meta


def test_repeated_metric_declares_one_column() -> None:
    columns = measure_columns(
        [FlowMetric.BYTES_RX, FlowMetric.FLOW_COUNT, FlowMetric.BYTES_RX]
    )
    assert [c.name for c in columns] == ["bytes_rx", "flow_count"]
