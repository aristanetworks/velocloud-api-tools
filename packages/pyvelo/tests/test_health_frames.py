from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, cast, final

import polars as pl
import pytest
from pydantic import MISSING
from pyvelo.client.enums.metrics import GatewayStatusMetric, StatusMetric
from pyvelo.client.schemas.metrics import (
    EdgeStatusMetricsResult,
    EdgeStatusSeriesResult,
    GatewayStatusMetricsResult,
    GatewayStatusSeriesResult,
)
from pyvelo.core import ApiInterval
from pyvelo.core.identity import EdgeId, EdgeIdentity
from pyvelo.frames import reader as reader_module
from pyvelo.frames._helpers import camel_to_snake
from pyvelo.frames.meta import INTERVAL_AS_REQUESTED, IRREGULAR, FrameMeta
from pyvelo.frames.reader import FrameReader

if TYPE_CHECKING:
    from pyvelo.client.protocol import VcoClientProtocol
    from pyvelo.frames.frame import Frame

START = datetime(2026, 12, 13, tzinfo=UTC)
END = datetime(2026, 12, 14, tzinfo=UTC)
INTERVAL = ApiInterval(start=START, end=END)
EDGE = EdgeIdentity(name="edge-one", id=1, logical_id=uuid.UUID(int=9))
EDGE_IDS = ["enterprise_id", "edge_id", "edge_name", "edge_logical_id"]
TOTALS = {
    "total": 12,
    "memoryPct": {"min": 66, "max": 66.9, "average": 66.4},
    "tunnelCount": {"min": 2, "max": 3, "average": 2},
    "cpuCoreTemp": {"min": 51, "max": 58, "average": 54.5},
}
POINTS = [
    {
        "startTime": "2026-12-13T16:14:36.000Z",
        "endTime": "2026-12-13T16:19:37.000Z",
        "memoryPct": 66,
        "tunnelCount": 3,
    },
    {
        "startTime": "2026-12-13T16:19:37.000Z",
        "endTime": "2026-12-13T16:24:50.000Z",
        "memoryPct": None,
        "tunnelCount": None,
    },
    {
        "startTime": "2026-12-13T16:24:50.000Z",
        "endTime": "2026-12-13T16:31:33.000Z",
        "memoryPct": 66.9,
    },
]
GATEWAY_TOTALS = {
    "total": 4,
    "connectedEdges": {"min": 10, "max": 12, "average": 11.25},
    "flowCount": {"min": 100, "max": 140, "average": 120.5},
}


def _summaries(metrics: list[str]) -> list[str]:
    return [f"{m}_{s}" for m in metrics for s in ("min", "max", "mean")]


def _snake(metrics: type[StatusMetric | GatewayStatusMetric]) -> list[str]:
    return [camel_to_snake(m.value) for m in metrics]


@final
class Ids:
    def find(self, key: object) -> object:
        if isinstance(key, EdgeId) and key.value == 1:
            return EDGE
        return None


@final
class Stub:
    def __init__(self, answer: dict[str, Any]) -> None:
        self.answer = answer
        self.requests: list[Any] = []

    async def get_edge_status_metrics(self, request: object) -> EdgeStatusMetricsResult:
        self.requests.append(request)
        return EdgeStatusMetricsResult.model_validate(self.answer)

    async def get_edge_status_series(self, request: object) -> EdgeStatusSeriesResult:
        self.requests.append(request)
        return EdgeStatusSeriesResult.model_validate(self.answer)

    async def get_gateway_status_metrics(
        self, request: object
    ) -> GatewayStatusMetricsResult:
        self.requests.append(request)
        return GatewayStatusMetricsResult.model_validate(self.answer)

    async def get_gateway_status_series(
        self, request: object
    ) -> GatewayStatusSeriesResult:
        self.requests.append(request)
        return GatewayStatusSeriesResult.model_validate(self.answer)


@pytest.fixture(autouse=True)
def ids(monkeypatch: pytest.MonkeyPatch) -> None:
    async def load_ids(_client: object, _enterprise_id: int | None) -> Ids:
        return Ids()

    monkeypatch.setattr(reader_module, "load_ids", load_ids)


def _reader(answer: dict[str, Any]) -> tuple[FrameReader, Stub]:
    stub = Stub(answer)
    client = cast("VcoClientProtocol", cast("object", stub))
    return FrameReader(client, enterprise_id=7), stub


def _meta(frame: Frame) -> FrameMeta:
    assert frame.meta is not None
    return FrameMeta.model_validate_json(frame.meta.model_dump_json())


def _same_schema(full: Frame, empty: Frame) -> None:
    assert full.columns == empty.columns
    assert full.to_polars().schema == empty.to_polars().schema


async def test_edge_totals_full_and_empty_share_columns_and_dtypes() -> None:
    full = await _reader(TOTALS)[0].get_edge_health_metrics(1, INTERVAL)
    empty = await _reader({"total": 0})[0].get_edge_health_metrics(1, INTERVAL)

    _same_schema(full, empty)
    assert full.columns == [*EDGE_IDS, "samples", *_summaries(_snake(StatusMetric))]
    rows = list(empty)
    assert len(rows) == 1
    assert rows[0]["samples"] == 0
    assert all(rows[0][c] is None for c in _summaries(_snake(StatusMetric)))


async def test_edge_totals_rows_and_identity() -> None:
    reader, stub = _reader(TOTALS)

    frame = await reader.get_edge_health_metrics(1, INTERVAL)

    assert stub.requests[-1].metrics == list(StatusMetric)
    row = next(iter(frame))
    assert row["enterprise_id"] == 7
    assert (row["edge_id"], row["edge_name"]) == (1, "edge-one")
    assert row["edge_logical_id"] == str(EDGE.logical_id)
    assert row["samples"] == 12
    assert (row["memory_pct_min"], row["memory_pct_max"]) == (66.0, 66.9)
    assert row["memory_pct_mean"] == 66.4
    assert (row["tunnel_count_min"], row["tunnel_count_max"]) == (2, 3)
    assert row["cpu_pct_mean"] is None
    schema = frame.to_polars().schema
    assert schema["memory_pct_min"] == pl.Float64
    assert schema["tunnel_count_min"] == pl.Int64
    assert schema["tunnel_count_mean"] == pl.Float64
    assert schema["cpu_core_temp_max"] == pl.Float64


async def test_edge_totals_meta() -> None:
    meta = _meta(await _reader(TOTALS)[0].get_edge_health_metrics(1, INTERVAL))

    assert (meta.kind, meta.entity) == ("totals", "edge")
    assert meta.grain == ["enterprise_id", "edge_id"]
    assert meta.enterprise_id == 7
    assert (meta.interval_start, meta.interval_end) == (START, END)
    assert INTERVAL_AS_REQUESTED in meta.warnings
    assert meta.vantage is None
    samples = meta.column("samples")
    assert (samples.unit, samples.stat, samples.agg) == ("count", "count", "sum")
    assert samples.metric == "health_samples"
    mean = meta.column("cpu_pct_mean")
    assert (mean.unit, mean.stat, mean.agg, mean.weight_by) == (
        "pct",
        "mean",
        "mean",
        "samples",
    )
    low, high = meta.column("route_count_min"), meta.column("route_count_max")
    assert (low.stat, low.agg, high.stat, high.agg) == ("min", "min", "max", "max")
    assert meta.column("handoff_queue_drops_mean").agg == "none"
    assert meta.column("cpu_core_temp_mean").unit == "celsius"
    assert meta.column("flow_count_max").metric == "open_flows"


async def test_edge_totals_display_names_tell_the_stats_apart() -> None:
    meta = _meta(await _reader(TOTALS)[0].get_edge_health_metrics(1, INTERVAL))

    names = {c.name: c.display.name for c in meta.columns if c.display}
    assert names["cpu_pct_min"] == "CPU · min"
    assert names["cpu_pct_max"] == "CPU · max"
    assert names["cpu_pct_mean"] == "CPU · mean"
    assert names["flow_count_mean"] == "Open flows · mean"
    assert names["samples"] == "Health samples"
    assert len(set(names.values())) == len(names)


async def test_edge_totals_narrowed_metrics() -> None:
    reader, stub = _reader(TOTALS)

    frame = await reader.get_edge_health_metrics(
        1, INTERVAL, metrics=[StatusMetric.CPU_PCT]
    )

    assert frame.columns == [*EDGE_IDS, "samples", *_summaries(["cpu_pct"])]
    assert stub.requests[-1].metrics == [StatusMetric.CPU_PCT]


async def test_edge_series_rows() -> None:
    frame = await _reader({"series": POINTS})[0].get_edge_health_series(1, INTERVAL)

    rows = list(frame)
    assert [r["ts"] for r in rows] == [
        datetime(2026, 12, 13, 16, 14, 36, tzinfo=UTC),
        datetime(2026, 12, 13, 16, 19, 37, tzinfo=UTC),
        datetime(2026, 12, 13, 16, 24, 50, tzinfo=UTC),
    ]
    assert [r["memory_pct"] for r in rows] == [66.0, None, 66.9]
    assert [r["tunnel_count"] for r in rows] == [3, None, None]
    assert rows[0]["edge_name"] == "edge-one"
    schema = frame.to_polars().schema
    assert schema["memory_pct"] == pl.Float64
    assert schema["tunnel_count"] == pl.Int64
    assert schema["cpu_core_temp"] == pl.Float64


async def test_edge_series_meta_spans_the_points_and_is_irregular() -> None:
    meta = _meta(
        await _reader({"series": POINTS})[0].get_edge_health_series(1, INTERVAL)
    )

    assert (meta.kind, meta.entity) == ("series", "edge")
    assert meta.grain == ["enterprise_id", "edge_id", "ts"]
    assert meta.interval_start == datetime(2026, 12, 13, 16, 14, 36, tzinfo=UTC)
    assert meta.interval_end == datetime(2026, 12, 13, 16, 31, 33, tzinfo=UTC)
    assert meta.bucket_s is None
    assert meta.warnings == [IRREGULAR]
    count, pct = meta.column("tunnel_count"), meta.column("cpu_pct")
    assert (count.unit, count.stat, count.agg) == ("count", "last", "mean")
    assert (pct.unit, pct.stat, pct.agg) == ("pct", None, "mean")
    assert meta.column("handoff_queue_drops").agg == "none"
    assert meta.column("flow_count").metric == "open_flows"


async def test_edge_series_full_and_empty_share_columns_and_dtypes() -> None:
    full = await _reader({"series": POINTS})[0].get_edge_health_series(1, INTERVAL)
    empty = await _reader({"series": []})[0].get_edge_health_series(1, INTERVAL)

    _same_schema(full, empty)
    assert full.columns == [*EDGE_IDS, "ts", *_snake(StatusMetric)]
    assert len(empty) == 0
    meta = _meta(empty)
    assert (meta.interval_start, meta.interval_end) == (START, END)
    assert meta.warnings == [INTERVAL_AS_REQUESTED, IRREGULAR]


async def test_edge_series_narrowed_metrics() -> None:
    reader, stub = _reader({"series": POINTS})

    frame = await reader.get_edge_health_series(
        1, INTERVAL, metrics=[StatusMetric.MEMORY_PCT, StatusMetric.NAT_COUNT]
    )

    assert frame.columns == [*EDGE_IDS, "ts", "memory_pct", "nat_count"]
    assert [r["nat_count"] for r in frame] == [None, None, None]
    assert stub.requests[-1].metrics == [
        StatusMetric.MEMORY_PCT,
        StatusMetric.NAT_COUNT,
    ]


async def test_gateway_totals() -> None:
    reader, stub = _reader(GATEWAY_TOTALS)
    full = await reader.get_gateway_health_metrics(5, INTERVAL)
    empty = await _reader({"total": 0})[0].get_gateway_health_metrics(5, INTERVAL)

    _same_schema(full, empty)
    assert stub.requests[-1].metrics == list(GatewayStatusMetric)
    metrics = _snake(GatewayStatusMetric)
    assert full.columns == ["gateway_id", "samples", *_summaries(metrics)]
    row = next(iter(full))
    assert (row["gateway_id"], row["samples"]) == (5, 4)
    assert (row["connected_edges_min"], row["connected_edges_mean"]) == (10, 11.25)
    assert row["flow_count_max"] == 140
    meta = _meta(full)
    assert (meta.kind, meta.entity, meta.grain) == ("totals", "gateway", ["gateway_id"])
    assert meta.enterprise_id is None
    assert next(iter(empty))["samples"] == 0


async def test_gateway_totals_narrowed_metrics() -> None:
    reader, stub = _reader(GATEWAY_TOTALS)

    frame = await reader.get_gateway_health_metrics(
        5, INTERVAL, metrics=[GatewayStatusMetric.CONNECTED_EDGES]
    )

    assert frame.columns == ["gateway_id", "samples", *_summaries(["connected_edges"])]
    assert stub.requests[-1].metrics == [GatewayStatusMetric.CONNECTED_EDGES]


async def test_gateway_series() -> None:
    points = [
        {
            "startTime": "2026-12-13T16:14:36.000Z",
            "endTime": "2026-12-13T16:19:37.000Z",
            "connectedEdges": 11,
            "cpuPct": 12,
        },
        {
            "startTime": "2026-12-13T16:19:37.000Z",
            "endTime": "2026-12-13T16:24:37.000Z",
            "connectedEdges": None,
            "cpuPct": 12.5,
        },
    ]
    reader, stub = _reader({"series": points})
    full = await reader.get_gateway_health_series(5, INTERVAL)
    empty = await _reader({"series": []})[0].get_gateway_health_series(5, INTERVAL)

    _same_schema(full, empty)
    assert stub.requests[-1].metrics == list(GatewayStatusMetric)
    assert full.columns == ["gateway_id", "ts", *_snake(GatewayStatusMetric)]
    rows = list(full)
    assert [r["connected_edges"] for r in rows] == [11, None]
    assert [r["cpu_pct"] for r in rows] == [12.0, 12.5]
    assert rows[0]["gateway_id"] == 5
    meta = _meta(full)
    assert (meta.kind, meta.entity) == ("series", "gateway")
    assert meta.grain == ["gateway_id", "ts"]
    assert meta.enterprise_id is None
    assert meta.interval_end == datetime(2026, 12, 13, 16, 24, 37, tzinfo=UTC)
    assert meta.warnings == [IRREGULAR]


async def test_gateway_series_narrowed_metrics() -> None:
    reader, stub = _reader({"series": []})

    frame = await reader.get_gateway_health_series(
        5, INTERVAL, metrics=[GatewayStatusMetric.CPU_PCT]
    )

    assert frame.columns == ["gateway_id", "ts", "cpu_pct"]
    assert stub.requests[-1].metrics == [GatewayStatusMetric.CPU_PCT]
    assert stub.requests[-1].enterprise_id is MISSING
