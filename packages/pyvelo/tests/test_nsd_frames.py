from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any, cast, final

import polars as pl
import pytest
from frame_helpers import assert_same_schema, fake_ids, meta_of
from pyvelo.client.enums.metrics import NsdTunnelStatsMetric
from pyvelo.client.schemas.metrics import (
    GetNsdEdgeTunnelStats,
    GetNsdTunnelStats,
    NsdEdgeTunnelStatsResultItem,
    NsdTunnelStatsResultItem,
)
from pyvelo.core import ApiInterval
from pyvelo.core.identity import EdgeIdentity
from pyvelo.frames.meta import INTERVAL_AS_REQUESTED
from pyvelo.frames.reader import FrameReader
from pyvelo.testing.operations import stub_group

if TYPE_CHECKING:
    from types import SimpleNamespace

    from pyvelo.client.protocol import VcoClientProtocol
    from pyvelo.frames.frame import Frame

START = datetime(2026, 1, 1, tzinfo=UTC)
LATER = START + timedelta(minutes=5)
WINDOW = ApiInterval(start=START, end=START + timedelta(hours=1))
NSD = uuid.UUID("55555555-5555-4555-8555-555555555555")
EDGE = EdgeIdentity(name="branch-1", id=1, logical_id=uuid.UUID(int=9))
EDGE_CELLS = {
    "enterprise_id": 7,
    "edge_id": 1,
    "edge_name": "branch-1",
    "edge_logical_id": str(EDGE.logical_id),
}
GATEWAY_COLUMNS = ["enterprise_id", "nsd_logical_id", "nsd_public_ip", "gateway_ip"]
EDGE_COLUMNS = [*EDGE_CELLS, "nsd_logical_id", "nsd_public_ip", "edge_ip"]
EDGE_MEASURES = [
    "packets_rx",
    "packets_tx",
    "total_packets",
    "bytes_rx",
    "bytes_tx",
    "total_bytes",
]
ALL_MEASURES = [*EDGE_MEASURES, "flow_count"]
NARROW = [NsdTunnelStatsMetric.BYTES_TX, NsdTunnelStatsMetric.TOTAL_PACKETS]
NARROW_COLUMNS = ["bytes_tx", "total_packets"]


def _series(metric: str, data: list[int | None]) -> dict[str, Any]:
    return {
        "metric": metric,
        "startTime": 1767225600000,
        "tickInterval": 300000,
        "data": data,
        "total": None,
        "min": None,
        "max": None,
    }


def _via_gateway(
    ip: str, gateway: str | None, *series: dict[str, Any]
) -> dict[str, Any]:
    item: dict[str, Any] = {"dataCenterPublicIp": ip, "series": list(series)}
    return item if gateway is None else item | {"gatewayIp": gateway}


def _via_edge(ip: str, edge_ip: str, *series: dict[str, Any]) -> dict[str, Any]:
    return {
        "nvsPublicIp": ip,
        "edgeLogicalId": str(EDGE.logical_id),
        "edgeIp": edge_ip,
        "series": list(series),
    }


@final
class Stub:
    def __init__(self, items: list[dict[str, Any]]) -> None:
        self.items = items
        self.requests: list[GetNsdTunnelStats | GetNsdEdgeTunnelStats] = []

    def reader(self, enterprise_id: int | None = 7) -> FrameReader:
        client = cast("VcoClientProtocol", cast("object", self))
        return FrameReader(client, enterprise_id=enterprise_id)

    async def get_nsd_tunnel_stats(
        self, request: GetNsdTunnelStats
    ) -> list[NsdTunnelStatsResultItem]:
        self.requests.append(request)
        return [NsdTunnelStatsResultItem.model_validate(i) for i in self.items]

    async def get_nsd_edge_tunnel_stats(
        self, request: GetNsdEdgeTunnelStats
    ) -> list[NsdEdgeTunnelStatsResultItem]:
        self.requests.append(request)
        return [NsdEdgeTunnelStatsResultItem.model_validate(i) for i in self.items]

    @property
    def metrics(self) -> SimpleNamespace:
        return stub_group(
            get_nsd_tunnel_stats=self.get_nsd_tunnel_stats,
            get_nsd_edge_tunnel_stats=self.get_nsd_edge_tunnel_stats,
        )


@pytest.fixture(autouse=True)
def ids(monkeypatch: pytest.MonkeyPatch) -> None:
    fake_ids(monkeypatch, EDGE)


async def _read(
    items: list[dict[str, Any]],
    edge_id: int | None = None,
    metrics: list[NsdTunnelStatsMetric] | None = None,
) -> Frame:
    return (
        await Stub(items)
        .reader()
        .get_nsd_tunnel_metrics(NSD, WINDOW, edge_id=edge_id, metrics=metrics)
    )


@pytest.mark.parametrize(
    ("metrics", "measures"), [(None, ALL_MEASURES), (NARROW, NARROW_COLUMNS)]
)
async def test_gateway_full_and_empty_share_columns_and_dtypes(
    metrics: list[NsdTunnelStatsMetric] | None, measures: list[str]
) -> None:
    item = _via_gateway("192.0.2.1", "198.51.100.1", _series("bytesTx", [5]))
    full = await _read([item], metrics=metrics)
    empty = await _read([], metrics=metrics)

    assert full.columns == [*GATEWAY_COLUMNS, "ts", *measures]
    assert_same_schema(full, empty)
    assert len(empty) == 0


@pytest.mark.parametrize(
    ("metrics", "measures"), [(None, EDGE_MEASURES), (NARROW, NARROW_COLUMNS)]
)
async def test_edge_full_and_empty_share_columns_and_dtypes(
    metrics: list[NsdTunnelStatsMetric] | None, measures: list[str]
) -> None:
    item = _via_edge("192.0.2.1", "198.51.100.9", _series("bytesTx", [5]))
    full = await _read([item], 1, metrics)
    empty = await _read([], 1, metrics)

    assert full.columns == [*EDGE_COLUMNS, "ts", *measures]
    assert_same_schema(full, empty)
    assert len(empty) == 0


async def test_gateway_rows_per_tunnel_and_sample() -> None:
    items = [
        _via_gateway(
            "192.0.2.1",
            "198.51.100.1",
            _series("bytesTx", [10, 20]),
            _series("totalPackets", [3, 4]),
        ),
        _via_gateway("", None, _series("bytesTx", [7])),
    ]

    frame = await _read(items, metrics=NARROW)

    tunnel = {"enterprise_id": 7, "nsd_logical_id": str(NSD)}
    assert list(frame) == [
        tunnel
        | {
            "nsd_public_ip": "192.0.2.1",
            "gateway_ip": "198.51.100.1",
            "ts": START,
            "bytes_tx": 10,
            "total_packets": 3,
        },
        tunnel
        | {
            "nsd_public_ip": "192.0.2.1",
            "gateway_ip": "198.51.100.1",
            "ts": LATER,
            "bytes_tx": 20,
            "total_packets": 4,
        },
        tunnel
        | {
            "nsd_public_ip": "",
            "gateway_ip": None,
            "ts": START,
            "bytes_tx": 7,
            "total_packets": None,
        },
    ]


async def test_gateway_meta() -> None:
    item = _via_gateway("192.0.2.1", "198.51.100.1", _series("flowCount", [2, 3]))
    meta = meta_of(await _read([item]))

    assert (meta.kind, meta.entity, meta.enterprise_id) == ("series", "nsd_tunnel", 7)
    assert meta.grain == [
        "enterprise_id",
        "nsd_logical_id",
        "nsd_public_ip",
        "gateway_ip",
        "ts",
    ]
    assert meta.vantage is not None
    assert (meta.vantage.entity, meta.vantage.column) == ("gateway", "gateway_ip")
    assert (meta.interval_start, meta.interval_end) == (
        START,
        START + timedelta(minutes=10),
    )
    assert meta.bucket_s == 300
    assert meta.warnings == []
    assert meta.source.method == "get_nsd_tunnel_metrics"
    assert meta.source.params["nsd_logical_id"] == str(NSD)
    assert meta.source.params["edge_id"] is None


async def test_edge_rows_and_meta() -> None:
    item = _via_edge("192.0.2.1", "", _series("bytesRx", [None, 8]))

    frame = await _read([item], 1, [NsdTunnelStatsMetric.BYTES_RX])

    assert list(frame) == [
        EDGE_CELLS
        | {
            "nsd_logical_id": str(NSD),
            "nsd_public_ip": "192.0.2.1",
            "edge_ip": "",
            "ts": ts,
            "bytes_rx": value,
        }
        for ts, value in ((START, None), (LATER, 8))
    ]
    meta = meta_of(frame)
    assert (meta.kind, meta.entity) == ("series", "nsd_tunnel")
    assert meta.grain == [
        "enterprise_id",
        "nsd_logical_id",
        "edge_id",
        "nsd_public_ip",
        "edge_ip",
        "ts",
    ]
    assert meta.vantage is not None
    assert (meta.vantage.entity, meta.vantage.id) == ("edge", 1)
    assert meta.source.params["edge_id"] == 1


async def test_empty_read_keeps_the_interval_asked() -> None:
    meta = meta_of(await _read([], 1))

    assert (meta.interval_start, meta.interval_end) == (WINDOW.start, WINDOW.end)
    assert INTERVAL_AS_REQUESTED in meta.warnings


async def test_measures_declare_units_and_sums() -> None:
    meta = meta_of(await _read([]))

    found = {
        c.name: (c.metric, c.unit, c.stat, c.agg, c.facets.direction)
        for c in meta.columns
        if c.role == "measure"
    }
    assert found == {
        "packets_rx": ("packets", "packets", "sum", "sum", "rx"),
        "packets_tx": ("packets", "packets", "sum", "sum", "tx"),
        "total_packets": ("total_packets", "packets", "sum", "sum", None),
        "bytes_rx": ("bytes", "bytes", "sum", "sum", "rx"),
        "bytes_tx": ("bytes", "bytes", "sum", "sum", "tx"),
        "total_bytes": ("total_bytes", "bytes", "sum", "sum", None),
        "flow_count": ("flow_count", "count", "sum", "sum", None),
    }
    schema = (await _read([])).to_polars().schema
    assert all(schema[name] == pl.Int64 for name in found)
    display = {c.name: c.display.name for c in meta.columns if c.display}
    assert display["flow_count"] == "Flows"
    assert display["bytes_rx"] == "Bytes · received"


async def test_items_sharing_a_key_are_summed_per_sample() -> None:
    items = [
        _via_gateway(
            "192.0.2.1",
            None,
            _series("bytesRx", [1, None, None]),
            _series("bytesTx", [None, None]),
        ),
        _via_gateway("192.0.2.1", "198.51.100.2", _series("bytesRx", [5])),
        _via_gateway("192.0.2.1", None, _series("bytesRx", [10, 20, None])),
    ]

    frame = await _read(
        items, metrics=[NsdTunnelStatsMetric.BYTES_RX, NsdTunnelStatsMetric.BYTES_TX]
    )

    df = frame.to_polars()
    assert df.select("gateway_ip", "ts", "bytes_rx", "bytes_tx").rows() == [
        (None, START, 11, None),
        (None, LATER, 20, None),
        (None, START + timedelta(minutes=10), None, None),
        ("198.51.100.2", START, 5, None),
    ]
    meta = meta_of(frame)
    assert not df.select(meta.grain).is_duplicated().any()
    assert meta.bucket_s == 300


async def test_requests_send_the_metric_list_and_enterprise() -> None:
    gateway, edge = Stub([]), Stub([])

    _ = await gateway.reader().get_nsd_tunnel_metrics(NSD, WINDOW)
    _ = await edge.reader(None).get_nsd_tunnel_metrics(
        NSD, WINDOW, edge_id=1, metrics=NARROW
    )

    sent = gateway.requests[0]
    assert isinstance(sent, GetNsdTunnelStats)
    payload = sent.model_dump(mode="json", by_alias=True, exclude_unset=True)
    assert payload["enterpriseId"] == 7
    assert payload["metrics"] == [m.value for m in NsdTunnelStatsMetric]
    sent = edge.requests[0]
    assert isinstance(sent, GetNsdEdgeTunnelStats)
    payload = sent.model_dump(mode="json", by_alias=True, exclude_unset=True)
    assert "enterpriseId" not in payload
    assert (payload["edgeId"], payload["metrics"]) == (1, ["bytesTx", "totalPackets"])


async def test_edge_default_metrics_leave_out_flows() -> None:
    stub = Stub([])

    _ = await stub.reader().get_nsd_tunnel_metrics(NSD, WINDOW, edge_id=1)

    payload = stub.requests[0].model_dump(mode="json", by_alias=True)
    assert "flowCount" not in payload["metrics"]
    assert len(payload["metrics"]) == len(NsdTunnelStatsMetric) - 1


async def test_flow_count_with_an_edge_is_refused_before_sending() -> None:
    stub = Stub([])

    with pytest.raises(ValueError, match="FLOW_COUNT"):
        _ = await stub.reader().get_nsd_tunnel_metrics(
            NSD, WINDOW, edge_id=1, metrics=[NsdTunnelStatsMetric.FLOW_COUNT]
        )

    assert stub.requests == []


async def test_nsd_read_for_an_unknown_edge_warns() -> None:
    item = _via_edge("192.0.2.1", "", _series("bytesRx", [1]))

    frame = await _read([item], 2, [NsdTunnelStatsMetric.BYTES_RX])

    assert "edge 2 not found" in meta_of(frame).warnings
