from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any, cast, final
from uuid import UUID

import polars as pl
import pytest
from pydantic import MISSING
from pyvelo.client.enums.metrics import NniMetric
from pyvelo.client.schemas.metrics import (
    GetNsdEdgeTunnelStats,
    GetNsdTunnelStats,
    NsdEdgeTunnelStatsResultItem,
    NsdTunnelStatsResultItem,
)
from pyvelo.client.schemas.monitoring import (
    GetEnterpriseNniMetricsResultItem,
    GetEnterpriseNniSeriesResultItem,
    NniIdentifier,
)
from pyvelo.core import ApiInterval
from pyvelo.frames import reader as reader_module
from pyvelo.frames.meta import INTERVAL_AS_REQUESTED, FrameMeta
from pyvelo.frames.reader import FrameReader

if TYPE_CHECKING:
    from pyvelo.client.protocol import VcoClientProtocol
    from pyvelo.client.schemas.monitoring import (
        GetEnterpriseNniMetrics,
        GetEnterpriseNniSeries,
    )
    from pyvelo.frames.frame import Frame

    from ._type_support import SegmentResolverFactory


@pytest.fixture
def interval() -> ApiInterval:
    return ApiInterval(start=datetime(2026, 1, 1, tzinfo=UTC))


START = datetime(2026, 1, 1, tzinfo=UTC)
WINDOW = ApiInterval(start=START, end=START + timedelta(hours=1))
GATEWAY = "a0000000-0000-4000-8000-000000000001"
SEGMENT = "e0000022-0022-4000-8000-000000000022"
STRANGER = "e0000022-0022-4000-8000-0000000000ff"
IDENTITY = [
    "enterprise_id",
    "gateway_logical_id",
    "segment_id",
    "segment_name",
    "segment_logical_id",
]
MEASURES = [
    "bytes_rx",
    "bytes_tx",
    "packets_rx",
    "packets_tx",
    "errors_rx",
    "errors_tx",
    "drops_rx",
    "drops_tx",
]
COUNTS = {
    "bytesRx": 1,
    "bytesTx": 2,
    "packetsRx": 3,
    "packetsTx": 4,
    "errorsRx": 5,
    "errorsTx": 6,
    "dropsRx": 7,
    "dropsTx": 8,
}


def _pair(segment: str = SEGMENT, /, **extra: object) -> dict[str, object]:
    return {"gatewayLogicalId": GATEWAY, "segmentLogicalId": segment, **extra}


def _series(metric: str, data: list[int | None]) -> dict[str, object]:
    return {
        "metric": metric,
        "startTime": 1767225600000,
        "tickInterval": 300000,
        "data": data,
        "total": 0,
        "min": 0,
        "max": 0,
    }


@final
class NniFramesTestClient:
    def __init__(self, items: list[dict[str, Any]] | None = None) -> None:
        self.items = items or []
        self.captured_requests: list[
            GetEnterpriseNniMetrics | GetEnterpriseNniSeries
        ] = []

    @property
    def protocol(self) -> VcoClientProtocol:
        return cast("VcoClientProtocol", cast("object", self))

    def reader(self, enterprise_id: int | None = 7) -> FrameReader:
        return FrameReader(self.protocol, enterprise_id=enterprise_id)

    async def get_enterprise_nni_metrics(
        self, request: GetEnterpriseNniMetrics
    ) -> list[GetEnterpriseNniMetricsResultItem]:
        self.captured_requests.append(request)
        return [GetEnterpriseNniMetricsResultItem.model_validate(i) for i in self.items]

    async def get_enterprise_nni_series(
        self, request: GetEnterpriseNniSeries
    ) -> list[GetEnterpriseNniSeriesResultItem]:
        self.captured_requests.append(request)
        return [GetEnterpriseNniSeriesResultItem.model_validate(i) for i in self.items]


@pytest.fixture(autouse=True)
def segment_loads(
    monkeypatch: pytest.MonkeyPatch, make_segment_resolver: SegmentResolverFactory
) -> list[int | None]:
    loads: list[int | None] = []

    async def load(_client: object, enterprise_id: int | None) -> object:
        loads.append(enterprise_id)
        return await make_segment_resolver(
            [{"name": "Global Segment", "segment_id": 0, "segment_logical_id": SEGMENT}]
        )

    monkeypatch.setattr(reader_module, "load_segments", load)
    return loads


def _meta(frame: Frame) -> FrameMeta:
    assert frame.meta is not None
    return FrameMeta.model_validate(frame.meta.model_dump())


async def _totals(
    items: list[dict[str, Any]], metrics: list[NniMetric] | None = None
) -> Frame:
    return (
        await NniFramesTestClient(items)
        .reader()
        .get_nni_metrics(WINDOW, metrics=metrics)
    )


async def _series_frame(
    items: list[dict[str, Any]], metrics: list[NniMetric] | None = None
) -> Frame:
    return (
        await NniFramesTestClient(items)
        .reader()
        .get_nni_series(WINDOW, metrics=metrics)
    )


@pytest.mark.parametrize(
    ("metrics", "measures"),
    [
        (None, MEASURES),
        ([NniMetric.DROPS_TX, NniMetric.BYTES_RX], ["drops_tx", "bytes_rx"]),
    ],
)
async def test_totals_full_and_empty_share_columns_and_dtypes(
    metrics: list[NniMetric] | None, measures: list[str]
) -> None:
    full = await _totals([_pair(vniId=0, **COUNTS)], metrics)
    empty = await _totals([], metrics)

    assert full.columns == [*IDENTITY, "vni_id", *measures]
    assert full.to_polars().schema == empty.to_polars().schema
    assert len(empty) == 0


async def test_totals_meta() -> None:
    meta = _meta(await _totals([_pair(vniId=0, **COUNTS)]))

    assert (meta.kind, meta.entity, meta.enterprise_id) == ("totals", "nni", 7)
    assert meta.grain == [
        "enterprise_id",
        "gateway_logical_id",
        "segment_logical_id",
        "vni_id",
    ]
    assert meta.vantage is not None
    assert (meta.vantage.entity, meta.vantage.column) == (
        "gateway",
        "gateway_logical_id",
    )
    assert (meta.interval_start, meta.interval_end) == (WINDOW.start, WINDOW.end)
    assert meta.warnings == [INTERVAL_AS_REQUESTED]
    assert meta.source.method == "get_nni_metrics"


async def test_measures_are_directed_counts_summed_over_the_interval() -> None:
    meta = _meta(await _totals([]))

    found = {
        c.name: (c.metric, c.unit, c.facets.direction)
        for c in meta.columns
        if c.role == "measure"
    }
    assert found == {
        "bytes_rx": ("bytes", "bytes", "rx"),
        "bytes_tx": ("bytes", "bytes", "tx"),
        "packets_rx": ("packets", "packets", "rx"),
        "packets_tx": ("packets", "packets", "tx"),
        "errors_rx": ("errors", "count", "rx"),
        "errors_tx": ("errors", "count", "tx"),
        "drops_rx": ("dropped", "packets", "rx"),
        "drops_tx": ("dropped", "packets", "tx"),
    }
    assert all(
        (c.stat, c.agg) == ("sum", "sum") for c in meta.columns if c.role == "measure"
    )
    display = meta.column("drops_rx").display
    assert display is not None
    assert display.name == "Dropped packets · received"
    assert meta.column("vni_id").role == "dimension"


async def test_totals_row_names_its_segment_and_leaves_absent_counts_null() -> None:
    frame = await _totals([_pair(vniId=0, bytesRx=10)])

    assert list(frame) == [
        {
            "enterprise_id": 7,
            "gateway_logical_id": GATEWAY,
            "segment_id": 0,
            "segment_name": "Global Segment",
            "segment_logical_id": SEGMENT,
            "vni_id": 0,
            "bytes_rx": 10,
        }
        | dict.fromkeys(MEASURES[1:])
    ]


async def test_two_vnis_of_one_pair_are_two_rows() -> None:
    frame = await _totals([_pair(vniId=0, bytesRx=1), _pair(vniId=5, bytesRx=2)])

    df = frame.to_polars()
    assert df["vni_id"].to_list() == [0, 5]
    assert df["bytes_rx"].to_list() == [1, 2]
    assert not df.select(_meta(frame).grain).is_duplicated().any()


async def test_unknown_segment_keeps_its_logical_id_and_warns_once() -> None:
    frame = await _totals(
        [_pair(STRANGER, vniId=0, bytesRx=1), _pair(STRANGER, vniId=1, bytesRx=2)]
    )

    rows = list(frame)
    assert [(r["segment_id"], r["segment_name"]) for r in rows] == [(None, None)] * 2
    assert [r["segment_logical_id"] for r in rows] == [STRANGER] * 2
    assert _meta(frame).warnings == [
        INTERVAL_AS_REQUESTED,
        f"segment {STRANGER} not found",
    ]


async def test_segments_load_only_for_rows(segment_loads: list[int | None]) -> None:
    _ = await _totals([])
    _ = await _series_frame([])
    assert segment_loads == []

    _ = await _totals([_pair(vniId=0)])
    assert segment_loads == [7]


@pytest.mark.parametrize(
    ("metrics", "measures"),
    [(None, MEASURES), ([NniMetric.PACKETS_TX], ["packets_tx"])],
)
async def test_series_full_and_empty_share_columns_and_dtypes(
    metrics: list[NniMetric] | None, measures: list[str]
) -> None:
    full = await _series_frame(
        [_pair(series=[_series("packetsTx", [1]), _series("bytesRx", [2])])], metrics
    )
    empty = await _series_frame([], metrics)

    assert full.columns == [*IDENTITY, "ts", *measures]
    assert full.to_polars().schema == empty.to_polars().schema
    assert full.to_polars().schema["ts"] == pl.Datetime("us", "UTC")
    assert len(empty) == 0


async def test_series_meta_span_and_bucket_come_from_the_grids() -> None:
    frame = await _series_frame(
        [_pair(vniId=3, series=[_series("bytesRx", [1, 2, 3])])]
    )

    meta = _meta(frame)
    assert (meta.kind, meta.entity, meta.enterprise_id) == ("series", "nni", 7)
    assert meta.grain == [
        "enterprise_id",
        "gateway_logical_id",
        "segment_logical_id",
        "ts",
    ]
    assert meta.vantage is not None
    assert (meta.vantage.entity, meta.vantage.column) == (
        "gateway",
        "gateway_logical_id",
    )
    assert meta.bucket_s == 300
    assert (meta.interval_start, meta.interval_end) == (
        START,
        START + timedelta(minutes=15),
    )
    assert meta.warnings == []
    assert "vni_id" not in frame.columns


async def test_series_empty_read_spans_the_interval_as_asked() -> None:
    meta = _meta(await _series_frame([]))

    assert (meta.interval_start, meta.interval_end) == (WINDOW.start, WINDOW.end)
    assert INTERVAL_AS_REQUESTED in meta.warnings


async def test_series_rows_merge_metrics_by_sample_time() -> None:
    frame = await _series_frame(
        [_pair(series=[_series("bytesRx", [5, None]), _series("dropsTx", [1, 2])])],
        [NniMetric.BYTES_RX, NniMetric.DROPS_TX],
    )

    cells = {
        "enterprise_id": 7,
        "gateway_logical_id": GATEWAY,
        "segment_id": 0,
        "segment_name": "Global Segment",
        "segment_logical_id": SEGMENT,
    }
    assert list(frame) == [
        cells | {"ts": START, "bytes_rx": 5, "drops_tx": 1},
        cells | {"ts": START + timedelta(minutes=5), "bytes_rx": None, "drops_tx": 2},
    ]


async def test_named_pair_without_data_has_no_rows_and_null_data_has_null_rows() -> (
    None
):
    frame = await _series_frame(
        [
            _pair(series=[_series("bytesRx", []) | {"startTime": 1767225660000}]),
            _pair(STRANGER, series=[_series("bytesRx", [None, None])]),
        ],
        [NniMetric.BYTES_RX],
    )

    rows = list(frame)
    meta = _meta(frame)
    assert [r["segment_logical_id"] for r in rows] == [STRANGER] * 2
    assert [r["bytes_rx"] for r in rows] == [None, None]
    assert meta.bucket_s == 300
    assert (meta.interval_start, meta.interval_end) == (
        START,
        START + timedelta(minutes=10),
    )


async def test_named_pairs_all_without_data_span_the_interval_as_asked() -> None:
    frame = await _series_frame(
        [_pair(series=[_series("bytesRx", [])])], [NniMetric.BYTES_RX]
    )

    meta = _meta(frame)
    assert list(frame) == []
    assert (meta.interval_start, meta.interval_end) == (WINDOW.start, WINDOW.end)
    assert INTERVAL_AS_REQUESTED in meta.warnings


@pytest.mark.parametrize(("enterprise_id", "sent"), [(42, 42), (None, MISSING)])
async def test_requests_carry_the_reader_enterprise(
    enterprise_id: int | None, sent: object
) -> None:
    client = NniFramesTestClient()

    _ = await client.reader(enterprise_id).get_nni_metrics(WINDOW)
    _ = await client.reader(enterprise_id).get_nni_series(WINDOW)

    assert [r.enterprise_id for r in client.captured_requests] == [sent, sent]


async def test_metrics_request_sends_the_metrics_asked() -> None:
    client = NniFramesTestClient()

    _ = await client.reader().get_nni_metrics(WINDOW)
    _ = await client.reader().get_nni_metrics(WINDOW, metrics=[NniMetric.BYTES_RX])

    assert [r.metrics for r in client.captured_requests] == [
        MISSING,
        [NniMetric.BYTES_RX],
    ]


async def test_series_request_names_pairs_sort_and_limit() -> None:
    client = NniFramesTestClient()
    nni = NniIdentifier(gateway_logical_id=GATEWAY, segment_logical_id=SEGMENT)

    frame = await client.reader().get_nni_series(
        WINDOW, sort=NniMetric.BYTES_TX, limit=3, nnis=[nni]
    )

    payload = client.captured_requests[0].model_dump(
        mode="json", by_alias=True, exclude_unset=True
    )
    pair = {"gatewayLogicalId": GATEWAY, "segmentLogicalId": SEGMENT}
    assert payload["nnis"] == [pair]
    assert (payload["sort"], payload["limit"]) == ("bytesTx", 3)
    assert _meta(frame).source.params["nnis"] == [pair]


@final
class NsdTunnelTestClient:
    def __init__(self, inventory: list[dict[str, object]]) -> None:
        self.inventory = inventory
        self.requests: list[GetNsdTunnelStats | GetNsdEdgeTunnelStats] = []

    def reader(self, enterprise_id: int | None = 42) -> FrameReader:
        return FrameReader(
            cast("VcoClientProtocol", cast("object", self)), enterprise_id=enterprise_id
        )

    async def get_nsd_tunnel_stats(
        self, request: GetNsdTunnelStats
    ) -> list[NsdTunnelStatsResultItem]:
        self.requests.append(request)
        return [
            NsdTunnelStatsResultItem.model_validate(
                {"dataCenterPublicIp": item["ip"], "series": item["series"]}
            )
            for item in self.inventory
        ]

    async def get_nsd_edge_tunnel_stats(
        self, request: GetNsdEdgeTunnelStats
    ) -> list[NsdEdgeTunnelStatsResultItem]:
        self.requests.append(request)
        return [
            NsdEdgeTunnelStatsResultItem.model_validate(
                {"nvsPublicIp": item["ip"], "series": item["series"]}
            )
            for item in self.inventory
        ]


_NSD_ID = UUID("00000000-0000-0000-0000-000000000001")


@pytest.mark.anyio
@pytest.mark.parametrize("edge_id", [None, 7])
@pytest.mark.parametrize("enterprise_id", [None, 42])
async def test_nsd_tunnel_requests_keep_enterprise_scope(
    edge_id: int | None, enterprise_id: int | None, interval: ApiInterval
) -> None:
    client = NsdTunnelTestClient([])

    frame = await client.reader(enterprise_id).get_nsd_tunnel_metrics(
        _NSD_ID, interval, edge_id=edge_id
    )

    assert len(client.requests) == 1
    request = client.requests[0]
    assert isinstance(
        request, GetNsdTunnelStats if edge_id is None else GetNsdEdgeTunnelStats
    )
    payload = request.model_dump(by_alias=True, exclude_unset=True)
    if enterprise_id is None:
        assert "enterpriseId" not in payload
    else:
        assert payload["enterpriseId"] == enterprise_id
    assert frame.columns == ["timestamp", "tunnel"]
    assert frame.rows == []


@pytest.mark.anyio
@pytest.mark.parametrize("edge_id", [None, 7])
async def test_nsd_tunnel_frame_unions_metrics_across_tunnels(
    edge_id: int | None, interval: ApiInterval
) -> None:
    client = NsdTunnelTestClient(
        [
            {
                "ip": "192.0.2.1",
                "series": [
                    {
                        "metric": "bytesRx",
                        "startTime": 1767225600000,
                        "tickInterval": 1000,
                        "data": [11, 12],
                    }
                ],
            },
            {
                "ip": "192.0.2.2",
                "series": [
                    {
                        "metric": "bytesTx",
                        "startTime": 1767225601000,
                        "tickInterval": 1000,
                        "data": [21],
                    }
                ],
            },
            {"ip": "192.0.2.3", "series": []},
        ]
    )

    frame = await client.reader().get_nsd_tunnel_metrics(
        _NSD_ID, interval, edge_id=edge_id
    )

    start = datetime(2026, 1, 1, tzinfo=UTC)
    later = start + timedelta(seconds=1)
    assert frame.columns == ["timestamp", "tunnel", "bytes_rx", "bytes_tx"]
    assert list(frame) == [
        {"timestamp": start, "tunnel": "192.0.2.1", "bytes_rx": 11, "bytes_tx": None},
        {"timestamp": later, "tunnel": "192.0.2.1", "bytes_rx": 12, "bytes_tx": None},
        {"timestamp": later, "tunnel": "192.0.2.2", "bytes_rx": None, "bytes_tx": 21},
    ]
