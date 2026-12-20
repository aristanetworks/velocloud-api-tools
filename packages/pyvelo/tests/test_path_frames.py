from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any, final

import polars as pl
import pytest
from frame_helpers import assert_same_schema, fake_ids, meta_of, stub_reader
from pyvelo.client.enums.metrics import PathSeriesViewBy, SdwanPeerPathMetric
from pyvelo.client.schemas.metrics import (
    GetEdgeSdwanPeerPathSeries,
    LinkPair,
    SdwanEdgePeerPathMetricsItem,
    SdwanEdgePeerPathSeriesItem,
)
from pyvelo.core import ApiInterval
from pyvelo.core.identity import EdgeIdentity
from pyvelo.frames._time import INTERVAL_ALIGNED
from pyvelo.frames.meta import INTERVAL_AS_REQUESTED, IRREGULAR
from pyvelo.testing.operations import stub_group

if TYPE_CHECKING:
    from types import SimpleNamespace

    from pyvelo.frames.frame import Frame
    from pyvelo.frames.reader import FrameReader

START = datetime(2026, 1, 1, tzinfo=UTC)
WINDOW = ApiInterval(start=START, end=START + timedelta(hours=1))
EDGE = EdgeIdentity(name="branch-1", id=1, logical_id=uuid.UUID(int=9))
SRC = "11111111-1111-4111-8111-111111111111"
DST = "22222222-2222-4222-8222-222222222222"
GATEWAY = "33333333-3333-4333-8333-333333333333"
PEER_EDGE = "44444444-4444-4444-8444-444444444444"
PAIR = LinkPair(src_link_logical_id=uuid.UUID(SRC))
EDGE_CELLS = {
    "enterprise_id": 7,
    "edge_id": 1,
    "edge_name": "branch-1",
    "edge_logical_id": str(EDGE.logical_id),
}
PEER_COLUMNS = [*EDGE_CELLS, "peer_logical_id", "peer_name"]
PATH_COLUMNS = [
    *PEER_COLUMNS,
    "src_link_logical_id",
    "src_link_name",
    "src_interface_name",
    "dst_link_logical_id",
    "dst_link_name",
    "dst_interface_name",
]
ALL_MEASURES = [
    "score_before_video",
    "score_before_trans",
    "score_after_voice",
    "score_after_video",
    "score_after_trans",
    "bytes_rx",
    "bytes_tx",
    "total_bytes",
    "packets_rx",
    "packets_tx",
    "total_packets",
    "encrypted_bytes_rx",
    "encrypted_bytes_tx",
    "encrypted_packets_rx",
    "encrypted_packets_tx",
    "unencrypted_bytes_rx",
    "unencrypted_bytes_tx",
    "unencrypted_packets_rx",
    "unencrypted_packets_tx",
    "bps_rx",
    "bps_tx",
    "packet_loss_rx",
    "packet_loss_tx",
    "latency_rx",
    "latency_tx",
    "jitter_rx",
    "jitter_tx",
]
NARROW = [
    SdwanPeerPathMetric.LATENCY_RX,
    SdwanPeerPathMetric.SCORE_AFTER_VOICE,
    SdwanPeerPathMetric.BYTES_TX,
]
NARROW_COLUMNS = ["latency_rx", "score_after_voice", "bytes_tx"]


def _end(
    link: str | None, device: str, name: str, interface: str | None
) -> dict[str, Any]:
    return {
        "linkLogicalId": link,
        "linkName": None if link is None else f"{interface} link",
        "deviceLogicalId": device,
        "deviceName": name,
        "interfaceName": interface,
        "networkType": None if link is None else "WIRED",
    }


SOURCE = {
    **_end(SRC, str(EDGE.logical_id), "branch-1", "GE3"),
    "shouldOmitStandby": False,
}
PEER_SOURCE = {k: v for k, v in SOURCE.items() if k != "linkLogicalId"} | {
    "linkName": None
}
TO_GATEWAY = _end(None, GATEWAY, "gw-1", None)
TO_EDGE = _end(DST, PEER_EDGE, "hub-1", "GE4")
METRICS = {
    "scoreBeforeVideo": 8.5,
    "scoreAfterVoice": 9.25,
    "bytesRx": 1000.0,
    "totalBytes": 3000.0,
    "bpsRx": 1250.5,
    "packetLossTx": 0.5,
    "latencyRx": 12.5,
}


def _path(destination: dict[str, Any], **metrics: float) -> dict[str, Any]:
    return {
        "status": "STABLE",
        "pathType": "IPv4",
        "ipPreference": "IPv4",
        "source": SOURCE,
        "destination": destination,
        "metrics": metrics,
    }


def _series(metric: str, data: list[float | None], **summary: float) -> dict[str, Any]:
    return {
        "metric": metric,
        "startTime": 1767225600000,
        "tickInterval": 300000,
        "data": data,
        **summary,
    }


@final
class Stub:
    def __init__(self, items: list[dict[str, Any]]) -> None:
        self.items = items
        self.sent: list[GetEdgeSdwanPeerPathSeries] = []

    async def get_edge_sdwan_peer_path_metrics(
        self, _request: object
    ) -> list[SdwanEdgePeerPathMetricsItem]:
        return [SdwanEdgePeerPathMetricsItem.model_validate(i) for i in self.items]

    async def get_edge_sdwan_peer_path_series(
        self, request: GetEdgeSdwanPeerPathSeries
    ) -> list[SdwanEdgePeerPathSeriesItem]:
        self.sent.append(request)
        return [SdwanEdgePeerPathSeriesItem.model_validate(i) for i in self.items]

    @property
    def metrics(self) -> SimpleNamespace:
        return stub_group(
            get_edge_sdwan_peer_path_metrics=self.get_edge_sdwan_peer_path_metrics,
            get_edge_sdwan_peer_path_series=self.get_edge_sdwan_peer_path_series,
        )


@pytest.fixture(autouse=True)
def ids(monkeypatch: pytest.MonkeyPatch) -> None:
    fake_ids(monkeypatch, EDGE)


def _reader(items: list[dict[str, Any]]) -> FrameReader:
    return stub_reader(Stub(items))


async def _totals(
    items: list[dict[str, Any]], metrics: list[SdwanPeerPathMetric] | None = None
) -> Frame:
    return await _reader(items).get_edge_path_metrics(
        1, WINDOW, uuid.UUID(GATEWAY), metrics=metrics
    )


async def _series_frame(
    items: list[dict[str, Any]],
    view_by: PathSeriesViewBy | None = None,
    metrics: list[SdwanPeerPathMetric] | None = None,
) -> Frame:
    return await _reader(items).get_edge_path_series(
        1, WINDOW, uuid.UUID(GATEWAY), [PAIR], view_by=view_by, metrics=metrics
    )


@pytest.mark.parametrize(
    ("metrics", "measures"), [(None, ALL_MEASURES), (NARROW, NARROW_COLUMNS)]
)
async def test_totals_full_and_empty_share_columns_and_dtypes(
    metrics: list[SdwanPeerPathMetric] | None, measures: list[str]
) -> None:
    full = await _totals([_path(TO_GATEWAY, **METRICS)], metrics)
    empty = await _totals([], metrics)

    assert full.columns == [
        *PATH_COLUMNS,
        "path_type",
        "ip_preference",
        "status",
        *measures,
    ]
    assert_same_schema(full, empty)
    assert len(empty) == 0


async def test_totals_meta() -> None:
    meta = meta_of(await _totals([_path(TO_GATEWAY, **METRICS)]))

    assert (meta.kind, meta.entity, meta.enterprise_id) == ("totals", "path", 7)
    assert meta.grain == [
        "enterprise_id",
        "edge_id",
        "peer_logical_id",
        "src_link_logical_id",
        "dst_link_logical_id",
    ]
    assert meta.vantage is not None
    assert (meta.vantage.entity, meta.vantage.id) == ("edge", 1)
    assert (meta.interval_start, meta.interval_end) == (WINDOW.start, WINDOW.end)
    assert meta.warnings == [INTERVAL_AS_REQUESTED]
    assert meta.source.method == "get_edge_path_metrics"
    assert meta.source.params["peer_logical_id"] == GATEWAY
    assert (meta.column("path_type").role, meta.column("status").role) == (
        "attribute",
        "measure",
    )


async def test_gateway_peer_path_row_has_null_destination_link() -> None:
    frame = await _totals([_path(TO_GATEWAY, **METRICS)], NARROW)

    assert list(frame) == [
        EDGE_CELLS
        | {
            "peer_logical_id": GATEWAY,
            "peer_name": "gw-1",
            "src_link_logical_id": SRC,
            "src_link_name": "GE3 link",
            "src_interface_name": "GE3",
            "dst_link_logical_id": None,
            "dst_link_name": None,
            "dst_interface_name": None,
            "path_type": "IPv4",
            "ip_preference": "IPv4",
            "status": "STABLE",
            "latency_rx": 12.5,
            "score_after_voice": 9.25,
            "bytes_tx": None,
        }
    ]


async def test_edge_peer_path_row_names_both_links() -> None:
    frame = await _totals([_path(TO_EDGE, **METRICS)])

    row = next(iter(frame))
    assert (row["peer_logical_id"], row["peer_name"]) == (PEER_EDGE, "hub-1")
    assert (row["dst_link_logical_id"], row["dst_link_name"]) == (DST, "GE4 link")
    assert row["dst_interface_name"] == "GE4"
    assert (row["bytes_rx"], row["total_bytes"]) == (1000, 3000)
    assert row["bps_rx"] == 1250.5
    _ = meta_of(frame)


async def test_measures_declare_units_stats_and_facets() -> None:
    meta = meta_of(await _totals([]))

    found = {
        c.name: (c.metric, c.unit, c.stat, c.agg, c.facets.direction, c.facets.stage)
        for c in meta.columns
        if c.name
        in {
            "score_before_video",
            "score_after_trans",
            "bytes_rx",
            "total_packets",
            "unencrypted_packets_tx",
            "bps_tx",
            "packet_loss_rx",
            "latency_tx",
            "jitter_rx",
            "status",
        }
    }
    assert found == {
        "score_before_video": ("video_score", "score", "mean", "none", None, "before"),
        "score_after_trans": (
            "transactional_score",
            "score",
            "mean",
            "none",
            None,
            "after",
        ),
        "bytes_rx": ("bytes", "bytes", "sum", "sum", "rx", None),
        "total_packets": ("total_packets", "packets", "sum", "sum", None, None),
        "unencrypted_packets_tx": (
            "unencrypted_packets",
            "packets",
            "sum",
            "sum",
            "tx",
            None,
        ),
        "bps_tx": ("bps", "bps", "mean", "mean", "tx", None),
        "packet_loss_rx": ("packet_loss_pct", "pct", "mean", "mean", "rx", None),
        "latency_tx": ("latency_ms", "ms", "mean", "mean", "tx", None),
        "jitter_rx": ("jitter_ms", "ms", "mean", "mean", "rx", None),
        "status": ("path_state", None, None, "none", None, None),
    }
    display = {c.name: c.display.name for c in meta.columns if c.display}
    assert display["score_after_voice"] == "Voice score · after"
    assert display["bps_rx"] == "Rate · received"
    assert display["status"] == "Path state"


@pytest.mark.parametrize(
    ("metrics", "measures"), [(None, ALL_MEASURES), (NARROW, NARROW_COLUMNS)]
)
async def test_path_series_full_and_empty_share_columns_and_dtypes(
    metrics: list[SdwanPeerPathMetric] | None, measures: list[str]
) -> None:
    item = {
        "source": SOURCE,
        "destination": TO_EDGE,
        "timeSeries": [_series("latencyRx", [1.5, None], avg=1.5)],
    }
    full = await _series_frame([item], metrics=metrics)
    empty = await _series_frame([], metrics=metrics)

    assert full.columns == [*PATH_COLUMNS, "ts", *measures]
    assert_same_schema(full, empty)
    assert len(empty) == 0


async def test_path_series_rows_take_samples_not_summaries() -> None:
    items = [
        {
            "source": SOURCE,
            "destination": destination,
            "timeSeries": [
                _series("bytesRx", [10.0, 20.0], total=99.0),
                _series("latencyRx", [1.5, None], avg=7.0),
            ],
        }
        for destination in (TO_GATEWAY, TO_EDGE)
    ]

    frame = await _series_frame(items, metrics=NARROW)

    df = frame.to_polars()
    assert df.select("dst_link_logical_id", "ts", "bytes_tx", "latency_rx").rows() == [
        (None, START, None, 1.5),
        (None, START + timedelta(minutes=5), None, None),
        (DST, START, None, 1.5),
        (DST, START + timedelta(minutes=5), None, None),
    ]
    assert df.schema["latency_rx"] == pl.Float64
    meta = meta_of(frame)
    assert (meta.kind, meta.entity, meta.bucket_s) == ("series", "path", 300)
    assert meta.grain == [
        "enterprise_id",
        "edge_id",
        "peer_logical_id",
        "src_link_logical_id",
        "dst_link_logical_id",
        "ts",
    ]
    assert not df.select(meta.grain).is_duplicated().any()
    assert meta.source.params["view_by"] is None


async def test_path_series_counters_are_whole_numbers() -> None:
    item = {
        "source": SOURCE,
        "destination": TO_EDGE,
        "timeSeries": [_series("bytesRx", [10.0, None], total=10.0)],
    }

    df = (await _series_frame([item])).to_polars()

    assert df.schema["bytes_rx"] == pl.Int64
    assert df["bytes_rx"].to_list() == [10, None]


@pytest.mark.parametrize("metrics", [None, NARROW])
async def test_peer_series_full_and_empty_share_columns_and_dtypes(
    metrics: list[SdwanPeerPathMetric] | None,
) -> None:
    item = {
        "source": PEER_SOURCE,
        "destination": TO_GATEWAY,
        "timeSeries": [_series("scoreAfterVoice", [9.0], max=9.0)],
    }
    full = await _series_frame([item], PathSeriesViewBy.PEER, metrics)
    empty = await _series_frame([], PathSeriesViewBy.PEER, metrics)

    measures = ALL_MEASURES if metrics is None else NARROW_COLUMNS
    assert full.columns == [*PEER_COLUMNS, "ts", *measures]
    assert_same_schema(full, empty)


async def test_peer_series_is_one_row_per_sample_with_max_after_scores() -> None:
    item = {
        "source": PEER_SOURCE,
        "destination": TO_GATEWAY,
        "timeSeries": [
            _series("scoreAfterVoice", [9.0, 8.5], max=9.0),
            _series("scoreBeforeVideo", [7.0, 6.0], avg=6.5),
        ],
    }

    frame = await _series_frame([item], PathSeriesViewBy.PEER)

    meta = meta_of(frame)
    assert (meta.kind, meta.entity) == ("series", "peer")
    assert meta.grain == ["enterprise_id", "edge_id", "peer_logical_id", "ts"]
    assert meta.vantage is not None
    assert (meta.vantage.entity, meta.vantage.id) == ("edge", 1)
    assert {c.name: c.stat for c in meta.columns if c.name.startswith("score")} == {
        "score_before_video": "mean",
        "score_before_trans": "mean",
        "score_after_voice": "max",
        "score_after_video": "max",
        "score_after_trans": "max",
    }
    df = frame.to_polars()
    assert df.select("peer_logical_id", "peer_name", "score_after_voice").rows() == [
        (GATEWAY, "gw-1", 9.0),
        (GATEWAY, "gw-1", 8.5),
    ]
    assert not df.select(meta.grain).is_duplicated().any()


async def test_path_series_all_without_data_span_the_interval_as_asked() -> None:
    item = {
        "source": SOURCE,
        "destination": TO_EDGE,
        "timeSeries": [_series("bytesRx", [])],
    }

    frame = await _series_frame([item])

    meta = meta_of(frame)
    assert list(frame) == []
    assert (meta.interval_start, meta.interval_end) == (WINDOW.start, WINDOW.end)
    assert INTERVAL_AS_REQUESTED in meta.warnings


async def test_a_path_without_samples_adds_no_rows_and_keeps_the_bucket_regular() -> (
    None
):
    sampled = {
        "source": SOURCE,
        "destination": TO_EDGE,
        "timeSeries": [_series("bytesRx", [1.0, 2.0])],
    }
    empty = {
        "source": SOURCE,
        "destination": TO_GATEWAY,
        "timeSeries": [_series("bytesRx", [])],
    }

    frame = await _series_frame([sampled, empty])

    meta = meta_of(frame)
    assert [r["dst_link_logical_id"] for r in frame.rows] == [DST, DST]
    assert meta.bucket_s == 300
    assert IRREGULAR not in meta.warnings


async def test_path_read_for_an_unknown_edge_warns() -> None:
    frame = await _reader([_path(TO_GATEWAY, **METRICS)]).get_edge_path_metrics(
        2, WINDOW, uuid.UUID(GATEWAY)
    )

    assert "edge 2 not found" in meta_of(frame).warnings


async def test_path_series_sends_an_unaligned_interval_on_the_5_minute_grid() -> None:
    stub = Stub([])
    off = ApiInterval(
        start=START + timedelta(seconds=55), end=START + timedelta(hours=1)
    )

    frame = await stub_reader(stub).get_edge_path_series(
        1, off, uuid.UUID(GATEWAY), [PAIR]
    )

    sent = stub.sent[0]
    assert (sent.interval.start, sent.interval.end, sent.max_samples) == (
        START,
        START + timedelta(hours=1),
        12,
    )
    assert INTERVAL_ALIGNED in meta_of(frame).warnings


async def test_path_series_refuses_more_samples_than_the_vco_returns() -> None:
    stub = Stub([])

    with pytest.raises(ValueError, match="at most 1024"):
        await stub_reader(stub).get_edge_path_series(
            1, WINDOW, uuid.UUID(GATEWAY), [PAIR], max_samples=1025
        )

    assert stub.sent == []
