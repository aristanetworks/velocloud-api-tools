from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any, cast, final

import pytest
from pyvelo.client.schemas.metrics import (
    EdgeNetworkInterfaceMetricsItem,
    EdgeNetworkInterfaceSeriesItem,
)
from pyvelo.core import ApiInterval
from pyvelo.core.identity import EdgeId, EdgeIdentity
from pyvelo.frames import reader as reader_module
from pyvelo.frames.display_names import METRIC_NAMES, display_for
from pyvelo.frames.reader import FrameReader

if TYPE_CHECKING:
    from pyvelo.client.protocol import VcoClientProtocol
    from pyvelo.frames.frame import Frame
    from pyvelo.frames.meta import FrameMeta

START = datetime(2025, 12, 14, tzinfo=UTC)
INTERVAL = ApiInterval(start=START, end=datetime(2025, 12, 15, tzinfo=UTC))
EDGE = EdgeIdentity(name="edge-one", id=1, logical_id=uuid.UUID(int=9))
ITEM = {
    "interfaceName": "GE1",
    "interfaceType": "ROUTED",
    "state": "UP",
    "bytesRx": 10,
    "bytesTx": 20,
    "droppedTx": 3,
    "avgPktSizeRx": 40,
}


@final
class Ids:
    def find(self, key: object) -> object:
        if isinstance(key, EdgeId) and key.value == 1:
            return EDGE
        return None


@final
class Stub:
    def __init__(self, items: list[Any]) -> None:
        self.items = items

    async def get_edge_network_interface_metrics(self, _request: object) -> list[Any]:
        return [EdgeNetworkInterfaceMetricsItem.model_validate(i) for i in self.items]

    async def get_edge_network_interface_series(self, _request: object) -> list[Any]:
        return [EdgeNetworkInterfaceSeriesItem.model_validate(i) for i in self.items]


def _meta(frame: Frame) -> FrameMeta:
    assert frame.meta is not None
    return frame.meta


@pytest.fixture(autouse=True)
def ids(monkeypatch: pytest.MonkeyPatch) -> None:
    async def load_ids(_client: object, _enterprise_id: int | None) -> Ids:
        return Ids()

    monkeypatch.setattr(reader_module, "load_ids", load_ids)


def _reader(items: list[Any]) -> FrameReader:
    client = cast("VcoClientProtocol", cast("object", Stub(items)))
    return FrameReader(client, enterprise_id=7)


def _series(metric: str, data: list[Any], tick: int = 590918) -> dict[str, Any]:
    return {
        "metric": metric,
        "startTime": "2025-12-14T00:00:00.000Z",
        "tickInterval": tick,
        "data": data,
    }


async def test_interface_totals_read_wire_fields() -> None:
    frame = await _reader([ITEM]).get_edge_interface_metrics(1, INTERVAL)

    row = next(iter(frame))
    assert row["interface_name"] == "GE1"
    assert row["interface_type"] == "ROUTED"
    assert row["state"] == "UP"
    assert row["bytes_rx"] == 10
    assert row["dropped_tx"] == 3
    assert row["edge_name"] == "edge-one"
    assert row["edge_logical_id"] == str(EDGE.logical_id)


async def test_interface_totals_empty_and_full_same_schema() -> None:
    full = await _reader([ITEM]).get_edge_interface_metrics(1, INTERVAL)
    empty = await _reader([]).get_edge_interface_metrics(1, INTERVAL)

    assert full.columns == empty.columns
    assert full.to_polars().schema == empty.to_polars().schema
    assert len(empty) == 0


async def test_interface_meta() -> None:
    meta = _meta(await _reader([ITEM]).get_edge_interface_metrics(1, INTERVAL))

    assert meta.entity == "interface"
    assert meta.grain == ["enterprise_id", "edge_id", "interface_name"]
    assert meta.vantage is not None
    assert (meta.vantage.entity, meta.vantage.id) == ("edge", 1)


async def test_interface_series_iso_start_and_odd_tick() -> None:
    item = {"name": "GE1", "series": [_series("bytesRx", [5, 6])]}

    frame = await _reader([item]).get_edge_interface_series(1, INTERVAL)

    meta = _meta(frame)
    assert meta.bucket_s is None
    assert "irregular" in meta.warnings
    assert meta.grain == ["enterprise_id", "edge_id", "interface_name", "ts"]
    rows = list(frame)
    assert [r["bytes_rx"] for r in rows] == [5, 6]
    assert rows[0]["interface_name"] == "GE1"
    assert rows[0]["ts"] == START


async def test_interface_series_null_state_sample_is_null() -> None:
    item = {"name": "GE1", "series": [_series("state", ["UNKNOWN", None])]}

    rows = list(await _reader([item]).get_edge_interface_series(1, INTERVAL))

    assert [r["state"] for r in rows] == ["UNKNOWN", None]


async def test_avg_pkt_size_does_not_roll_up() -> None:
    frame = await _reader([ITEM]).get_edge_interface_metrics(1, INTERVAL)

    column = _meta(frame).column("avg_pkt_size_rx")
    assert column.agg == "none"
    assert column.description is not None
    assert "not a mean" in column.description
    assert _meta(frame).column("bytes_rx").agg == "sum"


async def test_interface_state_metric_is_not_link_state() -> None:
    frame = await _reader([ITEM]).get_edge_interface_metrics(1, INTERVAL)

    column = _meta(frame).column("state")
    assert column.metric == "interface_state"
    assert display_for(column).name == "Interface state"
    assert METRIC_NAMES["interface_state"] != METRIC_NAMES["state"]


async def test_interface_totals_leave_omitted_state_null() -> None:
    item = {"interfaceName": "GE1", "bytesRx": 1}

    row = next(iter(await _reader([item]).get_edge_interface_metrics(1, INTERVAL)))

    assert row["state"] is None


async def test_interface_series_empty_and_full_same_schema() -> None:
    item = {"name": "GE1", "series": [_series("bytesRx", [5])]}

    full = await _reader([item]).get_edge_interface_series(1, INTERVAL)
    empty = await _reader([]).get_edge_interface_series(1, INTERVAL)

    assert full.columns == empty.columns
    assert full.to_polars().schema == empty.to_polars().schema
    assert len(empty) == 0


async def test_interface_series_interface_without_data_leaves_the_span() -> None:
    items = [
        {"name": "GE1", "series": [_series("bytesRx", [5, 6], tick=300000)]},
        {"name": "GE2", "series": [_series("bytesRx", []) | {"startTime": 0}]},
    ]

    frame = await _reader(items).get_edge_interface_series(1, INTERVAL)

    meta = _meta(frame)
    assert [r["interface_name"] for r in frame] == ["GE1", "GE1"]
    assert meta.bucket_s == 300
    assert "irregular" not in meta.warnings
    assert (meta.interval_start, meta.interval_end) == (
        START,
        START + timedelta(minutes=10),
    )
