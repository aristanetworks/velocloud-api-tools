from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any, cast, final

import polars as pl
import pytest
from pyvelo.client.enums.metrics import LinkMetric
from pyvelo.client.schemas.metrics import EdgeLinkMetricsItem, EdgeLinkSeriesItem
from pyvelo.core import ApiInterval
from pyvelo.core.identity import EdgeId, EdgeIdentity, LinkId, LinkIdentity
from pyvelo.frames import reader as reader_module
from pyvelo.frames.meta import FrameMeta, Source, Vantage
from pyvelo.frames.reader import FrameReader

if TYPE_CHECKING:
    from pyvelo.client.protocol import VcoClientProtocol
    from pyvelo.frames.frame import Frame

START = datetime(2026, 1, 1, tzinfo=UTC)
INTERVAL = ApiInterval(start=START, end=datetime(2026, 1, 2, tzinfo=UTC))
OPEN = ApiInterval(start=START)
LINK = LinkIdentity(
    name="Fibre",
    id=1,
    logical_id="aa:bb",
    internal_id=uuid.UUID(int=5),
    edge_id=1,
)
EDGE = EdgeIdentity(name="edge-one", id=1, logical_id=uuid.UUID(int=9))
LINK_FIELDS = {"interface": "GE3", "ipAddress": "10.0.0.2", "isp": "Acme"}
OTHER = {"name": "other", "linkId": -1, "count": 2, "metrics": {"bytesRx": 9}}


@final
class Ids:
    def find(self, key: object) -> object:
        if isinstance(key, LinkId) and key.value == 1:
            return LINK
        if isinstance(key, EdgeId) and key.value == 1:
            return EDGE
        return None


@final
class Stub:
    def __init__(self, items: list[Any]) -> None:
        self.items = items

    async def get_edge_link_metrics(self, _request: object) -> list[Any]:
        return [EdgeLinkMetricsItem.model_validate(i) for i in self.items]

    async def get_edge_link_series(self, _request: object) -> list[Any]:
        return [EdgeLinkSeriesItem.model_validate(i) for i in self.items]


def _meta(frame: Frame) -> FrameMeta:
    assert frame.meta is not None
    return frame.meta


def _source(frame: Frame) -> Source:
    source = _meta(frame).source
    assert source is not None
    return source


@pytest.fixture(autouse=True)
def ids(monkeypatch: pytest.MonkeyPatch) -> None:
    async def load_ids(_client: object, _enterprise_id: int | None) -> Ids:
        return Ids()

    monkeypatch.setattr(reader_module, "load_ids", load_ids)


def _reader(items: list[Any], enterprise_id: int | None = 7) -> FrameReader:
    client = cast("VcoClientProtocol", cast("object", Stub(items)))
    return FrameReader(client, enterprise_id=enterprise_id)


def _link(**extra: Any) -> dict[str, Any]:
    return {"linkId": 1, "link": LINK_FIELDS, **extra}


def _series(metric: str, data: list[Any], tick: int = 300000) -> dict[str, Any]:
    start = int(START.timestamp() * 1000)
    return {"metric": metric, "startTime": start, "tickInterval": tick, "data": data}


async def test_link_totals_columns_and_dtypes_match_on_empty_and_full_reads() -> None:
    metrics = [LinkMetric.BYTES_RX]
    full = await _reader([_link(bytesRx=5)]).get_edge_link_metrics(
        1, INTERVAL, metrics=metrics
    )
    empty = await _reader([]).get_edge_link_metrics(1, INTERVAL, metrics=metrics)

    assert full.columns == empty.columns
    assert full.to_polars().schema == empty.to_polars().schema
    assert len(empty) == 0


async def test_link_totals_default_has_state_and_availability() -> None:
    frame = await _reader(
        [_link(state="STABLE", uptimePct=99.5)]
    ).get_edge_link_metrics(1, INTERVAL)

    row = next(iter(frame))
    assert row["state"] == "STABLE"
    assert row["uptime_pct"] == 99.5
    assert "seconds_up" in frame.columns
    assert "current_state_since" in frame.columns


async def test_link_totals_availability_cells() -> None:
    since = int(START.timestamp() * 1000)
    item = _link(currentState="STABLE", currentStateSince=since, totalFlaps=3)

    row = next(iter(await _reader([item]).get_edge_link_metrics(1, INTERVAL)))

    assert row["current_state"] == "STABLE"
    assert row["current_state_since"] == START
    assert row["total_flaps"] == 3


async def test_link_totals_other_goes_to_meta_others() -> None:
    frame = await _reader([_link(bytesRx=5), OTHER]).get_edge_link_metrics(
        1, INTERVAL, metrics=[LinkMetric.BYTES_RX]
    )

    assert len(frame) == 1
    assert _meta(frame).others == {"count": 2, "bytes_rx": 9}


async def test_link_totals_meta() -> None:
    frame = await _reader([_link(bytesRx=5)]).get_edge_link_metrics(1, INTERVAL)

    assert _meta(frame).kind == "totals"
    assert _meta(frame).entity == "link"
    assert _meta(frame).grain == ["enterprise_id", "edge_id", "link_id"]
    assert _meta(frame).vantage == Vantage(entity="edge", id=1)
    assert _source(frame).method == "get_edge_link_metrics"
    assert "interval as requested" in _meta(frame).warnings


async def test_link_totals_names_resolved_and_link_fields_from_response() -> None:
    row = next(
        iter(await _reader([_link(bytesRx=5)]).get_edge_link_metrics(1, INTERVAL))
    )

    assert row["enterprise_id"] == 7
    assert row["edge_id"] == 1
    assert row["edge_name"] == "edge-one"
    assert row["link_id"] == 1
    assert row["link_name"] == "Fibre"
    assert row["interface"] == "GE3"
    assert row["link_ip_address"] == "10.0.0.2"
    assert row["isp"] == "Acme"


async def test_link_totals_without_enterprise_has_null_enterprise_id() -> None:
    frame = await _reader([_link(bytesRx=5)], None).get_edge_link_metrics(1, INTERVAL)

    assert next(iter(frame))["enterprise_id"] is None


async def test_link_series_keeps_null_samples() -> None:
    items = [_link(name="Fibre", series=[_series("bytesRx", [5, None])])]

    frame = await _reader(items).get_edge_link_series(
        1, INTERVAL, metrics=[LinkMetric.BYTES_RX]
    )

    assert frame.to_polars()["bytes_rx"].to_list() == [5, None]
    assert set(frame.to_polars()["link_id"]) == {1}
    assert _meta(frame).kind == "series"
    assert _meta(frame).grain == ["enterprise_id", "edge_id", "link_id", "ts"]


async def test_link_series_seven_day_tick_gives_591_s_buckets() -> None:
    item = _link(series=[_series("bytesRx", [1, 2], tick=591000)])

    frame = await _reader([item]).get_edge_link_series(1, INTERVAL)

    assert _meta(frame).bucket_s == 591


async def test_link_series_empty_read_has_interval_as_requested() -> None:
    full = await _reader(
        [_link(series=[_series("bytesRx", [1])])]
    ).get_edge_link_series(1, INTERVAL, metrics=[LinkMetric.BYTES_RX])
    empty = await _reader([]).get_edge_link_series(
        1, INTERVAL, metrics=[LinkMetric.BYTES_RX]
    )

    assert empty.columns == full.columns
    assert "interval as requested" in _meta(empty).warnings
    assert "irregular" in _meta(empty).warnings


async def test_auto_dual_mode_int_is_null_in_frame() -> None:
    frame = await _reader([_link(autoDualMode=0)]).get_edge_link_metrics(
        1, INTERVAL, metrics=[LinkMetric.AUTO_DUAL_MODE]
    )

    assert next(iter(frame))["auto_dual_mode"] is None
    assert frame.to_polars().schema["auto_dual_mode"] == pl.Utf8


async def test_open_interval_ends_now() -> None:
    frame = await _reader([_link(bytesRx=1)]).get_edge_link_metrics(1, OPEN)

    end = _meta(frame).interval_end
    assert end is not None
    assert end > START


async def test_link_named_other_with_values_is_a_row() -> None:
    frame = await _reader([_link(name="other", bytesRx=900)]).get_edge_link_metrics(
        1, INTERVAL, metrics=[LinkMetric.BYTES_RX]
    )

    assert [(r["link_id"], r["bytes_rx"]) for r in frame] == [(1, 900)]
    assert _meta(frame).others is None


async def test_link_totals_leave_omitted_text_measures_null() -> None:
    frame = await _reader([_link(bytesRx=5)]).get_edge_link_metrics(1, INTERVAL)

    row = next(iter(frame))
    assert row["state"] is None
    assert row["auto_dual_mode"] is None


async def test_link_series_rows_match_each_links_own_data() -> None:
    items = [
        _link(series=[_series("bytesRx", [1, 2, 3]), _series("bytesTx", [7, None, 9])]),
        {"linkId": 2, "series": [_series("bytesRx", [4, None])]},
    ]

    frame = await _reader(items).get_edge_link_series(
        1, INTERVAL, metrics=[LinkMetric.BYTES_RX, LinkMetric.BYTES_TX]
    )

    rows = [(r["link_id"], r["bytes_rx"], r["bytes_tx"]) for r in frame]
    assert rows == [
        (1, 1, 7),
        (1, 2, None),
        (1, 3, 9),
        (2, 4, None),
        (2, None, None),
    ]


async def test_link_totals_unresolved_link_takes_name_and_ids_from_item() -> None:
    item = {
        "linkId": 2,
        "name": "lte",
        "linkLogicalId": "cc:dd",
        "link": {"displayName": "LTE backup", "internalId": str(uuid.UUID(int=6))},
        "bytesRx": 1,
    }

    frame = await _reader([item]).get_edge_link_metrics(
        1, INTERVAL, metrics=[LinkMetric.BYTES_RX]
    )

    row = next(iter(frame))
    assert (row["link_name"], row["link_logical_id"], row["link_internal_id"]) == (
        "LTE backup",
        "cc:dd",
        str(uuid.UUID(int=6)),
    )


async def test_link_series_unresolved_link_name_falls_back_to_item_name() -> None:
    item = {"linkId": 2, "name": "lte", "series": [_series("bytesRx", [1])]}

    frame = await _reader([item]).get_edge_link_series(
        1, INTERVAL, metrics=[LinkMetric.BYTES_RX]
    )

    assert next(iter(frame))["link_name"] == "lte"


async def test_resolved_link_keeps_resolver_identity() -> None:
    item = {
        "linkId": 1,
        "name": "wire-name",
        "link": {"displayName": "wire-display", "logicalId": "ee:ff"},
        "bytesRx": 1,
    }

    frame = await _reader([item]).get_edge_link_metrics(
        1, INTERVAL, metrics=[LinkMetric.BYTES_RX]
    )

    row = next(iter(frame))
    assert (row["link_name"], row["link_logical_id"]) == ("Fibre", "aa:bb")


async def test_link_series_real_link_named_other_is_a_row() -> None:
    item = {"linkId": 1, "name": "other", "series": [_series("bytesRx", [900])]}

    frame = await _reader([item]).get_edge_link_series(
        1, INTERVAL, metrics=[LinkMetric.BYTES_RX]
    )

    assert frame.to_polars()["bytes_rx"].to_list() == [900]


async def test_unresolved_link_series_takes_logical_id_from_nested_link() -> None:
    item = {
        "linkId": 2,
        "link": {"logicalId": "cc:dd"},
        "series": [_series("bytesRx", [1])],
    }

    frame = await _reader([item]).get_edge_link_series(
        1, INTERVAL, metrics=[LinkMetric.BYTES_RX]
    )

    assert next(iter(frame))["link_logical_id"] == "cc:dd"


async def test_unresolved_link_totals_prefer_item_logical_id() -> None:
    item = {
        "linkId": 2,
        "linkLogicalId": "cc:dd",
        "link": {"logicalId": "ee:ff"},
        "bytesRx": 1,
    }

    frame = await _reader([item]).get_edge_link_metrics(
        1, INTERVAL, metrics=[LinkMetric.BYTES_RX]
    )

    assert next(iter(frame))["link_logical_id"] == "cc:dd"


async def test_link_series_link_without_data_leaves_the_span_and_bucket() -> None:
    later = int((START + timedelta(hours=1)).timestamp() * 1000)
    items = [
        _link(series=[_series("bytesRx", [1, 2])]),
        {"linkId": 2, "series": [_series("bytesRx", []) | {"startTime": later}]},
    ]

    frame = await _reader(items).get_edge_link_series(
        1, INTERVAL, metrics=[LinkMetric.BYTES_RX]
    )

    meta = _meta(frame)
    assert [r["link_id"] for r in frame] == [1, 1]
    assert meta.bucket_s == 300
    assert "irregular" not in meta.warnings
    assert (meta.interval_start, meta.interval_end) == (
        START,
        START + timedelta(minutes=10),
    )
