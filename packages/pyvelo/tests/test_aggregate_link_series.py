from datetime import UTC, datetime, timedelta

import httpx2
import pytest
from pyvelo.client.enums.metrics import AggregateEdgeLinkMetric
from pyvelo.client.exceptions import VcoOperationError
from pyvelo.core import ApiInterval
from pyvelo.frames import Frame, FrameReader
from pyvelo.frames._buckets import INTERVAL_WIDENED, bucket_grid
from pyvelo.frames._link import NULL_FILLED
from pyvelo.frames.meta import FrameMeta
from pyvelo.frames.reader import READS
from pyvelo.testing import MockVcoClientFactory

from ._replay import recording_document
from ._type_support import (
    JsonObject,
    JsonValue,
    json_list,
    json_object,
    parse_json_object,
)

FOLDER = "aggregate_link_series"
HOUR = timedelta(hours=1)
QUALITY = ["best_latency_ms_rx", "best_jitter_ms_rx", "best_loss_pct_rx"]


def _at(hour: int, minute: int = 0) -> datetime:
    return datetime(2026, 12, 21, hour, minute, tzinfo=UTC)


def _bounds(params: JsonObject) -> tuple[datetime, datetime]:
    interval = params["interval"]
    assert isinstance(interval, dict)
    start, end = interval["start"], interval["end"]
    assert isinstance(start, str)
    assert isinstance(end, str)
    return datetime.fromisoformat(start), datetime.fromisoformat(end)


def _params(request: httpx2.Request) -> JsonObject:
    return json_object(parse_json_object(request.content)["params"])


def _recorded_hour(params: JsonObject) -> list[JsonValue]:
    hour = _bounds(params)[0].astimezone(UTC).hour
    return json_list(recording_document(f"hour_{hour:02d}", FOLDER)["result"])


async def _series(
    mock_vco_client: MockVcoClientFactory,
    interval: ApiInterval,
    *,
    calls: list[JsonObject] | None = None,
    metrics: list[AggregateEdgeLinkMetric] | None = None,
) -> Frame:
    def handle(request: httpx2.Request) -> httpx2.Response:
        params = _params(request)
        if calls is not None:
            calls.append(params)
        return httpx2.Response(200, json={"result": _recorded_hour(params)})

    client = await mock_vco_client(handle)
    return await FrameReader(client).get_aggregate_link_series(
        interval, bucket=HOUR, metrics=metrics
    )


def _meta(frame: Frame) -> FrameMeta:
    meta = frame.meta
    assert meta is not None
    return meta


def _cells(frame: Frame, link_id: int, column: str) -> list[object]:
    return [row[column] for row in frame.rows if row["link_id"] == link_id]


async def test_one_call_per_bucket_of_the_widened_grid(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    calls: list[JsonObject] = []
    interval = ApiInterval(start=_at(2, 30), end=_at(3, 30))
    frame = await _series(mock_vco_client, interval, calls=calls)
    grid = bucket_grid(interval, HOUR, "UTC")
    sent = sorted(_bounds(c) for c in calls)
    assert sent == [(b.start, b.end) for b in grid.buckets]
    assert all("enterprises" not in c for c in calls)
    assert _meta(frame).interval_start == _at(2)
    assert _meta(frame).interval_end == _at(4)
    assert _meta(frame).bucket_s == 3600
    assert INTERVAL_WIDENED in _meta(frame).warnings


async def test_a_link_missing_from_a_bucket_has_null_measures_there(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    frame = await _series(mock_vco_client, ApiInterval(start=_at(2), end=_at(4)))
    assert sorted({row["link_id"] for row in frame.rows}) == [101, 102, 103, 104]
    assert len(frame.rows) == 8
    for link_id in (102, 104):
        assert _cells(frame, link_id, "ts") == [_at(2), _at(3)]
        assert _cells(frame, link_id, "edge_state") == ["OFFLINE", "OFFLINE"]
        for column in [*QUALITY, "bytes_rx", "state"]:
            first, second = _cells(frame, link_id, column)
            assert first is not None
            assert second is None
    assert NULL_FILLED in _meta(frame).warnings


async def test_a_link_seen_in_later_buckets_only_is_null_before_and_zeros_stay(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    frame = await _series(mock_vco_client, ApiInterval(start=_at(8), end=_at(12)))
    assert sorted({row["link_id"] for row in frame.rows}) == [101, 103, 105]
    assert _cells(frame, 105, "best_latency_ms_rx")[0] is None
    assert None not in _cells(frame, 105, "best_latency_ms_rx")[1:]
    assert _cells(frame, 105, "link_name") == ["link-5"] * 4
    assert _cells(frame, 103, "state")[-1] == "DISCONNECTED"
    assert [_cells(frame, 103, c)[-1] for c in [*QUALITY, "bytes_rx"]] == [0, 0, 0, 0]
    assert NULL_FILLED in _meta(frame).warnings


async def test_no_warning_when_every_link_is_in_every_bucket(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    frame = await _series(mock_vco_client, ApiInterval(start=_at(9), end=_at(12)))
    assert len(frame.rows) == 9
    assert NULL_FILLED not in _meta(frame).warnings


@pytest.mark.parametrize(
    "metrics",
    [
        None,
        [AggregateEdgeLinkMetric.BEST_LATENCY_MS_RX, AggregateEdgeLinkMetric.BYTES_RX],
    ],
)
async def test_the_frame_matches_the_declaration_and_the_totals_read(
    mock_vco_client: MockVcoClientFactory,
    metrics: list[AggregateEdgeLinkMetric] | None,
) -> None:
    interval = ApiInterval(start=_at(2), end=_at(4))
    frame = await _series(mock_vco_client, interval, metrics=metrics)
    client = await mock_vco_client(
        lambda r: httpx2.Response(200, json={"result": _recorded_hour(_params(r))})
    )
    totals = await FrameReader(client).get_aggregate_link_metrics(
        interval, metrics=metrics
    )
    decl = READS["get_aggregate_link_series"]
    declared = [c.name for output in decl.outputs for c in output.columns]
    assert frame.columns == ["ts", "bucket_end", *totals.columns]
    assert set(frame.columns) <= set(declared)
    if metrics is None:
        assert frame.columns == declared
    assert _meta(frame).kind == decl.kind
    assert _meta(frame).grain == ["ts", *_meta(totals).grain]


async def test_a_link_twice_in_one_bucket_is_refused(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    item = recording_document("hour_03", FOLDER)["result"][0]
    client = await mock_vco_client(
        lambda _: httpx2.Response(200, json={"result": [item, item]})
    )
    with pytest.raises(VcoOperationError, match="twice in bucket"):
        _ = await FrameReader(client).get_aggregate_link_series(
            ApiInterval(start=_at(3), end=_at(4)), bucket=HOUR
        )
