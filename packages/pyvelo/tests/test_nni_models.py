from datetime import UTC, datetime
from uuid import UUID

from pydantic import MISSING
from pyvelo.client.enums.metrics import NniMetric
from pyvelo.client.schemas.monitoring import (
    GetEnterpriseNniMetricsResultItem,
    GetEnterpriseNniSeriesResultItem,
    NniIdentifier,
)
from pyvelo.frames._names import Names, load_segments

from ._replay import Replay
from ._type_support import MockVcoClientFactory

GATEWAY = "gatewaya0000000-0000-4000-8000-000000000001"
SEGMENT = "e0000022-0022-4000-8000-000000000022"
ALL_COUNTERS = {
    "bytesRx": 1,
    "bytesTx": 2,
    "packetsRx": 3,
    "packetsTx": 4,
    "errorsRx": 5,
    "errorsTx": 6,
    "dropsRx": 7,
    "dropsTx": 8,
}


def test_metrics_item_reads_identity_vni_and_all_counters() -> None:
    item = GetEnterpriseNniMetricsResultItem.model_validate(
        {
            "gatewayLogicalId": GATEWAY,
            "segmentLogicalId": SEGMENT,
            "vniId": 4,
            **ALL_COUNTERS,
        }
    )
    assert (item.gateway_logical_id, item.segment_logical_id, item.vni_id) == (
        UUID(GATEWAY.removeprefix("gateway")),
        UUID(SEGMENT),
        4,
    )
    assert [
        item.bytes_rx,
        item.bytes_tx,
        item.packets_rx,
        item.packets_tx,
        item.errors_rx,
        item.errors_tx,
        item.drops_rx,
        item.drops_tx,
    ] == [1, 2, 3, 4, 5, 6, 7, 8]


def test_metrics_item_with_one_counter_leaves_the_rest_missing() -> None:
    item = GetEnterpriseNniMetricsResultItem.model_validate(
        {
            "gatewayLogicalId": GATEWAY,
            "segmentLogicalId": SEGMENT,
            "vniId": 0,
            "bytesRx": 9,
        }
    )
    assert item.bytes_rx == 9
    assert item.bytes_tx is MISSING
    assert item.drops_tx is MISSING


def test_series_item_reads_typed_series_without_vni() -> None:
    item = GetEnterpriseNniSeriesResultItem.model_validate(
        {
            "gatewayLogicalId": GATEWAY,
            "segmentLogicalId": SEGMENT,
            "series": [
                {
                    "metric": "bytesRx",
                    "startTime": 1767225600000,
                    "tickInterval": 300000,
                    "data": [5, None, 7],
                    "total": 12,
                    "min": 0,
                    "max": 7,
                }
            ],
        }
    )
    assert item.vni_id is MISSING
    assert item.series is not MISSING
    (series,) = item.series
    assert series.metric == NniMetric.BYTES_RX
    assert series.start_time == datetime(2026, 1, 1, tzinfo=UTC)
    assert series.tick_interval == 300000
    assert series.data == [5, None, 7]
    assert (series.total, series.min_, series.max_) == (12, 0, 7)


def test_nni_identifier_dumps_gateway_and_segment_logical_ids() -> None:
    nni = NniIdentifier.model_validate(
        {"gatewayLogicalId": GATEWAY, "segmentLogicalId": SEGMENT}
    )
    assert nni.model_dump(mode="json", by_alias=True) == {
        "gatewayLogicalId": GATEWAY,
        "segmentLogicalId": SEGMENT,
    }


async def _names(mock_vco_client: MockVcoClientFactory) -> Names:
    replay = Replay(
        {"enterprise/getEnterpriseNetworkSegments": "segments"}, folder="flows_events"
    )
    client = await mock_vco_client(replay.handler)
    return Names(ids=None, apps=None, segments=await load_segments(client, 1))


async def test_segment_by_logical_id_found(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    names = await _names(mock_vco_client)
    segment = names.segment_by_logical_id(UUID(SEGMENT))
    assert segment is not None
    assert segment.name == "Global Segment"
    assert names.warnings == []


async def test_segment_by_logical_id_unknown_warns_once(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    names = await _names(mock_vco_client)
    other = "e0000022-0022-4000-8000-0000000000ff"
    assert names.segment_by_logical_id(UUID(other)) is None
    assert names.segment_by_logical_id(UUID(other)) is None
    assert names.warnings == [
        f"segment logical ID {other} not found; segment_id left null"
    ]
