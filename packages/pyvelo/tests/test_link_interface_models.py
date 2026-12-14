from __future__ import annotations

from pydantic import MISSING
from pyvelo.client.enums.metrics import AggregateEdgeLinkMetric, LinkMetric
from pyvelo.client.schemas.metrics import (
    AggregateEdgeLinkMetricsItem,
    EdgeLinkMetricsItem,
    EdgeLinkSeriesItem,
    EdgeNetworkInterfaceMetricsItem,
    EdgeNetworkInterfaceSeriesItem,
    LinkAutoDualModeTimeSeries,
    LinkNumericTimeSeries,
    LinkStateTimeSeries,
)
from pyvelo.core import value_or

_START = 1765670400000


def _series(metric: str, data: list[object]) -> dict[str, object]:
    return {"metric": metric, "startTime": _START, "tickInterval": 300000, "data": data}


def test_link_enums_drop_what_the_vco_refuses_or_never_sends() -> None:
    assert {"state", "bestBwKbpsRx", "bestBwKbpsTx"}.isdisjoint(
        m.value for m in LinkMetric
    )
    assert {"state", "bestBwKbpsRx", "maxIntervalBpsRx", "minIntervalBpsTx"}.isdisjoint(
        m.value for m in AggregateEdgeLinkMetric
    )
    assert "maxIntervalBpsRx" in {m.value for m in LinkMetric}


def test_interface_metrics_item_reads_the_wire_names() -> None:
    item = EdgeNetworkInterfaceMetricsItem.model_validate(
        {
            "enterpriseLogicalId": "e",
            "edgeLogicalId": "g",
            "interfaceName": "GE1",
            "interfaceType": "ROUTED",
            "state": "UP",
            "bytesRx": 10,
            "bytesTx": 20,
            "droppedRx": 1,
            "avgPktSizeRx": 64,
            "totalErrors": 0,
        }
    )
    assert (item.interface_name, item.interface_type, item.state) == (
        "GE1",
        "ROUTED",
        "UP",
    )
    assert (
        item.bytes_rx,
        item.dropped_rx,
        item.avg_pkt_size_rx,
        item.total_errors,
    ) == (10, 1, 64, 0)


def test_link_series_other_with_garbage_series_validates_without_series() -> None:
    item = EdgeLinkSeriesItem.model_validate(
        {"linkId": 7, "name": "other", "series": ["[object Object][object Object]"]}
    )
    assert item.name == "other"
    assert item.series is MISSING


def test_link_series_real_link_named_other_keeps_numeric_series() -> None:
    item = EdgeLinkSeriesItem.model_validate(
        {"linkId": 7, "name": "other", "series": [_series("bytesRx", [1, 2])]}
    )
    series = value_or(item.series, [])
    assert series
    assert series[0].data == [1, 2]


def test_link_series_metric_routes_to_its_model() -> None:
    item = EdgeLinkSeriesItem.model_validate(
        {
            "linkId": 1,
            "series": [
                _series("state", ["STABLE"]),
                _series("autoDualMode", ["SIM_IN_AS_ENABLE"]),
                _series("bytesRx", [5]),
            ],
        }
    )
    state, dual, numeric = value_or(item.series, [])
    assert isinstance(state, LinkStateTimeSeries)
    assert isinstance(dual, LinkAutoDualModeTimeSeries)
    assert isinstance(numeric, LinkNumericTimeSeries)
    assert numeric.metric == LinkMetric.BYTES_RX


def test_link_series_null_samples_stay_null() -> None:
    item = EdgeLinkSeriesItem.model_validate(
        {
            "linkId": 1,
            "series": [
                {
                    "metric": "bytesRx",
                    "startTime": 1765670400000,
                    "tickInterval": 300000,
                    "data": [5, None],
                    "total": None,
                    "min": None,
                    "max": 5,
                },
                {
                    "metric": "state",
                    "startTime": 1765670400000,
                    "tickInterval": 300000,
                    "data": ["STABLE", None],
                },
            ],
        }
    )
    assert item.series is not MISSING
    assert [s.data for s in item.series] == [[5, None], ["STABLE", None]]


def test_interface_series_iso_start_and_null_state_sample() -> None:
    item = EdgeNetworkInterfaceSeriesItem.model_validate(
        {
            "name": "GE1",
            "series": [
                {
                    "metric": "state",
                    "startTime": "2025-12-14T00:00:00.000Z",
                    "tickInterval": 590918,
                    "data": ["UNKNOWN", None],
                },
            ],
        }
    )
    assert item.series is not MISSING
    assert item.series[0].data == ["UNKNOWN", None]


def test_auto_dual_mode_and_state_ints_become_none() -> None:
    edge = EdgeLinkMetricsItem.model_validate(
        {"linkId": 1, "autoDualMode": 3, "state": 0}
    )
    agg = AggregateEdgeLinkMetricsItem.model_validate({"linkId": 1, "autoDualMode": 0})
    assert (edge.auto_dual_mode, edge.state, agg.auto_dual_mode) == (None, None, None)


def test_link_metrics_other_item_keeps_count_and_nested_metrics() -> None:
    item = EdgeLinkMetricsItem.model_validate(
        {
            "name": "other",
            "linkId": -1,
            "count": 2,
            "metrics": {"bytesRx": 9, "scoreRx": None},
        }
    )
    assert (item.count, item.metrics) == (2, {"bytesRx": 9, "scoreRx": None})


def test_link_metrics_availability_fields() -> None:
    item = EdgeLinkMetricsItem.model_validate(
        {
            "linkId": 1,
            "linkLogicalId": "l",
            "uptimePct": 99.5,
            "secondsUp": 86000,
            "secondsDown": 400,
            "secondsUnknown": 0,
            "totalFlaps": 1,
            "currentState": "STABLE",
            "currentStateSince": "2025-12-13T10:00:00.000Z",
        }
    )
    assert (
        item.link_logical_id,
        item.uptime_pct,
        item.total_flaps,
        item.current_state,
    ) == ("l", 99.5, 1, "STABLE")
