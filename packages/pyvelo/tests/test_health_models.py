from datetime import UTC, datetime

import pytest
from pydantic import MISSING
from pyvelo.client.schemas.metrics import (
    EdgeStatusMetricsResult,
    EdgeStatusSeriesResult,
    GatewayStatusMetricsResult,
    GatewayStatusSeriesResult,
)
from pyvelo.frames.id_columns import ENTITY_KEYS, GATEWAY_ID
from pyvelo.frames.meta import ColumnMeta

START = datetime(2026, 12, 13, 16, 14, 36, tzinfo=UTC)
END = datetime(2026, 12, 13, 16, 19, 37, tzinfo=UTC)


def test_edge_totals_read_summaries_and_total() -> None:
    result = EdgeStatusMetricsResult.model_validate(
        {
            "total": 12,
            "memoryPct": {"min": 66, "max": 66.9, "average": 66.4},
            "tunnelCount": {"min": 2, "max": 3, "average": 2},
        }
    )

    assert result.total == 12
    assert result.memory_pct is not MISSING
    assert (result.memory_pct.min_, result.memory_pct.max_) == (66, 66.9)
    assert result.memory_pct.average == 66.4
    assert result.tunnel_count is not MISSING
    assert result.tunnel_count.average == 2
    assert result.cpu_pct is MISSING


def test_empty_totals_have_only_total() -> None:
    edge = EdgeStatusMetricsResult.model_validate({"total": 0})
    gateway = GatewayStatusMetricsResult.model_validate({"total": 0})

    assert edge.total == 0
    assert edge.cpu_pct is MISSING
    assert gateway.total == 0
    assert gateway.connected_edges is MISSING


def test_gateway_totals_read_summaries() -> None:
    result = GatewayStatusMetricsResult.model_validate(
        {
            "total": 5,
            "connectedEdges": {"min": 10, "max": 12.5, "average": 11},
            "tunnelCountV6": {"min": 0, "max": 0, "average": 0},
        }
    )

    assert result.connected_edges is not MISSING
    assert result.connected_edges.max_ == 12.5
    assert result.tunnel_count_v6 is not MISSING
    assert result.tunnel_count_v6.average == 0


def test_edge_series_point_reads_times_null_and_missing_key() -> None:
    result = EdgeStatusSeriesResult.model_validate(
        {
            "series": [
                {
                    "startTime": "2026-12-13T16:14:36.000Z",
                    "endTime": "2026-12-13T16:19:37.000Z",
                    "cpuPct": 12,
                    "memoryPct": None,
                }
            ]
        }
    )

    assert result.series is not MISSING
    point = result.series[0]
    assert point.start_time == START
    assert point.end_time == END
    assert point.cpu_pct == 12
    assert point.memory_pct is None
    assert point.nat_count is MISSING


def test_gateway_series_item_declares_its_metrics() -> None:
    result = GatewayStatusSeriesResult.model_validate(
        {
            "series": [
                {
                    "startTime": "2026-12-13T16:14:36.000Z",
                    "endTime": "2026-12-13T16:19:37.000Z",
                    "connectedEdges": 7,
                    "tunnelCountV6": None,
                    "flowCount": 3.5,
                }
            ]
        }
    )

    assert result.series is not MISSING
    item = result.series[0]
    assert item.start_time == START
    assert item.end_time == END
    assert item.connected_edges == 7
    assert item.tunnel_count_v6 is None
    assert item.flow_count == 3.5
    assert item.cpu_pct is MISSING


def test_celsius_cannot_be_summed() -> None:
    with pytest.raises(ValueError, match="celsius"):
        ColumnMeta(
            name="cpu_core_temp",
            role="measure",
            metric="cpu_core_temp",
            unit="celsius",
            agg="sum",
        )


def test_gateway_identity_column() -> None:
    assert GATEWAY_ID.meta.name == "gateway_id"
    assert GATEWAY_ID.meta.role == "id"
    assert ENTITY_KEYS["gateway"] == ("gateway_id",)
