from __future__ import annotations

from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, cast, final

import httpx2
import pytest
from pydantic import MISSING
from pyvelo.client.enums.metrics import (
    AppMetric,
    BasicMetricViewBy,
    DestMetric,
    LinkMetric,
    StatusMetric,
)
from pyvelo.client.filters.report import ReportedRows
from pyvelo.client.schemas.configuration import GetAllApplicationsResult
from pyvelo.client.schemas.metrics import (
    EdgeAppMetricsItem,
    EdgeLinkMetricsItem,
    EdgeStatusMetricsResult,
    EdgeStatusSeriesResult,
    EnterpriseFlowMetricsItem,
)
from pyvelo.core import ApiInterval
from pyvelo.frames._helpers import camel_to_snake, metric_columns
from pyvelo.frames.enums import FlowGroupBy, FlowMetric
from pyvelo.frames.reader import FrameReader

from ._replay import recording
from ._type_support import parse_json_object

if TYPE_CHECKING:
    from collections.abc import Sequence

    from pyvelo.client.protocol import VcoClientProtocol

    from ._type_support import MockVcoClientFactory

STATUS_KEYS = [m.value for m in StatusMetric]
LAB_STATUS: dict[str, Any] = {
    **{key: {"min": 0.0, "max": 10.0, "average": 1.4} for key in STATUS_KEYS},
    "total": 12,
}
LAB_SERIES: dict[str, Any] = {
    "series": [
        {"startTime": 1767225600000, **dict.fromkeys(STATUS_KEYS, 1.5)},
        {"startTime": 1767225900000, **dict.fromkeys(STATUS_KEYS, 2.5)},
    ]
}


APP_GROUP = ["enterprise_id", "edge_id", "app_id", "app_name", "app_category"]
APP_ITEM = {"name": 4094, "application": 4094, "bytesRx": 1}
CLOSED = ApiInterval(
    start=datetime(2026, 1, 1, tzinfo=UTC), end=datetime(2026, 1, 2, tzinfo=UTC)
)


@pytest.fixture
def interval() -> ApiInterval:
    return ApiInterval(start=datetime(2026, 1, 1, tzinfo=UTC))


@final
class Stub:
    def __init__(
        self,
        *,
        status: object = None,
        series: object = None,
        items: Sequence[object] = (),
    ) -> None:
        self.requests: list[Any] = []
        self._status = status
        self._series = series
        self._items = items

    @property
    def protocol(self) -> VcoClientProtocol:
        return cast("VcoClientProtocol", cast("object", self))

    def _answer(self, request: object) -> Sequence[object]:
        self.requests.append(request)
        return self._items

    async def get_edge_status_metrics(self, request: object) -> object:
        self.requests.append(request)
        return self._status

    async def get_edge_status_series(self, request: object) -> object:
        self.requests.append(request)
        return self._series

    async def get_applications(self, _request: object) -> GetAllApplicationsResult:
        return GetAllApplicationsResult.model_validate(
            recording("applications", "flows_events")
        )

    async def get_edge_app_metrics(self, request: object) -> ReportedRows[object]:
        return ReportedRows(self._answer(request))

    async def get_edge_app_series(self, request: object) -> ReportedRows[object]:
        return ReportedRows(self._answer(request))

    async def get_enterprise_flow_metrics(
        self, request: object
    ) -> ReportedRows[object]:
        return ReportedRows(self._answer(request))

    async def get_edge_link_metrics(self, request: object) -> Sequence[object]:
        return self._answer(request)


def test_metric_columns_snake_case_in_order_without_duplicates() -> None:
    assert metric_columns(
        [StatusMetric.TUNNEL_COUNT_V6, LinkMetric.P1_BYTES_RX, StatusMetric.CPU_PCT]
    ) == ["tunnel_count_v6", "p1_bytes_rx", "cpu_pct"]
    assert metric_columns([AppMetric.BYTES_RX, DestMetric.BYTES_RX]) == ["bytes_rx"]


@pytest.mark.anyio
async def test_health_metrics_frame_has_all_twelve(interval: ApiInterval) -> None:
    stub = Stub(status=EdgeStatusMetricsResult.model_validate(LAB_STATUS))

    frame = await FrameReader(stub.protocol).get_edge_health_metrics(1, interval)

    assert frame.columns == [camel_to_snake(m.value) for m in StatusMetric]
    assert frame.to_polars()["route_count"].to_list()[0] == {
        "min": 0.0,
        "max": 10.0,
        "average": 1.4,
    }
    assert stub.requests[-1].metrics == list(StatusMetric)


@pytest.mark.anyio
async def test_health_metrics_narrowed(interval: ApiInterval) -> None:
    stub = Stub(status=EdgeStatusMetricsResult.model_validate(LAB_STATUS))

    frame = await FrameReader(stub.protocol).get_edge_health_metrics(
        1, interval, metrics=[StatusMetric.CPU_PCT]
    )

    assert frame.columns == ["cpu_pct"]
    assert stub.requests[-1].metrics == [StatusMetric.CPU_PCT]


@pytest.mark.anyio
async def test_health_metrics_absent_metric_is_null(interval: ApiInterval) -> None:
    stub = Stub(
        status=EdgeStatusMetricsResult.model_validate(
            {"cpuPct": {"min": 1.0, "max": 2.0, "average": 1.5}}
        )
    )

    frame = await FrameReader(stub.protocol).get_edge_health_metrics(
        1, interval, metrics=[StatusMetric.CPU_PCT, StatusMetric.NAT_COUNT]
    )

    assert frame.columns == ["cpu_pct", "nat_count"]
    assert frame.to_polars()["nat_count"].to_list() == [None]


def test_status_metrics_result_models_total() -> None:
    result = EdgeStatusMetricsResult.model_validate(LAB_STATUS)

    assert result.total == 12


@pytest.mark.anyio
async def test_health_series_default_columns_are_all_twelve(
    interval: ApiInterval,
) -> None:
    stub = Stub(series=EdgeStatusSeriesResult.model_validate(LAB_SERIES))

    frame = await FrameReader(stub.protocol).get_edge_health_series(1, interval)

    assert frame.columns == ["timestamp", *(camel_to_snake(m) for m in STATUS_KEYS)]


@pytest.mark.anyio
async def test_health_series_columns_follow_metrics(interval: ApiInterval) -> None:
    stub = Stub(series=EdgeStatusSeriesResult.model_validate(LAB_SERIES))

    frame = await FrameReader(stub.protocol).get_edge_health_series(
        1, interval, metrics=[StatusMetric.MEMORY_PCT, StatusMetric.NAT_COUNT]
    )

    assert frame.columns == ["timestamp", "memory_pct", "nat_count"]
    assert frame.to_polars()["nat_count"].to_list() == [1.5, 2.5]


@pytest.mark.anyio
async def test_flow_metrics_default_columns_are_the_grouping_enum() -> None:
    stub = Stub(items=[EdgeAppMetricsItem.model_validate(APP_ITEM)])

    frame = await FrameReader(stub.protocol).get_edge_flow_metrics(
        1, CLOSED, FlowGroupBy.APP
    )

    assert frame.columns == [*APP_GROUP, *(camel_to_snake(m.value) for m in AppMetric)]
    assert "flow_count" in frame.columns


@pytest.mark.anyio
async def test_flow_metrics_narrowed() -> None:
    stub = Stub(items=[EdgeAppMetricsItem.model_validate(APP_ITEM)])

    frame = await FrameReader(stub.protocol).get_edge_flow_metrics(
        1, CLOSED, FlowGroupBy.APP, metrics=[FlowMetric.BYTES_RX]
    )

    assert frame.columns == [*APP_GROUP, "bytes_rx"]
    assert list(frame) == [
        {
            "enterprise_id": None,
            "edge_id": 1,
            "app_id": 4094,
            "app_name": "SD-WAN Control",
            "app_category": "SD-WAN",
            "bytes_rx": 1,
        }
    ]


async def _null_app_flow_reader(mock_vco_client: MockVcoClientFactory) -> FrameReader:
    def handler(request: httpx2.Request) -> httpx2.Response:
        method = parse_json_object(request.content)["method"]
        result = None
        if method == "configuration/getApplications":
            result = recording("applications", "flows_events")
        return httpx2.Response(200, json={"result": result})

    return FrameReader(await mock_vco_client(handler))


@pytest.mark.anyio
async def test_flow_metrics_empty_result_keeps_columns(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    reader = await _null_app_flow_reader(mock_vco_client)
    frame = await reader.get_edge_flow_metrics(
        1, CLOSED, FlowGroupBy.APP, metrics=[FlowMetric.BYTES_TX]
    )

    assert frame.columns == [*APP_GROUP, "bytes_tx"]
    assert len(frame) == 0


@pytest.mark.anyio
async def test_flow_metrics_empty_metrics_list_is_not_given() -> None:
    stub = Stub(items=[EdgeAppMetricsItem.model_validate(APP_ITEM)])

    frame = await FrameReader(stub.protocol).get_edge_flow_metrics(
        1, CLOSED, FlowGroupBy.APP, metrics=[]
    )

    assert stub.requests[0].metrics is MISSING
    assert frame.columns == [*APP_GROUP, *(camel_to_snake(m.value) for m in AppMetric)]


@pytest.mark.anyio
async def test_flow_metrics_flow_count_is_a_narrowing_choice() -> None:
    stub = Stub(
        items=[
            EdgeAppMetricsItem.model_validate(
                {"name": 4094, "application": 4094, "flowCount": 3}
            )
        ]
    )

    frame = await FrameReader(stub.protocol).get_edge_flow_metrics(
        1, CLOSED, FlowGroupBy.APP, metrics=[FlowMetric.FLOW_COUNT]
    )

    assert frame.columns == [*APP_GROUP, "flow_count"]
    assert [(row["app_id"], row["flow_count"]) for row in frame] == [(4094, 3)]


@pytest.mark.anyio
async def test_flow_series_empty_result_keeps_ts_and_metric_columns(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    reader = await _null_app_flow_reader(mock_vco_client)
    frame = await reader.get_edge_flow_series(
        1, CLOSED, FlowGroupBy.APP, metrics=[FlowMetric.BYTES_TX]
    )

    assert frame.columns == [*APP_GROUP, "ts", "bytes_tx"]
    assert len(frame) == 0


@pytest.mark.anyio
async def test_flow_series_empty_list_keeps_ts_and_metric_columns() -> None:
    stub = Stub(items=[])

    frame = await FrameReader(stub.protocol).get_edge_flow_series(
        1, CLOSED, FlowGroupBy.APP, metrics=[FlowMetric.BYTES_TX]
    )

    assert frame.columns == [*APP_GROUP, "ts", "bytes_tx"]
    assert len(frame) == 0


@pytest.mark.anyio
async def test_flow_metrics_synthetic_other_judged_on_narrowed_columns() -> None:
    stub = Stub(
        items=[
            EdgeAppMetricsItem.model_validate(APP_ITEM),
            EdgeAppMetricsItem.model_validate({"name": "other"}),
        ]
    )

    frame = await FrameReader(stub.protocol).get_edge_flow_metrics(
        1, CLOSED, FlowGroupBy.APP, metrics=[FlowMetric.BYTES_RX]
    )

    assert [row["app_id"] for row in frame] == [4094]
    assert frame.meta is not None
    assert frame.meta.others == {}


@pytest.mark.anyio
async def test_enterprise_flow_metrics_default_columns(interval: ApiInterval) -> None:
    stub = Stub(
        items=[EnterpriseFlowMetricsItem.model_validate({"name": "a", "bytesRx": 1})]
    )

    frame = await FrameReader(stub.protocol).get_enterprise_flow_metrics(
        interval, BasicMetricViewBy.APPLICATION
    )

    assert frame.columns == [
        "enterprise_id",
        "app_id",
        "app_name",
        "app_category",
        *(camel_to_snake(m.value) for m in DestMetric),
    ]


@pytest.mark.anyio
async def test_enterprise_flow_metrics_narrowed_and_empty(
    interval: ApiInterval,
) -> None:
    empty = Stub()

    frame = await FrameReader(empty.protocol).get_enterprise_flow_metrics(
        interval, BasicMetricViewBy.APPLICATION, metrics=[DestMetric.FLOW_COUNT]
    )

    assert frame.columns == [
        "enterprise_id",
        "app_id",
        "app_name",
        "app_category",
        "flow_count",
    ]
    assert len(frame) == 0


@pytest.mark.anyio
async def test_link_metrics_default_has_every_modelled_metric(
    interval: ApiInterval,
) -> None:
    stub = Stub(
        items=[
            EdgeLinkMetricsItem.model_validate(
                {"linkId": 3, "name": "wan", "bytesRx": 5, "bestLatencyMsRx": 1.5}
            )
        ]
    )

    frame = await FrameReader(stub.protocol).get_edge_link_metrics(1, interval)

    assert frame.columns[:2] == ["link_id", "name"]
    assert "best_latency_ms_rx" in frame.columns
    assert "p1_bytes_rx" in frame.columns
    assert "state" not in frame.columns
    assert next(iter(frame))["best_latency_ms_rx"] == 1.5
    assert stub.requests[-1].metrics is MISSING


@pytest.mark.anyio
async def test_link_metrics_unmodelled_metric_is_null_column(
    interval: ApiInterval,
) -> None:
    stub = Stub(
        items=[EdgeLinkMetricsItem.model_validate({"linkId": 3, "name": "wan"})]
    )

    frame = await FrameReader(stub.protocol).get_edge_link_metrics(
        1, interval, metrics=[LinkMetric.STATE]
    )

    assert frame.columns == ["link_id", "name", "state"]
    assert list(frame) == [{"link_id": 3, "name": "wan", "state": None}]
