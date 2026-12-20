from __future__ import annotations

from datetime import UTC, datetime
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any, cast, final

import pytest
from pydantic import MISSING
from pyvelo.client.enums.metrics import (
    AppMetric,
    BasicMetricViewBy,
    DestMetric,
    LinkMetric,
    StatusMetric,
)
from pyvelo.client.filters.report import Reported
from pyvelo.client.schemas.configuration import GetAllApplicationsResult
from pyvelo.client.schemas.metrics import (
    EdgeAppMetricsItem,
    EnterpriseFlowMetricsItem,
)
from pyvelo.core import ApiInterval
from pyvelo.frames._helpers import camel_to_snake, metric_columns
from pyvelo.frames.enums import FlowGroupBy, FlowMetric
from pyvelo.frames.reader import FrameReader
from pyvelo.testing.operations import stub_group

from ._replay import recording

if TYPE_CHECKING:
    from collections.abc import Sequence
    from types import SimpleNamespace

    from pyvelo.client.protocol import VcoClientProtocol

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
        items: Sequence[object] = (),
        empty: bool = False,
    ) -> None:
        self.requests: list[Any] = []
        self._items = items
        self._empty = empty

    @property
    def protocol(self) -> VcoClientProtocol:
        return cast("VcoClientProtocol", cast("object", self))

    def _answer(self, request: object) -> Sequence[object]:
        self.requests.append(request)
        return () if self._empty else self._items

    async def get_applications(self, _request: object) -> GetAllApplicationsResult:
        return GetAllApplicationsResult.model_validate(
            recording("applications", "flows_events")
        )

    async def get_edge_app_metrics(
        self, request: object, **_: object
    ) -> Reported[list[object]]:
        return Reported(list(self._answer(request)), None)

    async def get_edge_app_series(
        self, request: object, **_: object
    ) -> Reported[list[object]]:
        return Reported(list(self._answer(request)), None)

    async def get_enterprise_flow_metrics(
        self, request: object, **_: object
    ) -> Reported[list[object]]:
        return Reported(list(self._answer(request)), None)

    async def get_edge_link_metrics(self, request: object) -> Sequence[object]:
        return self._answer(request)

    @property
    def metrics(self) -> SimpleNamespace:
        return stub_group(
            get_edge_app_metrics=self.get_edge_app_metrics,
            get_edge_app_series=self.get_edge_app_series,
            get_enterprise_flow_metrics=self.get_enterprise_flow_metrics,
            get_edge_link_metrics=self.get_edge_link_metrics,
        )

    @property
    def configuration(self) -> SimpleNamespace:
        return stub_group(get_applications=self.get_applications)


def test_metric_columns_snake_case_in_order_without_duplicates() -> None:
    assert metric_columns(
        [StatusMetric.TUNNEL_COUNT_V6, LinkMetric.P1_BYTES_RX, StatusMetric.CPU_PCT]
    ) == ["tunnel_count_v6", "p1_bytes_rx", "cpu_pct"]
    assert metric_columns([AppMetric.BYTES_RX, DestMetric.BYTES_RX]) == ["bytes_rx"]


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


@pytest.mark.anyio
async def test_flow_metrics_empty_result_keeps_columns() -> None:
    stub = Stub(empty=True)

    frame = await FrameReader(stub.protocol).get_edge_flow_metrics(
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
async def test_flow_series_empty_result_keeps_ts_and_metric_columns() -> None:
    stub = Stub(empty=True)

    frame = await FrameReader(stub.protocol).get_edge_flow_series(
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
    empty = Stub(empty=True)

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
