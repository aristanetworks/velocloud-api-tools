from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, cast

import pytest
from pydantic import ValidationError
from pyvelo.client.filters.report import Reported
from pyvelo.client.schemas.configuration import GetAllApplicationsResult
from pyvelo.client.schemas.link_quality import (
    GetLinkQualityEvents,
    GetLinkQualityEventsResult,
)
from pyvelo.client.schemas.metrics import (
    EdgeAppMetricsItem,
    EdgeAppSeriesItem,
    EdgeLinkSeriesItem,
    GetEdgeLinkSeries,
)
from pyvelo.core import ApiInterval
from pyvelo.frames.enums import FlowGroupBy
from pyvelo.frames.reader import FrameReader
from pyvelo.testing.operations import stub_group

from ._replay import recording

if TYPE_CHECKING:
    from collections.abc import Sequence
    from types import SimpleNamespace

    from pyvelo.client.protocol import VcoClientProtocol
    from pyvelo.client.schemas.metrics import (
        GetEdgeAppMetrics,
        GetEdgeAppSeries,
    )


@pytest.fixture
def interval() -> ApiInterval:
    return ApiInterval(start=datetime(2026, 1, 1, tzinfo=UTC))


def _closed(interval: ApiInterval) -> ApiInterval:
    return ApiInterval(start=interval.start, end=interval.start + timedelta(days=1))


class TestLinkRequestSchemas:
    def test_link_series_accepts_numeric_link_ids(self, interval: ApiInterval) -> None:
        request = GetEdgeLinkSeries(
            enterprise_id=1,
            edge_id=2,
            interval=interval,
            links=[17],
        )

        assert request.links == [17]

    def test_link_series_rejects_internal_link_uuid(
        self, interval: ApiInterval
    ) -> None:
        with pytest.raises(ValidationError):
            _ = GetEdgeLinkSeries.model_validate(
                {
                    "enterprise_id": 1,
                    "edge_id": 2,
                    "interval": interval,
                    "links": ["00000003-9e3c-4cb5-86af-0367b4165559"],
                }
            )

    def test_qoe_request_accepts_numeric_link_ids(self, interval: ApiInterval) -> None:
        request = GetLinkQualityEvents.model_validate(
            {
                "enterpriseId": 1,
                "edgeId": 2,
                "interval": interval,
                "links": [17],
            }
        )

        payload = request.model_dump(by_alias=True, exclude_unset=True)
        assert payload["links"] == [17]

    def test_qoe_request_rejects_internal_link_uuid(
        self, interval: ApiInterval
    ) -> None:
        with pytest.raises(ValidationError):
            _ = GetLinkQualityEvents.model_validate(
                {
                    "enterpriseId": 1,
                    "edgeId": 2,
                    "interval": interval,
                    "links": ["00000003-9e3c-4cb5-86af-0367b4165559"],
                }
            )


class TestLinkFrameRequests:
    class FakeClient:
        def __init__(self, series: Sequence[EdgeLinkSeriesItem] = ()) -> None:
            self.series: Sequence[EdgeLinkSeriesItem] = series
            self.link_series_requests: list[GetEdgeLinkSeries] = []
            self.qoe_requests: list[GetLinkQualityEvents] = []

        async def get_edge_link_series(
            self, request: GetEdgeLinkSeries
        ) -> Sequence[EdgeLinkSeriesItem]:
            self.link_series_requests.append(request)
            return self.series

        async def get_link_quality_events(
            self, request: GetLinkQualityEvents
        ) -> GetLinkQualityEventsResult:
            self.qoe_requests.append(request)
            return GetLinkQualityEventsResult()

        @property
        def metrics(self) -> SimpleNamespace:
            return stub_group(get_edge_link_series=self.get_edge_link_series)

        @property
        def link_quality_event(self) -> SimpleNamespace:
            return stub_group(get_link_quality_events=self.get_link_quality_events)

    def _reader(self, client: FakeClient) -> FrameReader:
        protocol = cast("VcoClientProtocol", cast("object", client))
        return FrameReader(protocol, enterprise_id=1)

    @pytest.mark.anyio
    async def test_link_series_passes_numeric_link_ids(
        self, interval: ApiInterval
    ) -> None:
        client = self.FakeClient()

        _ = await self._reader(client).get_edge_link_series(
            edge_id=2,
            interval=interval,
            links=[17],
        )

        assert client.link_series_requests[0].links == [17]

    @pytest.mark.anyio
    async def test_qoe_request_passes_numeric_link_ids(
        self, interval: ApiInterval
    ) -> None:
        client = self.FakeClient()

        _ = await self._reader(client).get_edge_qoe_series(
            edge_id=2,
            interval=interval,
            links=[17],
        )

        payload = client.qoe_requests[0].model_dump(by_alias=True, exclude_unset=True)
        assert payload["links"] == [17]


class AppFlowTestClient:
    async def get_applications(self, _request: object) -> GetAllApplicationsResult:
        return GetAllApplicationsResult.model_validate(
            recording("applications", "flows_events")
        )

    async def get_edge_app_metrics(
        self, _request: GetEdgeAppMetrics, **_: object
    ) -> Reported[list[EdgeAppMetricsItem]]:
        return Reported(
            [
                EdgeAppMetricsItem(name="example", application=42, bytes_rx=10),
                EdgeAppMetricsItem(name="other", application=43, bytes_rx=20),
            ],
            None,
        )

    async def get_edge_app_series(
        self, _request: GetEdgeAppSeries, **_: object
    ) -> Reported[list[EdgeAppSeriesItem]]:
        return Reported(
            [
                EdgeAppSeriesItem.model_validate(
                    {
                        **identity,
                        "series": [
                            {
                                "metric": "bytesRx",
                                "startTime": 1767225600000,
                                "tickInterval": 1000,
                                "data": [value],
                            }
                        ],
                    }
                )
                for identity, value in [
                    ({"name": "example", "application": 42}, 10),
                    ({"name": "other", "application": 43}, 20),
                    ({"name": "other"}, 30),
                ]
            ],
            None,
        )

    @property
    def metrics(self) -> SimpleNamespace:
        return stub_group(
            get_edge_app_metrics=self.get_edge_app_metrics,
            get_edge_app_series=self.get_edge_app_series,
        )

    @property
    def configuration(self) -> SimpleNamespace:
        return stub_group(get_applications=self.get_applications)


@pytest.mark.anyio
async def test_app_series_drops_only_the_last_other(
    interval: ApiInterval,
) -> None:
    reader = FrameReader(cast("VcoClientProtocol", cast("object", AppFlowTestClient())))
    frame = await reader.get_edge_flow_series(2, _closed(interval), FlowGroupBy.APP)

    assert [(row["app_id"], row["bytes_rx"]) for row in frame] == [(42, 10), (43, 20)]


@pytest.mark.anyio
async def test_app_metrics_keep_app_named_other(
    interval: ApiInterval,
) -> None:
    reader = FrameReader(cast("VcoClientProtocol", cast("object", AppFlowTestClient())))
    frame = await reader.get_edge_flow_metrics(2, _closed(interval), FlowGroupBy.APP)

    assert [(row["app_id"], row["bytes_rx"]) for row in frame] == [(42, 10), (43, 20)]
    assert frame.meta is not None
    assert frame.meta.others is None


def test_only_an_empty_array_means_no_link_quality_samples() -> None:
    assert GetLinkQualityEventsResult.model_validate([]).link_entries == {}
    with pytest.raises(ValidationError):
        GetLinkQualityEventsResult.model_validate([{"unexpected": True}])
