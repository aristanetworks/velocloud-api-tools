from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, cast

import pytest
from pydantic import ValidationError
from pyvelo.analytics.analytics import Analytics
from pyvelo.client.schemas.link_quality import (
    GetLinkQualityEvents,
    GetLinkQualityEventsResult,
)
from pyvelo.client.schemas.metrics import EdgeLinkSeriesItem, GetEdgeLinkSeries
from pyvelo.core import ApiInterval

if TYPE_CHECKING:
    from collections.abc import Sequence

    from pyvelo.client.protocol import VcoClientProtocol


@pytest.fixture
def interval() -> ApiInterval:
    return ApiInterval(start=datetime(2026, 1, 1, tzinfo=UTC))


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


class TestLinkAnalyticsRequests:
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

    def _analytics(self, client: FakeClient) -> Analytics:
        protocol = cast("VcoClientProtocol", cast("object", client))
        return Analytics(protocol, enterprise_id=1)

    @pytest.mark.anyio
    async def test_link_series_passes_numeric_link_ids(
        self, interval: ApiInterval
    ) -> None:
        client = self.FakeClient()

        _ = await self._analytics(client).get_edge_link_series(
            edge_id=2,
            interval=interval,
            links=[17],
        )

        assert client.link_series_requests[0].links == [17]

    @pytest.mark.anyio
    async def test_link_series_aligns_samples_by_timestamp(
        self, interval: ApiInterval
    ) -> None:
        first_link = EdgeLinkSeriesItem.model_validate(
            {
                "linkId": 17,
                "link": {"displayName": "primary"},
                "series": [
                    {
                        "metric": "bytesRx",
                        "startTime": 1767225600000,
                        "tickInterval": 2000,
                        "data": [11],
                    },
                    {
                        "metric": "bytesTx",
                        "startTime": 1767225601000,
                        "tickInterval": 1000,
                        "data": [12, 13],
                    },
                ],
            }
        )
        second_link = EdgeLinkSeriesItem.model_validate(
            {
                "linkId": 18,
                "series": [
                    {
                        "metric": "totalBytes",
                        "startTime": 1767225600000,
                        "tickInterval": 1000,
                        "data": [],
                    },
                    {
                        "metric": "bytesRx",
                        "startTime": 1767225600000,
                        "tickInterval": 2000,
                        "data": [21, 23],
                    },
                    {
                        "metric": "bytesTx",
                        "startTime": 1767225600000,
                        "tickInterval": 1000,
                        "data": [24, 25],
                    },
                ],
            }
        )
        client = self.FakeClient([first_link, second_link])

        frame = await self._analytics(client).get_edge_link_series(
            edge_id=2, interval=interval
        )

        assert frame.columns == [
            "timestamp",
            "link_name",
            "bytes_rx",
            "bytes_tx",
            "total_bytes",
        ]
        t0 = datetime(2026, 1, 1, tzinfo=UTC)
        t1 = t0 + timedelta(seconds=1)
        t2 = t0 + timedelta(seconds=2)
        assert frame.to_polars().rows() == [
            (t0, "primary", 11, None, None),
            (t1, "primary", None, 12, None),
            (t2, "primary", None, 13, None),
            (t0, "18", 21, 24, None),
            (t1, "18", None, 25, None),
            (t2, "18", 23, None, None),
        ]

    @pytest.mark.anyio
    async def test_qoe_request_passes_numeric_link_ids(
        self, interval: ApiInterval
    ) -> None:
        client = self.FakeClient()

        _ = await self._analytics(client).get_edge_qoe_series(
            edge_id=2,
            interval=interval,
            links=[17],
        )

        payload = client.qoe_requests[0].model_dump(by_alias=True, exclude_unset=True)
        assert payload["links"] == [17]
