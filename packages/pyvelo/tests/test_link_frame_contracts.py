from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, cast
from uuid import UUID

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
    EdgeLinkMetricsItem,
    EdgeLinkSeriesItem,
    GetEdgeLinkSeries,
    LinkPair,
    SdwanEdgePeerPathLink,
    SdwanEdgePeerPathSeriesItem,
)
from pyvelo.core import ApiInterval
from pyvelo.frames import _series
from pyvelo.frames.enums import FlowGroupBy
from pyvelo.frames.reader import FrameReader

from ._replay import recording

if TYPE_CHECKING:
    from collections.abc import Sequence

    from pyvelo.client.protocol import VcoClientProtocol
    from pyvelo.client.schemas.metrics import (
        GetEdgeAppMetrics,
        GetEdgeAppSeries,
        GetEdgeLinkMetrics,
        GetEdgeSdwanPeerPathSeries,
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

    class FakePathClient:
        def __init__(self, series: list[SdwanEdgePeerPathSeriesItem]) -> None:
            self.series: Sequence[SdwanEdgePeerPathSeriesItem] = series

        async def get_edge_sdwan_peer_path_series(
            self, _request: GetEdgeSdwanPeerPathSeries
        ) -> Sequence[SdwanEdgePeerPathSeriesItem]:
            return self.series

    def _reader(self, client: FakeClient | FakePathClient) -> FrameReader:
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

        frame = await self._reader(client).get_edge_link_series(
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
    async def test_path_series_merges_samples_at_the_same_output_timestamp(
        self, interval: ApiInterval
    ) -> None:
        pair = LinkPair(
            src_link_logical_id=UUID(int=1), dest_link_logical_id=UUID(int=2)
        )
        series = SdwanEdgePeerPathSeriesItem.model_validate(
            {
                "source": {
                    "linkName": "WAN",
                    "linkLogicalId": str(pair.src_link_logical_id),
                },
                "destination": {
                    "linkName": "WAN",
                    "linkLogicalId": str(pair.dest_link_logical_id),
                },
                "timeSeries": [
                    {
                        "metric": "bytesRx",
                        "startTime": "2026-01-01T00:00:00Z",
                        "tickInterval": 1333.329,
                        "data": [None, 11],
                    },
                    {
                        "metric": "bytesTx",
                        "startTime": "2026-01-01T00:00:00.000001Z",
                        "tickInterval": 166.666,
                        "data": [None] * 8 + [22],
                    },
                ],
            }
        )

        frame = await self._reader(self.FakePathClient([series])).get_edge_path_series(
            edge_id=2, interval=interval, peer_logical_id=UUID(int=3), paths=[pair]
        )

        timestamp = datetime(2026, 1, 1, 0, 0, 1, 333329, tzinfo=UTC)
        assert [
            (row["bytes_rx"], row["bytes_tx"])
            for row in frame.rows
            if row["timestamp"] == timestamp
        ] == [(11.0, 22.0)]

    @pytest.mark.anyio
    async def test_path_series_preserves_distinct_endpoint_identities(
        self, interval: ApiInterval, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def unexpected_dump(*_args: object, **_kwargs: object) -> None:
            pytest.fail("path series serialized an already validated endpoint")

        monkeypatch.setattr(SdwanEdgePeerPathLink, "model_dump", unexpected_dump)
        generated: list[tuple[float, float, int]] = []
        timestamps = _series._timestamps  # pyright: ignore[reportPrivateUsage] (spy on grid construction)

        def record_timestamps(grid: tuple[float, float, int]) -> list[datetime]:
            generated.append(grid)
            return timestamps(grid)

        monkeypatch.setattr(_series, "_timestamps", record_timestamps)
        sources = [UUID(int=1), UUID(int=2)]
        destinations = [UUID(int=3), UUID(int=4)]
        pairs = [
            LinkPair(src_link_logical_id=src, dest_link_logical_id=dst)
            for src, dst in zip(sources, destinations, strict=True)
        ]
        series = [
            SdwanEdgePeerPathSeriesItem.model_validate(
                {
                    "source": {
                        "linkName": "WAN",
                        "linkLogicalId": str(src),
                        "deviceName": "Branch",
                        "deviceLogicalId": str(UUID(int=5)),
                    },
                    "destination": {
                        "linkName": "WAN",
                        "linkLogicalId": str(dst),
                    },
                    "timeSeries": [
                        {
                            "metric": "bytesRx",
                            "startTime": 1767225600000,
                            "tickInterval": 1000,
                            "data": [value],
                        },
                    ],
                }
            )
            for src, dst, value in zip(sources, destinations, [11, 22], strict=True)
        ]

        reader = self._reader(self.FakePathClient(series))
        frame = await reader.get_edge_path_series(
            edge_id=2, interval=interval, peer_logical_id=UUID(int=6), paths=pairs
        )
        assert generated == [(1767225600000.0, 1000.0, 1)]

        again = await reader.get_edge_path_series(
            edge_id=2, interval=interval, peer_logical_id=UUID(int=6), paths=pairs
        )
        assert again.rows == frame.rows
        assert generated == [(1767225600000.0, 1000.0, 1)] * 2

        first, second = frame.rows
        assert first["path"] == f"{sources[0]} -> {destinations[0]}"
        assert second["path"] == f"{sources[1]} -> {destinations[1]}"
        assert frame.select(
            [
                "timestamp",
                "src_link_name",
                "src_link_logical_id",
                "src_device_name",
                "src_device_logical_id",
                "dst_link_name",
                "dst_link_logical_id",
                "dst_device_name",
                "dst_device_logical_id",
                "bytes_rx",
            ]
        ).to_polars().rows() == [
            (
                interval.start,
                "WAN",
                str(sources[0]),
                "Branch",
                str(UUID(int=5)),
                "WAN",
                str(destinations[0]),
                None,
                None,
                11.0,
            ),
            (
                interval.start,
                "WAN",
                str(sources[1]),
                "Branch",
                str(UUID(int=5)),
                "WAN",
                str(destinations[1]),
                None,
                None,
                22.0,
            ),
        ]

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


class TestNamedWanLinks:
    class FakeClient:
        async def get_edge_link_metrics(
            self, _request: GetEdgeLinkMetrics
        ) -> list[EdgeLinkMetricsItem]:
            return [
                EdgeLinkMetricsItem.model_validate(
                    {"linkId": 17, "name": "other", "bytesRx": 900}
                )
            ]

        async def get_edge_link_series(
            self, _request: GetEdgeLinkSeries
        ) -> list[EdgeLinkSeriesItem]:
            return [
                EdgeLinkSeriesItem.model_validate(
                    {
                        "linkId": 17,
                        "link": {"id": 17, "displayName": "other"},
                        "series": [
                            {
                                "metric": "bytesRx",
                                "startTime": 1767225600000,
                                "tickInterval": 1000,
                                "data": [900],
                            }
                        ],
                    }
                )
            ]

    @pytest.mark.anyio
    async def test_link_metrics_retains_link_named_other(
        self, interval: ApiInterval
    ) -> None:
        reader = FrameReader(
            cast("VcoClientProtocol", cast("object", self.FakeClient()))
        )
        frame = await reader.get_edge_link_metrics(2, interval)

        assert [(row["link_id"], row["name"], row["bytes_rx"]) for row in frame] == [
            (17, "other", 900)
        ]

    @pytest.mark.anyio
    async def test_link_series_retains_link_named_other(
        self, interval: ApiInterval
    ) -> None:
        reader = FrameReader(
            cast("VcoClientProtocol", cast("object", self.FakeClient()))
        )
        frame = await reader.get_edge_link_series(2, interval)

        assert list(frame) == [
            {
                "timestamp": datetime(2026, 1, 1, tzinfo=UTC),
                "link_name": "other",
                "bytes_rx": 900,
            }
        ]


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
