from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, cast, final
from uuid import UUID

import pytest
from pydantic import MISSING
from pyvelo.client.schemas.metrics import (
    GetNsdEdgeTunnelStats,
    GetNsdTunnelStats,
    NsdEdgeTunnelStatsResultItem,
    NsdTunnelStatsResultItem,
)
from pyvelo.core import ApiInterval
from pyvelo.frames.reader import FrameReader

if TYPE_CHECKING:
    from collections.abc import Sequence

    from pyvelo.client.protocol import VcoClientProtocol
    from pyvelo.client.schemas.monitoring import (
        GetEnterpriseNniMetrics,
        GetEnterpriseNniSeries,
    )


@pytest.fixture
def interval() -> ApiInterval:
    return ApiInterval(start=datetime(2026, 1, 1, tzinfo=UTC))


@final
class NniFramesTestClient:
    def __init__(self) -> None:
        self.captured_requests: list[
            GetEnterpriseNniMetrics | GetEnterpriseNniSeries
        ] = []

    @property
    def protocol(self) -> VcoClientProtocol:
        return cast("VcoClientProtocol", cast("object", self))

    async def get_enterprise_nni_metrics(
        self, request: GetEnterpriseNniMetrics
    ) -> Sequence[object]:
        self.captured_requests.append(request)
        return []

    async def get_enterprise_nni_series(
        self, request: GetEnterpriseNniSeries
    ) -> Sequence[object]:
        self.captured_requests.append(request)
        return []


class TestNniEnterpriseContext:
    @pytest.mark.anyio
    async def test_metrics_passes_enterprise_id(self, interval: ApiInterval) -> None:
        client = NniFramesTestClient()

        _ = await FrameReader(client.protocol, enterprise_id=42).get_nni_metrics(
            interval
        )

        assert client.captured_requests[0].enterprise_id == 42

    @pytest.mark.anyio
    async def test_series_passes_enterprise_id(self, interval: ApiInterval) -> None:
        client = NniFramesTestClient()

        _ = await FrameReader(client.protocol, enterprise_id=42).get_nni_series(
            interval
        )

        assert client.captured_requests[0].enterprise_id == 42

    @pytest.mark.anyio
    async def test_omits_enterprise_id_when_unspecified(
        self, interval: ApiInterval
    ) -> None:
        client = NniFramesTestClient()

        _ = await FrameReader(client.protocol).get_nni_metrics(interval)

        assert client.captured_requests[0].enterprise_id is MISSING


@final
class NsdTunnelTestClient:
    def __init__(self, inventory: list[dict[str, object]]) -> None:
        self.inventory = inventory
        self.requests: list[GetNsdTunnelStats | GetNsdEdgeTunnelStats] = []

    def reader(self, enterprise_id: int | None = 42) -> FrameReader:
        return FrameReader(
            cast("VcoClientProtocol", cast("object", self)), enterprise_id=enterprise_id
        )

    async def get_nsd_tunnel_stats(
        self, request: GetNsdTunnelStats
    ) -> list[NsdTunnelStatsResultItem]:
        self.requests.append(request)
        return [
            NsdTunnelStatsResultItem.model_validate(
                {"dcPublicIp": item["ip"], "series": item["series"]}
            )
            for item in self.inventory
        ]

    async def get_nsd_edge_tunnel_stats(
        self, request: GetNsdEdgeTunnelStats
    ) -> list[NsdEdgeTunnelStatsResultItem]:
        self.requests.append(request)
        return [
            NsdEdgeTunnelStatsResultItem.model_validate(
                {"nvsPublicIp": item["ip"], "series": item["series"]}
            )
            for item in self.inventory
        ]


_NSD_ID = UUID("00000000-0000-0000-0000-000000000001")


@pytest.mark.anyio
@pytest.mark.parametrize("edge_id", [None, 7])
@pytest.mark.parametrize("enterprise_id", [None, 42])
async def test_nsd_tunnel_requests_keep_enterprise_scope(
    edge_id: int | None, enterprise_id: int | None, interval: ApiInterval
) -> None:
    client = NsdTunnelTestClient([])

    frame = await client.reader(enterprise_id).get_nsd_tunnel_metrics(
        _NSD_ID, interval, edge_id=edge_id
    )

    assert len(client.requests) == 1
    request = client.requests[0]
    assert isinstance(
        request, GetNsdTunnelStats if edge_id is None else GetNsdEdgeTunnelStats
    )
    payload = request.model_dump(by_alias=True, exclude_unset=True)
    if enterprise_id is None:
        assert "enterpriseId" not in payload
    else:
        assert payload["enterpriseId"] == enterprise_id
    assert frame.columns == ["timestamp", "tunnel"]
    assert frame.rows == []


@pytest.mark.anyio
@pytest.mark.parametrize("edge_id", [None, 7])
async def test_nsd_tunnel_frame_unions_metrics_across_tunnels(
    edge_id: int | None, interval: ApiInterval
) -> None:
    client = NsdTunnelTestClient(
        [
            {
                "ip": "192.0.2.1",
                "series": [
                    {
                        "metric": "bytesRx",
                        "startTime": 1767225600000,
                        "tickInterval": 1000,
                        "data": [11, 12],
                    }
                ],
            },
            {
                "ip": "192.0.2.2",
                "series": [
                    {
                        "metric": "bytesTx",
                        "startTime": 1767225601000,
                        "tickInterval": 1000,
                        "data": [21],
                    }
                ],
            },
            {"ip": "192.0.2.3", "series": []},
        ]
    )

    frame = await client.reader().get_nsd_tunnel_metrics(
        _NSD_ID, interval, edge_id=edge_id
    )

    start = datetime(2026, 1, 1, tzinfo=UTC)
    later = start + timedelta(seconds=1)
    assert frame.columns == ["timestamp", "tunnel", "bytes_rx", "bytes_tx"]
    assert list(frame) == [
        {"timestamp": start, "tunnel": "192.0.2.1", "bytes_rx": 11, "bytes_tx": None},
        {"timestamp": later, "tunnel": "192.0.2.1", "bytes_rx": 12, "bytes_tx": None},
        {"timestamp": later, "tunnel": "192.0.2.2", "bytes_rx": None, "bytes_tx": 21},
    ]
