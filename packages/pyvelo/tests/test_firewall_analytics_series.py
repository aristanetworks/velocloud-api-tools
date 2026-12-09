"""Exercise IDPS analytics through the typed portal response."""

from datetime import UTC, datetime, timedelta
from typing import cast

import httpx2
from pyvelo.analytics import Analytics
from pyvelo.core import ApiInterval

from ._type_support import JsonObject, MockVcoClientFactory, parse_json_object

_START = datetime(2026, 1, 1, tzinfo=UTC)
_INTERVAL = ApiInterval(start=_START)


async def test_idps_series_aligns_wire_format_samples(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    def handle(request: httpx2.Request) -> httpx2.Response:
        body = parse_json_object(request.content)
        assert body["method"] == "metrics/getEdgeFirewallIdpsSeries"
        assert cast("JsonObject", body["params"])["enterpriseId"] == 42
        return httpx2.Response(
            200,
            json={
                "result": [
                    {
                        "name": "high",
                        "series": [
                            {
                                "metric": "threatsCount",
                                "startTime": 1767225600000,
                                "tickInterval": 2000,
                                "data": [5, 7],
                            },
                            {
                                "metric": "criticalThreatsCount",
                                "startTime": 1767225601000,
                                "tickInterval": 1000,
                                "data": [2, 3],
                            },
                        ],
                    }
                ],
            },
        )

    client = await mock_vco_client(handle)
    frame = await Analytics(client, enterprise_id=42).get_edge_firewall_series(
        7, _INTERVAL, max_samples=3
    )

    assert frame.columns == [
        "timestamp",
        "name",
        "critical_threats_count",
        "threats_count",
    ]
    assert list(frame) == [
        {
            "timestamp": _START,
            "name": "high",
            "critical_threats_count": None,
            "threats_count": 5,
        },
        {
            "timestamp": _START + timedelta(seconds=1),
            "name": "high",
            "critical_threats_count": 2,
            "threats_count": None,
        },
        {
            "timestamp": _START + timedelta(seconds=2),
            "name": "high",
            "critical_threats_count": 3,
            "threats_count": 7,
        },
    ]


async def test_idps_series_accepts_empty_and_missing_series(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    def handle(_request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(
            200, json={"result": [{"name": "high", "series": []}, {"name": "low"}]}
        )

    client = await mock_vco_client(handle)
    frame = await Analytics(client).get_edge_firewall_series(
        7, _INTERVAL, max_samples=3
    )

    assert frame.columns == ["timestamp", "name"]
    assert frame.rows == []
