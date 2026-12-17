"""Exercise IDPS frames through the typed portal response."""

from datetime import UTC, datetime, timedelta
from typing import cast

import httpx2
from pyvelo.core import ApiInterval
from pyvelo.frames import FrameReader
from pyvelo.frames.meta import IRREGULAR
from pyvelo.testing import MockVcoClientFactory

from ._type_support import JsonObject, parse_json_object

_START = datetime(2026, 1, 1, tzinfo=UTC)
_INTERVAL = ApiInterval(start=_START)
_COUNTS = [
    "threats_count",
    "critical_threats_count",
    "major_threats_count",
    "minor_threats_count",
    "informational_threats_count",
]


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
    frame = await FrameReader(client, enterprise_id=42).get_edge_firewall_series(
        7, _INTERVAL, max_samples=3
    )

    assert frame.columns == ["ts", "name", *_COUNTS]
    assert [
        (row["ts"], row["threats_count"], row["critical_threats_count"])
        for row in frame
    ] == [
        (_START, 5, None),
        (_START + timedelta(seconds=1), None, 2),
        (_START + timedelta(seconds=2), 7, 3),
    ]
    assert {row["name"] for row in frame} == {"high"}
    assert frame.meta is not None
    assert frame.meta.bucket_s is None
    assert frame.meta.warnings == [IRREGULAR]


async def test_idps_series_accepts_empty_and_missing_series(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    def handle(_request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(
            200, json={"result": [{"name": "high", "series": []}, {"name": "low"}]}
        )

    client = await mock_vco_client(handle)
    frame = await FrameReader(client).get_edge_firewall_series(
        7, _INTERVAL, max_samples=3
    )

    assert frame.columns == ["ts", "name", *_COUNTS]
    assert frame.rows == []
