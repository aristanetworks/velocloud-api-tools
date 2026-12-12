from __future__ import annotations

import dataclasses
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, cast, final

import pytest
from pyvelo.client.filters.report import ReportedRows
from pyvelo.client.schemas.metrics import GetEdgeDestMetrics
from pyvelo.core import ApiInterval
from pyvelo.core.filters import F, S
from pyvelo.frames import _time
from pyvelo.frames.enums import FlowGroupBy, FlowMetric
from pyvelo.frames.reader import FrameReader

from ._replay import Replay

if TYPE_CHECKING:
    from pyvelo.client.protocol import VcoClientProtocol

    from ._type_support import MockVcoClientFactory

DESTINATIONS = (FlowGroupBy.DEST_IP, FlowGroupBy.DEST_FQDN, FlowGroupBy.DEST_DOMAIN)
LIMITLESS_SERIES = (FlowGroupBy.APP, FlowGroupBy.SOURCE, *DESTINATIONS)

REFUSED: list[tuple[bool, FlowGroupBy, str, Any]] = [
    (False, FlowGroupBy.APP_LINK, "limit", 5),
    (False, FlowGroupBy.APP_LINK, "sort", [S.bytes_rx.desc()]),
    (True, FlowGroupBy.APP_LINK, "limit", 5),
    (True, FlowGroupBy.APP_LINK, "sort", [S.bytes_rx.desc()]),
    (True, FlowGroupBy.APP_LINK, "max_samples", 10),
    *((True, group_by, "limit", 5) for group_by in LIMITLESS_SERIES),
    *((True, group_by, "metrics", [FlowMetric.BYTES_RX]) for group_by in DESTINATIONS),
]


@pytest.fixture
def interval() -> ApiInterval:
    return ApiInterval(
        start=datetime(2026, 1, 1, tzinfo=UTC), end=datetime(2026, 1, 2, tzinfo=UTC)
    )


@final
class FlowStub:
    def __init__(self) -> None:
        self.requests: list[object] = []

    @property
    def protocol(self) -> VcoClientProtocol:
        return cast("VcoClientProtocol", cast("object", self))

    async def get_edge_category_series(self, request: object) -> ReportedRows[object]:
        self.requests.append(request)
        return ReportedRows([])

    async def get_edge_dest_series(self, request: object) -> ReportedRows[object]:
        self.requests.append(request)
        return ReportedRows([])

    async def get_edge_app_link_series(self, request: object) -> ReportedRows[object]:
        self.requests.append(request)
        return ReportedRows([])


@pytest.mark.anyio
@pytest.mark.parametrize(("series", "group_by", "argument", "value"), REFUSED)
async def test_ignored_argument_refused_before_any_call(
    series: bool,  # noqa: FBT001 (parametrized flag)
    group_by: FlowGroupBy,
    argument: str,
    value: Any,
    interval: ApiInterval,
) -> None:
    client = FlowStub()
    reader = FrameReader(client.protocol)
    method = reader.get_edge_flow_series if series else reader.get_edge_flow_metrics

    with pytest.raises(
        ValueError, match=f"^{argument} is not sent for group_by={group_by.value}:"
    ):
        _ = await method(1, interval, group_by, **{argument: value})

    assert client.requests == []


@pytest.mark.anyio
async def test_refusal_message_is_exact(interval: ApiInterval) -> None:
    reader = FrameReader(FlowStub().protocol)

    with pytest.raises(ValueError, match=r"leave it out$") as raised:
        _ = await reader.get_edge_flow_series(1, interval, FlowGroupBy.DEST_IP, limit=5)

    assert str(raised.value) == (
        "limit is not sent for group_by=destIp: the VCO ignores it for this grouping, "
        "so the result would not reflect it; leave it out"
    )


async def _sent(
    mock_vco_client: MockVcoClientFactory,
    method: str,
    recording: str,
    call: Any,
) -> list[dict[str, Any]]:
    replay = Replay(
        {
            method: recording,
            "configuration/getApplications": "applications",
            "enterprise/getEnterpriseEdges": "edges",
        },
        folder="flows_events",
    )
    _ = await call(FrameReader(await mock_vco_client(replay.handler)))
    return [r["params"] for r in replay.requests if r["method"] == method]


@pytest.mark.anyio
async def test_category_series_keeps_limit(
    mock_vco_client: MockVcoClientFactory, interval: ApiInterval
) -> None:
    sent = await _sent(
        mock_vco_client,
        "metrics/getEdgeCategorySeries",
        "e1_s_category_1d",
        lambda a: a.get_edge_flow_series(1, interval, FlowGroupBy.CATEGORY, limit=5),
    )

    assert sent[0]["limit"] == 5


@pytest.mark.anyio
async def test_app_link_series_sends_link_selector(
    mock_vco_client: MockVcoClientFactory, interval: ApiInterval
) -> None:
    sent = await _sent(
        mock_vco_client,
        "metrics/getEdgeAppLinkSeries",
        "e1_s_applink_1d",
        lambda a: a.get_edge_flow_series(
            1, interval, FlowGroupBy.APP_LINK, filters=F.link_id.in_([7])
        ),
    )

    assert sent[0]["links"] == [7]


@pytest.mark.anyio
async def test_flow_filter_lookup_follows_selected_request_declaration(
    mock_vco_client: MockVcoClientFactory,
    monkeypatch: pytest.MonkeyPatch,
    interval: ApiInterval,
) -> None:
    spec = GetEdgeDestMetrics.filterable
    fields = tuple(
        dataclasses.replace(field, name="origin_edge_id")
        if field.name == "edge_id"
        else field
        for field in spec.fields
    )
    monkeypatch.setattr(
        GetEdgeDestMetrics, "filterable", dataclasses.replace(spec, fields=fields)
    )

    sent = await _sent(
        mock_vco_client,
        "metrics/getEdgeDestMetrics",
        "e1_m_dest_destIp",
        lambda reader: reader.get_edge_flow_metrics(
            104, interval, FlowGroupBy.DEST_IP, filters=F.origin_edge_id == 104
        ),
    )

    assert sent[0]["filters"] == [
        {
            "field": "edgeLogicalId",
            "op": "is",
            "value": "e000000e-000b-4000-8000-00000000000b",
        }
    ]


@pytest.mark.anyio
async def test_dest_series_empty_metrics_list_is_not_refused(
    mock_vco_client: MockVcoClientFactory, interval: ApiInterval
) -> None:
    sent = await _sent(
        mock_vco_client,
        "metrics/getEdgeDestSeries",
        "e1_s_dest_destIp_1d",
        lambda a: a.get_edge_flow_series(1, interval, FlowGroupBy.DEST_IP, metrics=[]),
    )

    assert len(sent) == 1
    assert "metrics" not in sent[0]


@pytest.mark.anyio
@pytest.mark.parametrize("series", [False, True])
async def test_interval_without_end_runs_to_now(
    mock_vco_client: MockVcoClientFactory,
    monkeypatch: pytest.MonkeyPatch,
    series: bool,  # noqa: FBT001 (parametrized flag)
) -> None:
    now = datetime(2026, 1, 1, 6, 7, 13, tzinfo=UTC)
    monkeypatch.setattr(_time, "utc_now", lambda: now)
    method = "metrics/getEdgeCategory" + ("Series" if series else "Metrics")
    open_interval = ApiInterval(start=datetime(2026, 1, 1, tzinfo=UTC))

    sent = await _sent(
        mock_vco_client,
        method,
        "e1_s_category_1d" if series else "e1_m_category",
        lambda a: (a.get_edge_flow_series if series else a.get_edge_flow_metrics)(
            1, open_interval, FlowGroupBy.CATEGORY
        ),
    )

    assert sent[0]["interval"] == {
        "start": "2026-01-01T00:00:00Z",
        "end": "2026-01-01T06:10:00Z",
    }


@pytest.mark.anyio
async def test_dest_series_sends_max_samples(
    mock_vco_client: MockVcoClientFactory, interval: ApiInterval
) -> None:
    sent = await _sent(
        mock_vco_client,
        "metrics/getEdgeDestSeries",
        "e1_s_dest_destIp_1d",
        lambda a: a.get_edge_flow_series(
            1, interval, FlowGroupBy.DEST_IP, max_samples=100
        ),
    )

    assert sent[0]["maxSamples"] == 96
