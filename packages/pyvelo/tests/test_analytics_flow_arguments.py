from __future__ import annotations

from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, cast, final

import pytest
from pyvelo.analytics.analytics import Analytics
from pyvelo.analytics.enums import FlowGroupBy, FlowMetric
from pyvelo.core import ApiInterval

if TYPE_CHECKING:
    from collections.abc import Sequence

    from pyvelo.client.protocol import VcoClientProtocol

DESTINATIONS = (FlowGroupBy.DEST_IP, FlowGroupBy.DEST_FQDN, FlowGroupBy.DEST_DOMAIN)
LIMITLESS_SERIES = (FlowGroupBy.APP, FlowGroupBy.SOURCE, *DESTINATIONS)

REFUSED: list[tuple[bool, FlowGroupBy, str, Any]] = [
    (False, FlowGroupBy.APP_LINK, "limit", 5),
    (False, FlowGroupBy.APP_LINK, "sort", FlowMetric.BYTES_RX),
    (False, FlowGroupBy.APP_LINK, "filter_values", [1]),
    (True, FlowGroupBy.APP_LINK, "limit", 5),
    (True, FlowGroupBy.APP_LINK, "sort", FlowMetric.BYTES_RX),
    (True, FlowGroupBy.APP_LINK, "max_samples", 10),
    *((True, group_by, "limit", 5) for group_by in LIMITLESS_SERIES),
    *((True, group_by, "metrics", [FlowMetric.BYTES_RX]) for group_by in DESTINATIONS),
]


@pytest.fixture
def interval() -> ApiInterval:
    return ApiInterval(start=datetime(2026, 1, 1, tzinfo=UTC))


@final
class FlowStub:
    def __init__(self) -> None:
        self.requests: list[object] = []

    @property
    def protocol(self) -> VcoClientProtocol:
        return cast("VcoClientProtocol", cast("object", self))

    async def get_edge_category_series(self, request: object) -> Sequence[object]:
        self.requests.append(request)
        return []

    async def get_edge_dest_series(self, request: object) -> Sequence[object]:
        self.requests.append(request)
        return []

    async def get_edge_app_link_series(self, request: object) -> Sequence[object]:
        self.requests.append(request)
        return []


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
    analytics = Analytics(client.protocol)
    method = (
        analytics.get_edge_flow_series if series else analytics.get_edge_flow_metrics
    )

    with pytest.raises(
        ValueError, match=f"^{argument} is not sent for group_by={group_by.value}:"
    ):
        _ = await method(1, interval, group_by, **{argument: value})

    assert client.requests == []


@pytest.mark.anyio
async def test_refusal_message_is_exact(interval: ApiInterval) -> None:
    analytics = Analytics(FlowStub().protocol)

    with pytest.raises(ValueError, match=r"leave it out$") as raised:
        _ = await analytics.get_edge_flow_series(
            1, interval, FlowGroupBy.DEST_IP, limit=5
        )

    assert str(raised.value) == (
        "limit is not sent for group_by=destIp: the VCO ignores it for this grouping, "
        "so the result would not reflect it; leave it out"
    )


@pytest.mark.anyio
async def test_category_series_keeps_limit(interval: ApiInterval) -> None:
    client = FlowStub()

    _ = await Analytics(client.protocol).get_edge_flow_series(
        1, interval, FlowGroupBy.CATEGORY, limit=5
    )

    assert getattr(client.requests[0], "limit") == 5  # noqa: B009


@pytest.mark.anyio
async def test_app_link_series_keeps_filter_values(interval: ApiInterval) -> None:
    client = FlowStub()

    _ = await Analytics(client.protocol).get_edge_flow_series(
        1, interval, FlowGroupBy.APP_LINK, filter_values=[7]
    )

    assert getattr(client.requests[0], "links") == [7]  # noqa: B009


@pytest.mark.anyio
async def test_dest_series_empty_metrics_list_is_not_refused(
    interval: ApiInterval,
) -> None:
    client = FlowStub()

    _ = await Analytics(client.protocol).get_edge_flow_series(
        1, interval, FlowGroupBy.DEST_IP, metrics=[]
    )

    assert len(client.requests) == 1
