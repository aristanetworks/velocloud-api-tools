import datetime as dt
from collections.abc import Callable
from operator import attrgetter
from typing import Any, cast

import httpx2
import pytest
from pydantic import MISSING
from pyvelo.client import Paged, VcoClient, VcoOperationError
from pyvelo.client.schemas.enterprise import (
    GetEnterpriseEdgeList,
    GetEnterpriseEdges,
    GetEnterpriseEdgesItem,
)
from pyvelo.client.schemas.event import (
    GetEnterpriseAlertsList,
    GetEnterpriseEvents,
    GetOperatorEventsList,
    GetProxyEventsList,
)
from pyvelo.client.schemas.firewall_log import GetFirewallLogs
from pyvelo.client.schemas.metrics import GetEdgeFlowVisibilityMetrics
from pyvelo.client.schemas.monitoring import (
    GetLinkDegradationDetails,
    GetWssLocationCreationStatus,
    LinkInsightsInterval,
)
from pyvelo.client.schemas.software_update import (
    GetFirmwareUpdatesList,
    GetSoftwareUpdatesList,
)
from pyvelo.core import ApiInterval
from pyvelo.testing import MockVcoClientFactory

from ._type_support import JsonObject, parse_json_object
from .test_edge_flow_visibility import SUMMARY_ROW, flow_row

INTERVAL = ApiInterval.model_validate(
    {"start": 1_717_200_000_000, "end": 1_717_203_600_000}
)

LINK_INTERVAL = LinkInsightsInterval(
    start=dt.datetime(2024, 6, 1, tzinfo=dt.UTC),
    end=dt.datetime(2024, 6, 2, tzinfo=dt.UTC),
)

WRAPPERS: list[tuple[str, Callable[[], Any]]] = [
    ("enterprise.get_enterprise_edges.send", GetEnterpriseEdges),
    ("enterprise.get_enterprise_edge_links.send", GetEnterpriseEdges),
    ("enterprise.get_enterprise_edge_list.send", GetEnterpriseEdgeList),
    ("event.get_enterprise_events.send", GetEnterpriseEvents),
    (
        "enterprise.get_enterprise_alerts.send",
        lambda: GetEnterpriseAlertsList(interval=INTERVAL),
    ),
    ("event.get_operator_events.send", lambda: GetOperatorEventsList(network_id=1)),
    ("event.get_proxy_events.send", lambda: GetProxyEventsList(enterprise_proxy_id=1)),
    ("software_update.get_software_updates_list.send", GetSoftwareUpdatesList),
    ("software_update.get_firmware_updates_list.send", GetFirmwareUpdatesList),
    (
        "monitoring.get_link_degradation_details.send",
        lambda: GetLinkDegradationDetails(interval=LINK_INTERVAL),
    ),
    (
        "metrics.get_edge_flow_visibility_metrics.send",
        lambda: GetEdgeFlowVisibilityMetrics(edge_id=7, interval=INTERVAL),
    ),
    (
        "monitoring.get_wss_location_creation_status.send",
        lambda: GetWssLocationCreationStatus(integration_id=1),
    ),
    ("firewall.get_firewall_logs", lambda: GetFirewallLogs(interval=INTERVAL)),
]


def degradation_request(**kwargs: Any) -> GetLinkDegradationDetails:
    return GetLinkDegradationDetails(
        interval=LINK_INTERVAL,
        **kwargs,
    )


def page_response(data: list[Any], *, more: bool = False) -> httpx2.Response:
    return httpx2.Response(
        200, json={"result": {"data": data, "metaData": {"more": more}}}
    )


@pytest.mark.parametrize(("name", "build"), WRAPPERS, ids=[n for n, _ in WRAPPERS])
async def test_wrapper_returns_paged_without_sending(
    name: str, build: Callable[[], Any], mock_vco_client: MockVcoClientFactory
) -> None:
    calls: list[httpx2.Request] = []

    def handler(request: httpx2.Request) -> httpx2.Response:
        calls.append(request)
        return page_response([])

    client = await mock_vco_client(handler)
    assert isinstance(attrgetter(name)(client)(build()), Paged)
    assert calls == []


async def test_flow_visibility_drops_summary_row_and_counts_kept(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    client = await mock_vco_client(
        lambda _r: page_response([flow_row(1), SUMMARY_ROW, flow_row(2)])
    )
    request = GetEdgeFlowVisibilityMetrics(edge_id=7, interval=INTERVAL)
    got = await client.metrics.get_edge_flow_visibility_metrics.send(request).collect(2)
    assert len(got.items) == 2
    assert not got.truncated


async def test_flow_visibility_page_size_from_max_items(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    sent: list[JsonObject] = []

    def handler(request: httpx2.Request) -> httpx2.Response:
        sent.append(cast("JsonObject", parse_json_object(request.content)["params"]))
        return page_response([])

    client = await mock_vco_client(handler)
    request = GetEdgeFlowVisibilityMetrics(edge_id=7, interval=INTERVAL)
    _ = await client.metrics.get_edge_flow_visibility_metrics.send(request).collect(5)
    assert sent[0]["limit"] == 5


async def test_wss_status_unwraps_root(mock_vco_client: MockVcoClientFactory) -> None:
    client = await mock_vco_client(lambda _r: page_response([{"a": 1}]))
    request = GetWssLocationCreationStatus(integration_id=1)
    assert await client.monitoring.get_wss_location_creation_status.send(request) == [
        {"a": 1}
    ]


async def test_degradation_details_refuses_count(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    client = await mock_vco_client(lambda _r: page_response([]))
    with pytest.raises(ValueError, match=r"get_link_degradation_details\.count"):
        _ = client.monitoring.get_link_degradation_details.send(
            degradation_request(count=True)
        )


async def test_degradation_details_refuses_prev_page_link(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    client = await mock_vco_client(lambda _r: page_response([]))
    with pytest.raises(ValueError, match="prev_page_link"):
        _ = client.monitoring.get_link_degradation_details.send(
            degradation_request(prev_page_link="back")
        )


async def test_count_link_degradation_details(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    sent: list[JsonObject] = []

    def handler(request: httpx2.Request) -> httpx2.Response:
        sent.append(cast("JsonObject", parse_json_object(request.content)["params"]))
        return httpx2.Response(200, json={"result": {"totalCount": 7}})

    client = await mock_vco_client(handler)
    assert (
        await client.monitoring.get_link_degradation_details.count_of(
            degradation_request()
        )
        == 7
    )
    assert sent[0]["_count"] is True


async def test_count_link_degradation_details_without_total(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    client = await mock_vco_client(
        lambda _r: httpx2.Response(200, json={"result": {"data": []}})
    )
    with pytest.raises(VcoOperationError):
        _ = await client.monitoring.get_link_degradation_details.count_of(
            degradation_request()
        )


async def test_paged_reads_portal_paginated_at_read_time(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    client = await mock_vco_client(lambda _r: page_response([]))
    seen: list[str] = []
    real = client.portal_paginated

    def spy(method: str, request: Any, item_type: Any) -> Any:
        seen.append(method)
        return real(method, request, item_type)

    pending = client.enterprise.get_enterprise_edges.send(GetEnterpriseEdges())
    vars(client)["portal_paginated"] = spy
    _ = await pending
    assert seen == ["enterprise/getEnterpriseEdges"]


async def test_read_only_client_reads(mock_vco_client: MockVcoClientFactory) -> None:
    client: VcoClient = await mock_vco_client(
        lambda _r: page_response([{"id": 1, "name": "Edge 1"}]), read_only=True
    )
    edges = await client.enterprise.get_enterprise_edges.send(GetEnterpriseEdges())
    assert [e.id_ for e in edges] == [1]


def test_degradation_request_default_limit_is_unset() -> None:
    assert degradation_request().limit is MISSING


async def test_paged_passes_scan_budget(mock_vco_client: MockVcoClientFactory) -> None:
    calls: list[httpx2.Request] = []

    def handler(request: httpx2.Request) -> httpx2.Response:
        calls.append(request)
        return httpx2.Response(
            200,
            json={
                "result": {
                    "data": [{"id": 1, "name": "E"}] * 2,
                    "metaData": {"more": True, "nextPageLink": f"c{len(calls)}"},
                }
            },
        )

    client = await mock_vco_client(handler)
    paged = client.paged(
        "enterprise/getEnterpriseEdges",
        GetEnterpriseEdges(),
        GetEnterpriseEdgesItem,
        scan_budget=3,
    )
    assert len([x async for x in paged]) == 4
    assert len(calls) == 2
    assert paged.truncated_reason == "scan_budget"


@pytest.mark.parametrize(
    ("field", "value"), [("count", True), ("prev_page_link", "back")]
)
async def test_edge_reads_refuse_what_a_paged_read_does_not_read(
    mock_vco_client: MockVcoClientFactory, field: str, value: object
) -> None:
    client = await mock_vco_client(lambda _r: page_response([]))
    edge_list = GetEnterpriseEdgeList(enterprise_id=1).model_copy(update={field: value})
    if field == "prev_page_link":
        edges = GetEnterpriseEdges(enterprise_id=1).model_copy(update={field: value})
        with pytest.raises(ValueError, match=field):
            _ = client.enterprise.get_enterprise_edges.send(edges)
    with pytest.raises(ValueError, match=field):
        _ = client.enterprise.get_enterprise_edge_list.send(edge_list)
