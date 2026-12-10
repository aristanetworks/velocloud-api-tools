from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

import httpx2
import pytest
from pydantic import ValidationError
from pyvelo.client import VcoOperationError
from pyvelo.client.enums.event import SortingDirection
from pyvelo.client.schemas.event import (
    AlertConfigurationFilter,
    AlertFiltersAnd,
    AlertSorting,
    AlertTypeFilter,
    GetAlertsByType,
    GetEnterpriseAlertsList,
)
from pyvelo.core import ApiInterval

from ._type_support import JsonObject, MockVcoClientFactory, parse_json_object

METHOD = "enterprise/getEnterpriseAlertsList"
INTERVAL = ApiInterval(
    start=datetime(2026, 12, 1, tzinfo=UTC), end=datetime(2026, 12, 10, tzinfo=UTC)
)
EVERY_ALERT = {
    "or": [
        {"field": "enterpriseAlertConfigurationId", "operator": "isNull"},
        {"field": "enterpriseAlertConfigurationId", "operator": "isNotNull"},
    ]
}
EDGE_DOWN_LEAF = {"field": "type", "operator": "is", "value": "EDGE_DOWN"}
TYPE_TREE = {"and": [EDGE_DOWN_LEAF, EVERY_ALERT]}


def _alert(alert_id: int, alert_type: str) -> dict[str, Any]:
    return {
        "id": alert_id,
        "type": alert_type,
        "name": alert_type,
        "state": "NO_RECIPIENTS",
        "triggerTime": "2026-12-04T06:27:02.000Z",
        "enterpriseId": 1,
        "edgeId": 7,
        "edgeName": "edge-a",
        "enterpriseAlertConfigurationId": None,
    }


ALERTS = [_alert(1, "EDGE_DOWN"), _alert(2, "EDGE_UP"), _alert(3, "EDGE_DOWN")]


def _page(body: JsonObject, data: list[dict[str, Any]]) -> httpx2.Response:
    result = {"data": data, "metaData": {"more": False}}
    return httpx2.Response(
        200, json={"jsonrpc": "2.0", "id": body["id"], "result": result}
    )


def _recording_vco(
    sent: list[JsonObject], data: list[dict[str, Any]] | None = None
) -> Callable[[httpx2.Request], httpx2.Response]:
    def handler(request: httpx2.Request) -> httpx2.Response:
        body = parse_json_object(request.content)
        sent.append(body)
        return _page(body, data or [])

    return handler


def _filtering_vco(
    sent: list[JsonObject],
) -> Callable[[httpx2.Request], httpx2.Response]:
    def handler(request: httpx2.Request) -> httpx2.Response:
        body = parse_json_object(request.content)
        sent.append(body)
        params: Any = body["params"]
        wanted = params["filters"]["and"][0]["value"]
        page = [a for a in ALERTS if a["type"] == wanted][: params["limit"]]
        return _page(body, page)

    return handler


async def _sent_params(
    mock_vco_client: MockVcoClientFactory, request: GetEnterpriseAlertsList
) -> Any:
    sent: list[JsonObject] = []
    client = await mock_vco_client(_recording_vco(sent), read_only=True)
    await client.get_enterprise_alerts(request)
    assert [body["method"] for body in sent] == [METHOD]
    return sent[0]["params"]


async def test_alerts_default_sort_newest_first(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    params = await _sent_params(
        mock_vco_client, GetEnterpriseAlertsList(enterprise_id=1, interval=INTERVAL)
    )

    assert params["sortBy"] == [{"attribute": "triggerTime", "type": "DESC"}]
    assert params["enterpriseId"] == 1


async def test_alerts_sort_given_is_sent_as_given(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    sort_by = [AlertSorting(attribute="id", type_=SortingDirection.ASC)]
    params = await _sent_params(
        mock_vco_client, GetEnterpriseAlertsList(interval=INTERVAL, sort_by=sort_by)
    )

    assert params["sortBy"] == [{"attribute": "id", "type": "ASC"}]


async def test_alerts_filter_lifts_configuration_scope(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    params = await _sent_params(
        mock_vco_client,
        GetEnterpriseAlertsList(
            interval=INTERVAL,
            filters=AlertTypeFilter(operator="is", value="EDGE_DOWN"),
        ),
    )

    assert params["filters"] == TYPE_TREE


async def test_alerts_filter_naming_configuration_is_sent_as_given(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    filters = AlertFiltersAnd(
        and_=[
            AlertTypeFilter(operator="isNot", value="EDGE_DOWN"),
            AlertConfigurationFilter(operator="isNull"),
        ]
    )
    params = await _sent_params(
        mock_vco_client, GetEnterpriseAlertsList(interval=INTERVAL, filters=filters)
    )

    assert params["filters"] == {
        "and": [
            {"field": "type", "operator": "isNot", "value": "EDGE_DOWN"},
            {"field": "enterpriseAlertConfigurationId", "operator": "isNull"},
        ]
    }


async def test_alerts_no_filter_sends_no_filters(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    params = await _sent_params(
        mock_vco_client, GetEnterpriseAlertsList(interval=INTERVAL)
    )

    assert "filters" not in params
    assert "filter" not in params


def test_alerts_interval_required() -> None:
    with pytest.raises(ValidationError):
        GetEnterpriseAlertsList.model_validate({"enterpriseId": 1})


async def test_alerts_by_type_filters_on_the_vco(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    sent: list[JsonObject] = []
    client = await mock_vco_client(_filtering_vco(sent), read_only=True)

    alerts = await client.get_alerts_by_type(
        GetAlertsByType(enterprise_id=1, alert_type="EDGE_DOWN", interval=INTERVAL)
    )

    assert [body["method"] for body in sent] == [METHOD]
    params: Any = sent[0]["params"]
    assert params["filters"] == TYPE_TREE
    assert params["sortBy"] == [{"attribute": "triggerTime", "type": "DESC"}]
    assert params["enterpriseId"] == 1
    assert [a.id_ for a in alerts] == [1, 3]
    assert {a.alert_type for a in alerts} == {"EDGE_DOWN"}


async def test_alerts_by_type_collect_caps_the_alerts(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    sent: list[JsonObject] = []
    client = await mock_vco_client(_filtering_vco(sent))

    got = await client.get_alerts_by_type(
        GetAlertsByType(alert_type="EDGE_DOWN", interval=INTERVAL)
    ).collect(1)

    assert [a.id_ for a in got.items] == [1]
    assert len(sent) == 1


BFD_TYPE = "EDGE_BFD_NEIGHBOR_DOWN"
TYPE_REFUSED = (
    "API filters validation failed. Errors: wrong value type for field 'type'"
)
CONFIGURED_ONLY = {"field": "enterpriseAlertConfigurationId", "operator": "isNotNull"}
CONFIGURED = [
    _alert(10, BFD_TYPE),
    _alert(11, "EDGE_BGP_NEIGHBOR_DOWN"),
    _alert(12, BFD_TYPE),
    _alert(13, "EDGE_BGP_NEIGHBOR_DOWN"),
]


def _error(body: JsonObject, message: str) -> httpx2.Response:
    error = {"code": -32603, "message": message}
    return httpx2.Response(
        200, json={"jsonrpc": "2.0", "id": body["id"], "error": error}
    )


def _refusing_vco(
    sent: list[JsonObject], message: str = TYPE_REFUSED
) -> Callable[[httpx2.Request], httpx2.Response]:
    def handler(request: httpx2.Request) -> httpx2.Response:
        body = parse_json_object(request.content)
        sent.append(body)
        if len(sent) > 3:
            raise AssertionError("too many requests")
        params: Any = body["params"]
        if params["filters"] == CONFIGURED_ONLY:
            return _page(body, CONFIGURED)
        return _error(body, message)

    return handler


async def test_alerts_by_type_custom_type_falls_back(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    sent: list[JsonObject] = []
    client = await mock_vco_client(_refusing_vco(sent), read_only=True)

    alerts = await client.get_alerts_by_type(
        GetAlertsByType(enterprise_id=1, alert_type=BFD_TYPE, interval=INTERVAL)
    )

    assert [body["method"] for body in sent] == [METHOD, METHOD]
    first: Any = sent[0]["params"]
    second: Any = sent[1]["params"]
    assert first["filters"]["and"][0] == {
        "field": "type",
        "operator": "is",
        "value": BFD_TYPE,
    }
    assert second["filters"] == CONFIGURED_ONLY
    assert second["sortBy"] == [{"attribute": "triggerTime", "type": "DESC"}]
    assert second["enterpriseId"] == 1
    assert [a.id_ for a in alerts] == [10, 12]
    assert {a.alert_type for a in alerts} == {BFD_TYPE}


async def test_alerts_by_type_other_vco_errors_propagate(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    sent: list[JsonObject] = []
    client = await mock_vco_client(_refusing_vco(sent, "enterprise not found"))

    with pytest.raises(VcoOperationError, match="enterprise not found"):
        await client.get_alerts_by_type(
            GetAlertsByType(alert_type=BFD_TYPE, interval=INTERVAL)
        )
    assert len(sent) == 1


async def test_alerts_by_type_fallback_counts_against_budget(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    client = await mock_vco_client(_refusing_vco([]))
    paged = client.get_alerts_by_type(
        GetAlertsByType(alert_type=BFD_TYPE, interval=INTERVAL)
    )

    alerts = await paged

    assert len(alerts) == 2
    assert (paged.scanned, paged.matched) == (4, 2)
