from collections.abc import Callable
from typing import Any, NamedTuple

import httpx2
import pytest
from pydantic import ValidationError
from pyvelo.client import VcoClient
from pyvelo.client.enums.event import SortingDirection
from pyvelo.client.schemas.event import (
    GetOperatorEventsList,
    GetProxyEventsList,
    OperatorEventSorting,
    ProxyEventSorting,
)
from pyvelo.core import ApiFilter, ApiFiltersAnd

from ._type_support import JsonObject, MockVcoClientFactory, parse_json_object

NEWEST_FIRST = [{"attribute": "eventTime", "type": "DESC"}]
SEVERITY_LEAF = {"field": "severity", "operator": "is", "value": "ERROR"}


def _recording_vco(
    sent: list[JsonObject],
) -> Callable[[httpx2.Request], httpx2.Response]:
    def handler(request: httpx2.Request) -> httpx2.Response:
        body = parse_json_object(request.content)
        sent.append(body)
        result = {
            "data": [{"id": 1, "event": "GATEWAY_UP"}],
            "metaData": {"more": False},
        }
        return httpx2.Response(
            200, json={"jsonrpc": "2.0", "id": body["id"], "result": result}
        )

    return handler


type Read = Callable[[VcoClient, Any], Any]


class Case(NamedTuple):
    method: str
    read: Read
    build: Callable[..., Any]
    username: str


CASES = [
    Case(
        "event/getOperatorEventsList",
        lambda c, r: c.get_operator_events(r),
        lambda **kw: GetOperatorEventsList(network_id=1, **kw),
        "operatorUsername",
    ),
    Case(
        "event/getProxyEventsList",
        lambda c, r: c.get_proxy_events(r),
        lambda **kw: GetProxyEventsList(enterprise_proxy_id=1, **kw),
        "proxyUsername",
    ),
]
each_case = pytest.mark.parametrize("case", CASES, ids=["operator", "proxy"])


async def _sent_params(
    mock_vco_client: MockVcoClientFactory, read: Read, request: Any
) -> tuple[str, Any]:
    sent: list[JsonObject] = []
    client = await mock_vco_client(_recording_vco(sent))
    _ = await read(client, request)
    return str(sent[0]["method"]), sent[0]["params"]


@each_case
async def test_sends_list_method_newest_first_by_default(
    case: Case, mock_vco_client: MockVcoClientFactory
) -> None:
    method, params = await _sent_params(mock_vco_client, case.read, case.build())
    assert method == case.method
    assert params["sortBy"] == NEWEST_FIRST


@each_case
async def test_caller_sort_is_kept(
    case: Case, mock_vco_client: MockVcoClientFactory
) -> None:
    sort = [{"attribute": case.username, "type": "ASC"}]
    request = case.build(sort_by=sort)
    _, params = await _sent_params(mock_vco_client, case.read, request)
    assert params["sortBy"] == sort


@each_case
@pytest.mark.parametrize(
    "filters",
    [SEVERITY_LEAF, ApiFilter.model_validate(SEVERITY_LEAF), {"and": [SEVERITY_LEAF]}],
    ids=["dict-leaf", "model-leaf", "and-root"],
)
async def test_filters_are_sent_under_an_and_root(
    case: Case, filters: Any, mock_vco_client: MockVcoClientFactory
) -> None:
    request = case.build(filters=filters)
    _, params = await _sent_params(mock_vco_client, case.read, request)
    assert params["filters"] == {"and": [SEVERITY_LEAF]}


@each_case
def test_or_root_is_refused(case: Case) -> None:
    with pytest.raises(ValidationError, match="'and' group"):
        case.build(filters={"or": [SEVERITY_LEAF]})


@each_case
def test_unknown_filter_field_is_refused(case: Case) -> None:
    leaf = {"field": "edgeName", "operator": "is", "value": "x"}
    with pytest.raises(ValidationError, match="edgeName"):
        case.build(filters=leaf)


@each_case
def test_user_filter_field_names_its_replacement(case: Case) -> None:
    leaf = ApiFilter.model_validate({"field": "user", "operator": "is", "value": "a"})
    with pytest.raises(ValidationError, match=case.username):
        case.build(filters=ApiFiltersAnd(and_=[leaf]))


@each_case
def test_unknown_sort_attribute_is_refused(case: Case) -> None:
    with pytest.raises(ValidationError):
        case.build(sort_by=[{"attribute": "edgeName", "type": "DESC"}])


def test_operator_sort_model_is_accepted() -> None:
    sort = OperatorEventSorting(attribute="gatewayName", type_=SortingDirection.ASC)
    request = GetOperatorEventsList(sort_by=[sort])
    assert request.model_dump(mode="json")["sortBy"] == [
        {"attribute": "gatewayName", "type": "ASC"}
    ]


def test_proxy_sort_model_is_accepted() -> None:
    sort = ProxyEventSorting(attribute="enterpriseName", type_=SortingDirection.DESC)
    request = GetProxyEventsList(enterprise_proxy_id=1, sort_by=[sort])
    assert request.model_dump(mode="json")["sortBy"] == [
        {"attribute": "enterpriseName", "type": "DESC"}
    ]


def test_operator_sort_refuses_a_proxy_attribute() -> None:
    with pytest.raises(ValidationError):
        OperatorEventSorting.model_validate(
            {"attribute": "enterpriseName", "type": "DESC"}
        )


def test_proxy_events_need_enterprise_proxy_id() -> None:
    with pytest.raises(ValidationError):
        GetProxyEventsList()  # pyright: ignore[reportCallIssue]


async def test_operator_request_fields_on_the_wire(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    request = GetOperatorEventsList(
        network_id=1, gateway_id=[3], quick_search="up", limit=10
    )
    _, params = await _sent_params(
        mock_vco_client, lambda c, r: c.get_operator_events(r), request
    )
    assert params["networkId"] == 1
    assert params["gatewayId"] == [3]
    assert params["quickSearch"] == "up"
