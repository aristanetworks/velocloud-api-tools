from collections.abc import Callable
from typing import Any, NamedTuple

import httpx2
import pytest
from pydantic import ValidationError
from pyvelo.client import FilterError, VcoClient
from pyvelo.client.filters.report import QuickSearchReport
from pyvelo.client.filters.translate import split
from pyvelo.client.paged import Paged
from pyvelo.client.schemas.event import GetOperatorEventsList, GetProxyEventsList
from pyvelo.core.filters import F, Filter, S, Sort
from pyvelo.testing import MockVcoClientFactory

from ._type_support import JsonObject, parse_json_object

NEWEST_FIRST = [{"attribute": "eventTime", "type": "DESC"}]


def _recording_vco(
    sent: list[JsonObject],
) -> Callable[[httpx2.Request], httpx2.Response]:
    def handler(request: httpx2.Request) -> httpx2.Response:
        body = parse_json_object(request.content)
        assert len(sent) < 5
        sent.append(body)
        result = {
            "data": [{"id": 1, "event": "GATEWAY_UP"}],
            "metaData": {"more": False},
        }
        return httpx2.Response(
            200, json={"jsonrpc": "2.0", "id": body["id"], "result": result}
        )

    return handler


type Read = Callable[[VcoClient, Any, Filter | None, Sort | None], Any]


class Case(NamedTuple):
    method: str
    read: Read
    build: Callable[..., Any]
    spec: Any
    username: str
    name_field: str
    name_sort: str


OPERATOR = Case(
    "event/getOperatorEventsList",
    lambda c, r, f, s: c.event.get_operator_events.where(filters=f, sort=s).send(r),
    lambda **kw: GetOperatorEventsList(network_id=1, **kw),
    GetOperatorEventsList.filterable,
    "operatorUsername",
    "gateway_name",
    "gatewayName",
)
PROXY = Case(
    "event/getProxyEventsList",
    lambda c, r, f, s: c.event.get_proxy_events.where(filters=f, sort=s).send(r),
    lambda **kw: GetProxyEventsList(enterprise_proxy_id=1, **kw),
    GetProxyEventsList.filterable,
    "proxyUsername",
    "enterprise_name",
    "enterpriseName",
)
each_case = pytest.mark.parametrize(
    "case", [OPERATOR, PROXY], ids=["operator", "proxy"]
)


async def _read(
    mock_vco_client: MockVcoClientFactory,
    case: Case,
    request: Any = None,
    *,
    filters: Filter | None = None,
    sort: Sort | None = None,
) -> tuple[JsonObject, Paged[Any]]:
    sent: list[JsonObject] = []
    client = await mock_vco_client(_recording_vco(sent))
    paged = case.read(client, request or case.build(), filters, sort)
    _ = await paged.collect(10)
    assert sent[0]["method"] == case.method
    params = sent[0]["params"]
    assert isinstance(params, dict)
    return params, paged


async def _sent(
    mock_vco_client: MockVcoClientFactory,
    case: Case,
    request: Any = None,
    *,
    filters: Filter | None = None,
    sort: Sort | None = None,
) -> JsonObject:
    params, _ = await _read(mock_vco_client, case, request, filters=filters, sort=sort)
    return params


@each_case
async def test_sends_list_method_newest_first_by_default(
    case: Case, mock_vco_client: MockVcoClientFactory
) -> None:
    params = await _sent(mock_vco_client, case)
    assert params["sortBy"] == NEWEST_FIRST
    assert "filters" not in params


@each_case
async def test_a_filtered_read_reports_the_newest_first_it_sends(
    case: Case, mock_vco_client: MockVcoClientFactory
) -> None:
    _, paged = await _read(mock_vco_client, case, filters=F.severity == "ERROR")
    assert paged.filter_report is not None
    assert paged.filter_report.sort_sent == (S.event_time.desc(),)


@each_case
async def test_a_read_with_neither_filter_nor_sort_reports_newest_first(
    case: Case, mock_vco_client: MockVcoClientFactory
) -> None:
    _, paged = await _read(mock_vco_client, case)
    assert paged.filter_report is not None
    assert paged.filter_report.sort_sent == (S.event_time.desc(),)


@each_case
async def test_an_event_time_sort_is_sent_alone(
    case: Case, mock_vco_client: MockVcoClientFactory
) -> None:
    params, paged = await _read(mock_vco_client, case, sort=[S.event_time.asc()])
    assert params["sortBy"] == [{"attribute": "eventTime", "type": "ASC"}]
    assert paged.filter_report is not None
    assert paged.filter_report.sort_sent == (S.event_time.asc(),)


@each_case
def test_a_sort_on_another_field_is_refused_naming_event_time(case: Case) -> None:
    for field in ("severity", "event", "username", "message", case.name_field):
        with pytest.raises(FilterError, match=r"not sortable.*event_time"):
            _ = split(None, case.spec, None, sort=[getattr(S, field).asc()])


@each_case
async def test_a_single_condition_is_sent_under_an_and_root(
    case: Case, mock_vco_client: MockVcoClientFactory
) -> None:
    params = await _sent(mock_vco_client, case, filters=F.severity == "ERROR")
    assert params["filters"] == {
        "and": [{"field": "severity", "operator": "is", "value": "ERROR"}]
    }


@each_case
async def test_an_or_is_nested_under_the_and_root(
    case: Case, mock_vco_client: MockVcoClientFactory
) -> None:
    params = await _sent(
        mock_vco_client, case, filters=(F.severity == "ERROR") | (F.severity == "INFO")
    )
    assert params["filters"] == {
        "and": [
            {
                "or": [
                    {"field": "severity", "operator": "is", "value": "ERROR"},
                    {"field": "severity", "operator": "is", "value": "INFO"},
                ]
            }
        ]
    }


@each_case
async def test_username_is_sent_as_the_vco_username(
    case: Case, mock_vco_client: MockVcoClientFactory
) -> None:
    params = await _sent(mock_vco_client, case, filters=F.username == "ops@example.com")
    assert params["filters"] == {
        "and": [{"field": case.username, "operator": "is", "value": "ops@example.com"}]
    }


@each_case
async def test_a_text_field_is_sent_as_its_vco_name(
    case: Case, mock_vco_client: MockVcoClientFactory
) -> None:
    condition = getattr(F, case.name_field).contains("x")
    params = await _sent(mock_vco_client, case, filters=condition)
    assert params["filters"] == {
        "and": [{"field": case.name_sort, "operator": "contains", "value": "x"}]
    }


async def test_the_gateway_id_goes_to_the_request_field(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    params = await _sent(mock_vco_client, OPERATOR, filters=F.gateway_id.in_([3, 4]))
    assert params["gatewayId"] == [3, 4]
    assert "filters" not in params


async def test_an_id_the_request_already_sets_is_not_replaced(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    request = OPERATOR.build(gateway_id=[1])
    client = await mock_vco_client(_recording_vco([]))
    with pytest.raises(FilterError, match="already sets"):
        _ = OPERATOR.read(client, request, F.gateway_id == 3, None)


def test_an_id_test_the_vco_cannot_take_is_refused() -> None:
    with pytest.raises(
        FilterError, match=r"does not take 'not_in'.*Allowed: '==', 'in'"
    ):
        _ = split(F.gateway_id.not_in([3]), OPERATOR.spec, None)


def test_the_enterprise_of_a_proxy_read_is_not_a_filter_field() -> None:
    with pytest.raises(FilterError, match="no filter field 'enterprise_id'"):
        _ = split(F.enterprise_id == 3, GetProxyEventsList.filterable, None)


def test_an_id_not_equal_is_refused_by_operator() -> None:
    with pytest.raises(FilterError, match="does not take '!='"):
        _ = split(F.gateway_id != 3, OPERATOR.spec, None)


@each_case
def test_a_condition_the_vco_cannot_take_is_refused_on_untyped_items(
    case: Case,
) -> None:
    with pytest.raises(FilterError, match="LIKE patterns") as raised:
        _ = split(F.message.contains("wan_1"), case.spec, None)
    assert "cannot test the items" in str(raised.value)
    assert "dropping a wildcard" in str(raised.value)
    assert "Filter on fields the VCO filters" not in str(raised.value)


@each_case
def test_an_event_time_condition_is_refused_on_untyped_items(case: Case) -> None:
    with pytest.raises(FilterError, match="'interval' for time"):
        _ = split(F.event_time >= "2026-12-01T00:00:00Z", case.spec, None)


@each_case
def test_the_refusal_names_the_fields_the_vco_takes(case: Case) -> None:
    with pytest.raises(FilterError, match="'severity'"):
        _ = split(F.event_time >= "2026-12-01T00:00:00Z", case.spec, None)


@each_case
def test_user_is_not_a_filter_field(case: Case) -> None:
    with pytest.raises(FilterError, match="no filter field 'user'"):
        _ = split(F.user == "a", case.spec, None)


@each_case
def test_an_edge_field_is_not_a_filter_field(case: Case) -> None:
    with pytest.raises(FilterError, match="no filter field 'edge_name'"):
        _ = split(F.edge_name == "a", case.spec, None)


@each_case
def test_a_raw_filter_on_the_request_is_refused(case: Case) -> None:
    leaf = {"field": "severity", "operator": "is", "value": "ERROR"}
    with pytest.raises(ValidationError, match="filters="):
        _ = case.build(filters={"and": [leaf]})


@each_case
def test_a_raw_sort_on_the_request_is_refused(case: Case) -> None:
    with pytest.raises(ValidationError, match="sort="):
        _ = case.build(sort_by=[{"attribute": case.username, "type": "ASC"}])


def test_proxy_events_need_enterprise_proxy_id() -> None:
    with pytest.raises(ValidationError):
        GetProxyEventsList()  # pyright: ignore[reportCallIssue]


def test_proxy_events_refuse_a_list_of_enterprises() -> None:
    with pytest.raises(ValidationError, match="enterprise_id"):
        _ = GetProxyEventsList.model_validate(
            {"enterprise_proxy_id": 1, "enterprise_id": [7]}
        )


async def test_operator_request_fields_on_the_wire(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    sent: list[JsonObject] = []
    client = await mock_vco_client(_recording_vco(sent))
    request = GetOperatorEventsList(network_id=1, gateway_id=[3], limit=10)
    _ = (
        await client.event.get_operator_events.where(quick_search="up")
        .send(request)
        .collect(10)
    )
    params = sent[0]["params"]
    assert isinstance(params, dict)
    assert params["networkId"] == 1
    assert params["gatewayId"] == [3]
    assert params["quickSearch"] == "up"


def test_a_refused_id_test_does_not_point_to_the_interval() -> None:
    with pytest.raises(FilterError) as raised:
        _ = split(F.gateway_id.not_in([3]), OPERATOR.spec, None)
    assert "interval" not in str(raised.value)


@pytest.mark.parametrize(
    ("read_name", "request_"),
    [
        ("get_operator_events", GetOperatorEventsList(network_id=1)),
        ("get_proxy_events", GetProxyEventsList(enterprise_proxy_id=1)),
    ],
    ids=["operator", "proxy"],
)
async def test_quick_search_is_sent_and_reported(
    read_name: str,
    request_: GetOperatorEventsList | GetProxyEventsList,
    mock_vco_client: MockVcoClientFactory,
) -> None:
    sent: list[JsonObject] = []
    client = await mock_vco_client(_recording_vco(sent))
    paged = getattr(client.event, read_name).where(quick_search="gw").send(request_)
    _ = await paged.collect(10)
    params = sent[0]["params"]
    assert isinstance(params, dict)
    assert params["quickSearch"] == "gw"
    assert paged.filter_report is not None
    quick = request_.filterable.quick_search
    assert quick is not None
    assert paged.filter_report.quick_search == QuickSearchReport("gw", quick.fields)
