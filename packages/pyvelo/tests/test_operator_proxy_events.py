from collections.abc import Callable
from typing import Any, NamedTuple

import httpx2
import pytest
from pydantic import ValidationError
from pyvelo.client import FilterError, VcoClient
from pyvelo.client.filters.translate import split
from pyvelo.client.paged import Paged
from pyvelo.client.schemas.event import GetOperatorEventsList, GetProxyEventsList
from pyvelo.core.filters import F, Filter, S, Sort

from ._type_support import JsonObject, MockVcoClientFactory, parse_json_object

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
    id_field: str
    id_param: str


CASES = [
    Case(
        "event/getOperatorEventsList",
        lambda c, r, f, s: c.get_operator_events(r, filters=f, sort=s),
        lambda **kw: GetOperatorEventsList(network_id=1, **kw),
        GetOperatorEventsList.filterable,
        "operatorUsername",
        "gateway_name",
        "gatewayName",
        "gateway_id",
        "gatewayId",
    ),
    Case(
        "event/getProxyEventsList",
        lambda c, r, f, s: c.get_proxy_events(r, filters=f, sort=s),
        lambda **kw: GetProxyEventsList(enterprise_proxy_id=1, **kw),
        GetProxyEventsList.filterable,
        "proxyUsername",
        "enterprise_name",
        "enterpriseName",
        "enterprise_id",
        "enterpriseId",
    ),
]
each_case = pytest.mark.parametrize("case", CASES, ids=["operator", "proxy"])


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
async def test_a_one_key_sort_also_sends_newest_first(
    case: Case, mock_vco_client: MockVcoClientFactory
) -> None:
    params, paged = await _read(mock_vco_client, case, sort=[S.username.asc()])
    assert params["sortBy"] == [
        {"attribute": case.username, "type": "ASC"},
        *NEWEST_FIRST,
    ]
    assert paged.filter_report is not None
    assert paged.filter_report.sort_sent == (S.username.asc(), S.event_time.desc())


@each_case
async def test_a_text_field_sorts_by_its_vco_name(
    case: Case, mock_vco_client: MockVcoClientFactory
) -> None:
    sort = [getattr(S, case.name_field).desc(), S.event_time.asc()]
    params = await _sent(mock_vco_client, case, sort=sort)
    assert params["sortBy"] == [
        {"attribute": case.name_sort, "type": "DESC"},
        {"attribute": "eventTime", "type": "ASC"},
    ]


@each_case
def test_a_second_key_without_event_time_is_refused_naming_event_time(
    case: Case,
) -> None:
    sort = [S.severity.asc(), S.message.asc()]
    with pytest.raises(
        FilterError, match=r"cannot sort.*at most 1 key besides 'event_time'"
    ):
        _ = split(None, case.spec, None, sort=sort)


@each_case
def test_a_third_sort_key_is_refused_because_pyvelo_cannot_sort_these_items(
    case: Case,
) -> None:
    sort = [S.severity.asc(), S.event.asc(), S.event_time.asc()]
    with pytest.raises(FilterError, match=r"cannot sort.*a sort on 'event' would"):
        _ = split(None, case.spec, None, sort=sort)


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


@each_case
async def test_the_id_field_goes_to_the_request_field(
    case: Case, mock_vco_client: MockVcoClientFactory
) -> None:
    params = await _sent(
        mock_vco_client, case, filters=getattr(F, case.id_field).in_([3, 4])
    )
    assert params[case.id_param] == [3, 4]
    assert "filters" not in params


@each_case
async def test_an_id_the_request_already_sets_is_not_replaced(
    case: Case, mock_vco_client: MockVcoClientFactory
) -> None:
    request = case.build(**{case.id_field: [1]})
    client = await mock_vco_client(_recording_vco([]))
    with pytest.raises(FilterError, match="already sets"):
        _ = case.read(client, request, getattr(F, case.id_field) == 3, None)


@each_case
def test_an_id_test_the_vco_cannot_take_is_refused(case: Case) -> None:
    with pytest.raises(
        FilterError, match=r"does not take 'not_in'.*Allowed: '==', 'in'"
    ):
        _ = split(getattr(F, case.id_field).not_in([3]), case.spec, None)


@each_case
def test_an_id_not_equal_is_refused_by_operator(case: Case) -> None:
    with pytest.raises(FilterError, match="does not take '!='"):
        _ = split(getattr(F, case.id_field) != 3, case.spec, None)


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


async def test_operator_request_fields_on_the_wire(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    case = CASES[0]
    request = GetOperatorEventsList(
        network_id=1, gateway_id=[3], quick_search="up", limit=10
    )
    params = await _sent(mock_vco_client, case, request)
    assert params["networkId"] == 1
    assert params["gatewayId"] == [3]
    assert params["quickSearch"] == "up"


@each_case
def test_a_refused_id_test_does_not_point_to_the_interval(case: Case) -> None:
    with pytest.raises(FilterError) as raised:
        _ = split(getattr(F, case.id_field).not_in([3]), case.spec, None)
    assert "interval" not in str(raised.value)
