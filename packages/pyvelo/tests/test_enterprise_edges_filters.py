import json
from typing import Any, cast, get_args

import httpx2
import pytest
from pydantic import ValidationError
from pyvelo.client import FilterError
from pyvelo.client.enums.edge import EdgeField, EdgeServiceState
from pyvelo.client.filters.report import QuickSearchReport
from pyvelo.client.filters.spec import Server
from pyvelo.client.filters.translate import sort_split, split
from pyvelo.client.schemas.edge_filter_spec import EVERY_EDGE_STATE, EdgeSortItem
from pyvelo.client.schemas.enterprise import EDGE_LINK_FILTERS, GetEnterpriseEdges
from pyvelo.client.vco_client import VcoClient
from pyvelo.core.filters import F, Filter, S
from pyvelo.testing import MockVcoClientFactory

from ._type_support import JsonObject, parse_json_object

_MAX_CALLS = 5


@pytest.fixture
def sent() -> list[dict[str, Any]]:
    return []


@pytest.fixture
def rows() -> list[dict[str, Any]]:
    return [
        {
            "id": 1,
            "name": "a",
            "logicalId": "0000000a-0000-0000-0000-00000000000a",
            "edgeState": "CONNECTED",
            "serviceState": "IN_SERVICE",
        },
        {
            "id": 2,
            "name": "b",
            "edgeState": "OFFLINE",
            "serviceState": "OUT_OF_SERVICE",
        },
        {"id": 3, "name": "b_1", "edgeState": "CONNECTED", "haState": "READY"},
        {"id": 4, "name": "bx1", "edgeState": "CONNECTED"},
    ]


@pytest.fixture
async def client(
    mock_vco_client: MockVcoClientFactory,
    sent: list[dict[str, Any]],
    rows: list[dict[str, Any]],
) -> VcoClient:
    def handler(request: httpx2.Request) -> httpx2.Response:
        body: JsonObject = parse_json_object(request.content)
        assert len(sent) < _MAX_CALLS
        sent.append(cast("dict[str, Any]", body["params"]))
        result = {"data": rows, "metaData": {"more": False}}
        return httpx2.Response(
            200, json={"jsonrpc": "2.0", "id": body["id"], "result": result}
        )

    return await mock_vco_client(handler)


async def test_a_read_without_filters_sends_and_reports_the_default(
    client: VcoClient, sent: list[dict[str, Any]]
) -> None:
    paged = client.enterprise.get_enterprise_edges.send(
        GetEnterpriseEdges(enterprise_id=1)
    )
    _ = await paged.collect(10)
    assert sent[0]["filters"] == {
        "field": "edgeState",
        "operator": "isNot",
        "value": "NEVER_ACTIVATED",
    }
    assert paged.filter_report is not None
    assert paged.filter_report.sent == (F.edge_state != "NEVER_ACTIVATED",)


async def test_every_edge_state_sends_both_halves_and_no_default(
    client: VcoClient, sent: list[dict[str, Any]]
) -> None:
    _ = (
        await client.enterprise.get_enterprise_edges.where(filters=EVERY_EDGE_STATE)
        .send(GetEnterpriseEdges())
        .collect(10)
    )
    assert sent[0]["filters"] == {
        "or": [
            {"field": "edgeState", "operator": "is", "value": "NEVER_ACTIVATED"},
            {"field": "edgeState", "operator": "isNot", "value": "NEVER_ACTIVATED"},
        ]
    }


async def test_service_state_is_applied_here_and_its_field_is_needed(
    client: VcoClient, sent: list[dict[str, Any]]
) -> None:
    paged = client.enterprise.get_enterprise_edges.where(
        filters=F.service_state == "IN_SERVICE"
    ).send(GetEnterpriseEdges(fields_needed=[EdgeField.ID]))
    collected = await paged.collect(10)
    assert "serviceState" in sent[0]["fieldsNeeded"]
    assert [e.id_ for e in collected.items] == [1]
    assert all(e.service_state == EdgeServiceState.IN_SERVICE for e in collected.items)
    assert paged.filter_report is not None
    assert paged.filter_report.local == (F.service_state == "IN_SERVICE",)


async def test_a_needed_field_already_asked_for_is_not_added_twice(
    client: VcoClient, sent: list[dict[str, Any]]
) -> None:
    request = GetEnterpriseEdges(fields_needed=[EdgeField.SERVICE_STATE])
    _ = (
        await client.enterprise.get_enterprise_edges.where(
            filters=F.service_state == "IN_SERVICE"
        )
        .send(request)
        .collect(10)
    )
    assert sent[0]["fieldsNeeded"] == ["serviceState"]
    assert request.fields_needed == [EdgeField.SERVICE_STATE]


async def test_ha_state_never_reaches_the_vco(
    client: VcoClient, sent: list[dict[str, Any]]
) -> None:
    collected = (
        await client.enterprise.get_enterprise_edges.where(
            filters=F.ha_state == "READY"
        )
        .send(GetEnterpriseEdges())
        .collect(10)
    )
    assert "haState" not in json.dumps(sent[0].get("filters"))
    assert [e.id_ for e in collected.items] == [3]


async def test_a_like_wildcard_is_matched_here(
    client: VcoClient, sent: list[dict[str, Any]]
) -> None:
    paged = client.enterprise.get_enterprise_edges.where(
        filters=F.edge_name.contains("b_1")
    ).send(GetEnterpriseEdges())
    collected = await paged.collect(10)
    assert "b_1" not in json.dumps(sent[0].get("filters"))
    assert [e.id_ for e in collected.items] == [3]
    assert paged.filter_report is not None
    assert paged.filter_report.local == (F.edge_name.contains("b_1"),)


@pytest.mark.parametrize(
    "text",
    [
        F.edge_name == "A",
        F.edge_name.in_(["A"]),
        F.edge_logical_id == "0000000A-0000-0000-0000-00000000000A",
    ],
)
async def test_text_equality_tested_here_ignores_case_as_the_vcos_does(
    client: VcoClient, text: Filter
) -> None:
    paged = client.enterprise.get_enterprise_edges.where(
        filters=text | (F.service_state == "OUT_OF_SERVICE")
    ).send(GetEnterpriseEdges())
    assert [e.id_ for e in await paged] == [1, 2]


async def test_text_inequality_tested_here_ignores_case(client: VcoClient) -> None:
    paged = client.enterprise.get_enterprise_edges.where(
        filters=(F.edge_name != "A") & (F.service_state == "IN_SERVICE")
        | F.edge_name.not_in(["B"]) & (F.service_state == "OUT_OF_SERVICE")
        | (F.ha_state == "READY")
    ).send(GetEnterpriseEdges())
    assert [e.id_ for e in await paged] == [3]


async def test_edge_id_goes_to_the_vco_id_field(
    client: VcoClient, sent: list[dict[str, Any]]
) -> None:
    _ = (
        await client.enterprise.get_enterprise_edges.where(
            filters=F.edge_id.in_([1, 2])
        )
        .send(GetEnterpriseEdges())
        .collect(10)
    )
    assert {"field": "id", "operator": "in", "value": [1, 2]} in sent[0]["filters"][
        "and"
    ]


async def test_sort_sends_vco_keys_in_order(
    client: VcoClient, sent: list[dict[str, Any]]
) -> None:
    paged = client.enterprise.get_enterprise_edges.where(
        sort=[S.edge_state.asc(), S.edge_name.desc()]
    ).send(GetEnterpriseEdges())
    _ = await paged.collect(10)
    assert sent[0]["sortBy"] == [
        {"attribute": "edgeState", "type": "ASC"},
        {"attribute": "name", "type": "DESC"},
    ]
    assert paged.filter_report is not None
    assert paged.filter_report.sort_sent == (S.edge_state.asc(), S.edge_name.desc())


async def test_a_client_sort_key_orders_the_rows_here(
    client: VcoClient, sent: list[dict[str, Any]]
) -> None:
    paged = client.enterprise.get_enterprise_edges.where(
        sort=[S.ha_state.asc(), S.edge_id.desc()]
    ).send(GetEnterpriseEdges())
    got = await paged
    assert "sortBy" not in sent[0]
    assert [e.id_ for e in got] == [3, 4, 2, 1]
    assert paged.filter_report is not None
    assert paged.filter_report.sort_local == (S.ha_state.asc(), S.edge_id.desc())


async def test_a_mixed_sort_with_needed_fields_reads_every_sort_key(
    client: VcoClient, sent: list[dict[str, Any]]
) -> None:
    _ = await client.enterprise.get_enterprise_edges.where(
        sort=[S.build_number.asc(), S.service_state.asc()]
    ).send(GetEnterpriseEdges(fields_needed=[EdgeField.ID]))
    assert sent[0]["sortBy"] == [{"attribute": "buildNumber", "type": "ASC"}]
    assert sent[0]["fieldsNeeded"] == ["id", "buildNumber", "serviceState"]


async def test_a_mixed_sort_on_edge_id_with_needed_fields_reads_the_id(
    client: VcoClient, sent: list[dict[str, Any]]
) -> None:
    got = await client.enterprise.get_enterprise_edges.where(
        sort=[S.service_state.asc(), S.edge_id.desc()]
    ).send(GetEnterpriseEdges(fields_needed=[EdgeField.NAME]))
    assert sent[0]["fieldsNeeded"] == ["name", "serviceState", "id"]
    assert [e.id_ for e in got] == [1, 2, 4, 3]


async def test_an_any_mixing_edge_id_with_needed_fields_reads_the_id(
    client: VcoClient, sent: list[dict[str, Any]]
) -> None:
    got = await client.enterprise.get_enterprise_edges.where(
        filters=(F.edge_id == 4) | (F.service_state == "IN_SERVICE")
    ).send(GetEnterpriseEdges(fields_needed=[EdgeField.NAME]))
    assert sent[0]["fieldsNeeded"] == ["name", "id", "serviceState"]
    assert {e.id_ for e in got} == {1, 4}


async def test_an_edge_state_condition_replaces_the_default_and_is_reported(
    client: VcoClient, sent: list[dict[str, Any]]
) -> None:
    paged = client.enterprise.get_enterprise_edges.where(
        filters=F.edge_state == "OFFLINE"
    ).send(GetEnterpriseEdges())
    _ = await paged
    assert sent[0]["filters"] == {
        "field": "edgeState",
        "operator": "is",
        "value": "OFFLINE",
    }
    assert paged.filter_report is not None
    assert paged.filter_report.sent == (F.edge_state == "OFFLINE",)


async def test_the_request_is_left_unchanged(client: VcoClient) -> None:
    request = GetEnterpriseEdges(fields_needed=[EdgeField.ID])
    _ = await client.enterprise.get_enterprise_edges.where(
        filters=F.service_state == "IN_SERVICE", sort=[S.edge_name.asc()]
    ).send(request)
    assert request.filters is GetEnterpriseEdges().filters
    assert request.sort_by is GetEnterpriseEdges().sort_by
    assert request.fields_needed == [EdgeField.ID]


def test_a_raw_filter_on_the_request_is_refused() -> None:
    with pytest.raises(ValidationError, match="filters="):
        _ = GetEnterpriseEdges.model_validate(
            {"filters": {"field": "name", "operator": "is", "value": "a"}}
        )


def test_a_raw_sort_on_the_request_is_refused() -> None:
    with pytest.raises(ValidationError, match="sort="):
        _ = GetEnterpriseEdges.model_validate(
            {"sortBy": [{"attribute": "name", "type": "ASC"}]}
        )


def test_activation_state_takes_no_null_test() -> None:
    with pytest.raises(FilterError, match="does not take 'is_not_null'"):
        _ = split(F.activation_state.is_not_null(), GetEnterpriseEdges.filterable, None)


def test_sorting_on_the_logical_id_is_refused() -> None:
    with pytest.raises(FilterError, match="is not sortable"):
        _ = sort_split([S.edge_logical_id.asc()], GetEnterpriseEdges.filterable)


def test_every_server_sort_name_is_an_edge_sort_attribute() -> None:
    names = {
        field_.where.vco_name
        for field_ in GetEnterpriseEdges.filterable.fields
        if field_.sort == "server" and isinstance(field_.where, Server)
    }
    assert names == set(get_args(EdgeSortItem.model_fields["attribute"].annotation))
    assert GetEnterpriseEdges.filterable.max_sort_keys == len(names)


async def test_quick_search_is_sent_escaped_and_reported_as_given(
    client: VcoClient, sent: list[dict[str, Any]]
) -> None:
    paged = client.enterprise.get_enterprise_edges.where(quick_search="50%_hub").send(
        GetEnterpriseEdges(enterprise_id=1)
    )
    _ = await paged
    assert sent[0]["quickSearch"] == "50\\%\\_hub"
    assert paged.filter_report is not None
    quick = GetEnterpriseEdges.filterable.quick_search
    assert quick is not None
    assert paged.filter_report.quick_search == QuickSearchReport(
        "50%_hub", quick.fields
    )


def test_a_request_that_sets_quick_search_is_refused() -> None:
    with pytest.raises(ValidationError, match="quick_search="):
        _ = GetEnterpriseEdges(enterprise_id=1, quick_search="x")  # pyright: ignore[reportCallIssue]  # the refusal under test


def test_edge_links_have_no_quick_search() -> None:
    assert EDGE_LINK_FILTERS.quick_search_schema() is None
    with pytest.raises(FilterError, match="quick search"):
        _ = split(None, EDGE_LINK_FILTERS, None, quick_search="x")
