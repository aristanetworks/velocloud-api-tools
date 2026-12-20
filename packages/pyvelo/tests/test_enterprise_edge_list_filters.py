import json
from dataclasses import replace
from typing import get_args

import pytest
from pydantic import ValidationError
from pyvelo.client import FilterError
from pyvelo.client.filters.report import QuickSearchReport
from pyvelo.client.filters.spec import Server
from pyvelo.client.filters.translate import sort_split, split
from pyvelo.client.schemas.edge_filter_spec import (
    EDGE_FILTER_FIELDS,
    EDGE_LIST_FILTER_FIELDS,
    EdgeListSortItem,
)
from pyvelo.client.schemas.enterprise import GetEnterpriseEdgeList
from pyvelo.client.vco_client import VcoClient
from pyvelo.core.filters import F, Filter, S
from pyvelo.testing import MockVcoClientFactory

from ._type_support import JsonObject, paged_rows_handler

_SPEC = GetEnterpriseEdgeList.filterable


@pytest.fixture
async def client(
    mock_vco_client: MockVcoClientFactory, sent: list[JsonObject]
) -> VcoClient:
    rows: list[JsonObject] = [
        {"id": 1, "name": "hub-a", "created": "2026-12-01T00:00:00.000Z"},
        {"id": 2, "name": "b", "created": "2026-12-02T00:00:00.000Z"},
    ]
    return await mock_vco_client(paged_rows_handler(sent, rows))


async def test_a_name_filter_reaches_the_vco_under_an_and_root(
    client: VcoClient, sent: list[JsonObject]
) -> None:
    paged = client.enterprise.get_enterprise_edge_list.where(
        filters=F.edge_name == "hub-a"
    ).send(GetEnterpriseEdgeList(enterprise_id=1))
    _ = await paged
    assert sent[0]["filters"] == {
        "and": [{"field": "name", "operator": "is", "value": "hub-a"}]
    }
    assert paged.filter_report is not None
    assert paged.filter_report.sent == (F.edge_name == "hub-a",)


async def test_a_created_bound_reaches_the_vco_as_given(
    client: VcoClient, sent: list[JsonObject]
) -> None:
    _ = await client.enterprise.get_enterprise_edge_list.where(
        filters=F.created >= "2026-12-01T00:00:00.000Z"
    ).send(GetEnterpriseEdgeList())
    assert sent[0]["filters"] == {
        "and": [
            {
                "field": "created",
                "operator": "greaterOrEquals",
                "value": "2026-12-01T00:00:00.000Z",
            }
        ]
    }


async def test_a_name_sort_is_sent_with_the_id_tie(
    client: VcoClient, sent: list[JsonObject]
) -> None:
    paged = client.enterprise.get_enterprise_edge_list.where(
        sort=[S.edge_name.asc()]
    ).send(GetEnterpriseEdgeList())
    _ = await paged
    assert sent[0]["sortBy"] == [
        {"attribute": "name", "type": "ASC"},
        {"attribute": "id", "type": "ASC"},
    ]
    assert paged.filter_report is not None
    assert paged.filter_report.sort_sent == (S.edge_name.asc(), S.edge_id.asc())


async def test_quick_search_reaches_the_vco(
    client: VcoClient, sent: list[JsonObject]
) -> None:
    paged = client.enterprise.get_enterprise_edge_list.where(quick_search="hub").send(
        GetEnterpriseEdgeList()
    )
    _ = await paged
    assert sent[0]["quickSearch"] == "hub"
    assert paged.filter_report is not None
    assert _SPEC.quick_search is not None
    assert paged.filter_report.quick_search == QuickSearchReport(
        "hub", _SPEC.quick_search.fields
    )


async def test_a_quick_search_wildcard_is_sent_escaped(
    client: VcoClient, sent: list[JsonObject]
) -> None:
    _ = await client.enterprise.get_enterprise_edge_list.where(
        quick_search="50%_hub"
    ).send(GetEnterpriseEdgeList())
    assert sent[0]["quickSearch"] == "50\\%\\_hub"


async def test_a_read_without_filters_sends_no_filter(
    client: VcoClient, sent: list[JsonObject]
) -> None:
    collected = await client.enterprise.get_enterprise_edge_list.send(
        GetEnterpriseEdgeList()
    ).collect(10)
    assert "filters" not in sent[0]
    assert [edge.id_ for edge in collected.items] == [1, 2]


def test_a_raw_filter_on_the_request_is_refused() -> None:
    with pytest.raises(ValidationError, match="filters="):
        _ = GetEnterpriseEdgeList(filters={"and": []})  # pyright: ignore[reportCallIssue]  # the refusal under test


def test_a_raw_sort_on_the_request_is_refused() -> None:
    with pytest.raises(ValidationError, match="sort="):
        _ = GetEnterpriseEdgeList.model_validate(
            {"sortBy": [{"attribute": "name", "type": "ASC"}]}
        )


def test_a_request_that_sets_quick_search_is_refused() -> None:
    with pytest.raises(ValidationError, match="quick_search="):
        _ = GetEnterpriseEdgeList(quick_search="x")  # pyright: ignore[reportCallIssue]  # the refusal under test


_SHARED_WITH_EDGES = (
    "edge_name",
    "edge_id",
    "created",
    "software_updated",
    "activation_state",
    "edge_state",
    "model_number",
    "ha_state",
)

_JOINED = [
    ("profile", "profile"),
    ("operator_profile", "operatorProfile"),
    ("analytics_mode", "analyticsMode"),
]


@pytest.mark.parametrize(("field", "vco_name"), _JOINED)
def test_a_joined_field_is_sent_at_the_top_level(field: str, vco_name: str) -> None:
    plan = split((getattr(F, field) == "x") & (F.edge_name == "a"), _SPEC, None)
    assert plan.request(GetEnterpriseEdgeList()).model_dump(by_alias=True)[
        "filters"
    ] == {
        "and": [
            {"field": vco_name, "operator": "is", "value": "x"},
            {"field": "name", "operator": "is", "value": "a"},
        ]
    }


@pytest.mark.parametrize("field", [field for field, _ in _JOINED])
def test_a_joined_field_inside_a_group_is_refused(field: str) -> None:
    with pytest.raises(FilterError, match="top level"):
        _ = split((getattr(F, field) == "x") | (F.edge_name == "a"), _SPEC, None)


def test_a_link_status_filter_reaches_the_vco() -> None:
    plan = split(F.link_status == "STABLE", _SPEC, None)
    assert plan.report.sent == (F.link_status == "STABLE",)
    assert plan.report.local == ()


def test_a_link_status_the_vco_does_not_name_is_refused() -> None:
    with pytest.raises(FilterError, match="takes one of"):
        _ = split(F.link_status == "DEAD", _SPEC, None)


def test_last_contact_is_not_sortable() -> None:
    with pytest.raises(FilterError, match="no filter field 'last_contact'"):
        _ = sort_split([S.last_contact.asc()], _SPEC)


def test_an_operator_the_vco_was_not_seen_to_honor_is_refused() -> None:
    with pytest.raises(FilterError, match="does not take 'is_null'"):
        _ = split(F.serial_number.is_null(), _SPEC, None)


def test_edge_list_fields_shared_with_edges_keep_their_declaration() -> None:
    edges = {field.name: field for field in EDGE_FILTER_FIELDS}
    listed = {field.name: field for field in EDGE_LIST_FILTER_FIELDS}
    for name in _SHARED_WITH_EDGES:
        assert replace(edges[name], ops=listed[name].ops) == listed[name]


def test_every_server_sort_name_is_an_edge_list_sort_attribute() -> None:
    names = {
        field_.sort_name or field_.where.vco_name
        for field_ in _SPEC.fields
        if field_.sort == "server" and isinstance(field_.where, Server)
    } | {
        field_.sort_name
        for field_ in _SPEC.fields
        if field_.sort == "server" and not isinstance(field_.where, Server)
    }
    arms = get_args(EdgeListSortItem.model_fields["attribute"].annotation)
    assert names == {key for arm in arms for key in get_args(arm)}


def test_a_model_number_outside_any_enum_is_sent() -> None:
    plan = split(F.model_number == "edge620", _SPEC, None)
    assert plan.report.sent == (F.model_number == "edge620",)


@pytest.mark.parametrize(
    "condition",
    [
        F.profile != "x",
        F.analytics_mode.is_not_null(),
        F.software_updated.is_not_null(),
    ],
)
def test_a_test_the_vco_was_not_seen_to_apply_is_refused(condition: Filter) -> None:
    with pytest.raises(FilterError, match="does not take"):
        _ = split(condition, _SPEC, None)


@pytest.mark.parametrize("field", ["profile", "operator_profile"])
def test_a_joined_profile_is_not_sortable(field: str) -> None:
    with pytest.raises(FilterError, match="is not sortable"):
        _ = sort_split([getattr(S, field).asc()], _SPEC)


async def test_a_between_on_created_reaches_the_wire_as_two_bounds(
    client: VcoClient, sent: list[JsonObject]
) -> None:
    low, high = "2026-12-01T00:00:00.000Z", "2026-12-02T00:00:00.000Z"
    _ = await client.enterprise.get_enterprise_edge_list.where(
        filters=F.created.between(low, high)
    ).send(GetEnterpriseEdgeList())
    assert sent[0]["filters"] == {
        "and": [
            {"field": "created", "operator": "greaterOrEquals", "value": low},
            {"field": "created", "operator": "lesserOrEquals", "value": high},
        ]
    }


def test_a_between_on_software_updated_is_sent() -> None:
    condition = F.software_updated.between(
        "2026-12-01T00:00:00Z", "2026-12-02T00:00:00Z"
    )
    assert split(condition, _SPEC, None).report.sent == (condition,)


async def test_an_ha_state_filter_is_applied_by_pyvelo(
    mock_vco_client: MockVcoClientFactory, sent: list[JsonObject]
) -> None:
    rows: list[JsonObject] = [
        {"id": 1, "name": "a", "haState": "FAILED"},
        {"id": 2, "name": "b", "haState": "READY"},
    ]
    vco = await mock_vco_client(paged_rows_handler(sent, rows))
    collected = (
        await vco.enterprise.get_enterprise_edge_list.where(
            filters=F.ha_state == "FAILED"
        )
        .send(GetEnterpriseEdgeList())
        .collect(10)
    )
    assert "haState" not in str(sent[0].get("filters"))
    assert [edge.id_ for edge in collected.items] == [1]


async def test_an_ha_state_sort_is_left_to_pyvelo(
    client: VcoClient, sent: list[JsonObject]
) -> None:
    paged = client.enterprise.get_enterprise_edge_list.where(
        sort=[S.ha_state.asc()]
    ).send(GetEnterpriseEdgeList())
    _ = await paged
    assert "ha" not in json.dumps(sent[0].get("sortBy"))
    assert paged.filter_report is not None
    assert paged.filter_report.sort_local == (S.ha_state.asc(),)
