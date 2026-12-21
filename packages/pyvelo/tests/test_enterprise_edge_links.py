from collections.abc import Callable
from typing import Any, cast

import httpx2
import pytest
from pyvelo.client import FilterError
from pyvelo.client.enums.edge import EdgeField, GetEdgesWith, LinkState
from pyvelo.client.schemas import EnterpriseEdgeLink
from pyvelo.client.schemas.enterprise import GetEnterpriseEdges
from pyvelo.client.vco_client import VcoClient
from pyvelo.core.filters import F, S
from pyvelo.testing import MockVcoClientFactory

from ._type_support import JsonObject, parse_json_object


def _edge(id_: int, links: list[dict[str, Any]] | None) -> dict[str, Any]:
    return {"id": id_, "name": f"edge-{id_}", "links": links}


def _vco(
    sent: list[JsonObject], rows: list[dict[str, Any]]
) -> Callable[[httpx2.Request], httpx2.Response]:
    def handler(request: httpx2.Request) -> httpx2.Response:
        body = parse_json_object(request.content)
        sent.append(body)
        result = {"data": rows, "metaData": {"more": False}}
        return httpx2.Response(
            200, json={"jsonrpc": "2.0", "id": body["id"], "result": result}
        )

    return handler


async def _read(
    mock_vco_client: MockVcoClientFactory,
    request: GetEnterpriseEdges,
    rows: list[dict[str, Any]] | None = None,
) -> tuple[Any, list[EnterpriseEdgeLink]]:
    sent: list[JsonObject] = []
    client = await mock_vco_client(_vco(sent, rows or []))
    got = await client.enterprise.get_enterprise_edge_links.send(request)
    assert sent[0]["method"] == "enterprise/getEnterpriseEdges"
    return sent[0]["params"], got


async def test_edge_links_requests_links(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    params, _ = await _read(mock_vco_client, GetEnterpriseEdges(enterprise_id=1))
    assert params["with"] == ["links"]
    assert params["enterpriseId"] == 1

    request = GetEnterpriseEdges(with_=[GetEdgesWith.SITE])
    params, _ = await _read(mock_vco_client, request)
    assert sorted(params["with"]) == ["links", "site"]
    assert request.with_ == [GetEdgesWith.SITE]

    request = GetEnterpriseEdges(with_=[GetEdgesWith.LINKS])
    params, _ = await _read(mock_vco_client, request)
    assert params["with"] == ["links"]


async def test_edge_links_yields_edge_and_link(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    rows = [
        _edge(1, [{"id": 11}, {"id": 12}]),
        _edge(2, []),
        _edge(3, None),
        {"id": 4, "name": "edge-4"},
        _edge(5, [{"id": 51}]),
    ]
    _, got = await _read(mock_vco_client, GetEnterpriseEdges(), rows)
    assert [(item.edge.id_, item.link.id_) for item in got] == [
        (1, 11),
        (1, 12),
        (5, 51),
    ]
    assert all(isinstance(item, EnterpriseEdgeLink) for item in got)
    assert got[0].edge is got[1].edge


@pytest.fixture
def sent() -> list[dict[str, Any]]:
    return []


@pytest.fixture
async def client(
    mock_vco_client: MockVcoClientFactory, sent: list[dict[str, Any]]
) -> VcoClient:
    rows = [
        {
            "id": 1,
            "name": "a",
            "edgeState": "CONNECTED",
            "serviceState": "IN_SERVICE",
            "links": [
                {"id": 11, "isp": "Comcast Cable", "state": "STABLE"},
                {"id": 12, "isp": "Verizon", "state": "DISCONNECTED"},
            ],
        },
        {
            "id": 2,
            "name": "b",
            "edgeState": "CONNECTED",
            "serviceState": "OUT_OF_SERVICE",
            "links": [{"id": 21, "isp": "COMCAST", "state": "STABLE"}],
        },
    ]

    def handler(request: httpx2.Request) -> httpx2.Response:
        body = parse_json_object(request.content)
        sent.append(cast("dict[str, Any]", body["params"]))
        result = {"data": rows, "metaData": {"more": False}}
        return httpx2.Response(
            200, json={"jsonrpc": "2.0", "id": body["id"], "result": result}
        )

    return await mock_vco_client(handler)


async def test_a_link_condition_is_applied_to_links(
    client: VcoClient, sent: list[dict[str, Any]]
) -> None:
    paged = client.enterprise.get_enterprise_edge_links.where(
        filters=F.isp.contains("comcast")
    ).send(GetEnterpriseEdges())
    items = (await paged.collect(50)).items
    assert [i.link.id_ for i in items] == [11, 21]
    assert paged.filter_report is not None
    assert paged.filter_report.local == (F.isp.contains("comcast"),)
    assert sent[0]["filters"] == {
        "field": "edgeState",
        "operator": "isNot",
        "value": "NEVER_ACTIVATED",
    }
    assert "fieldsNeeded" not in sent[0]


async def test_an_edge_condition_goes_to_the_vco(
    client: VcoClient, sent: list[dict[str, Any]]
) -> None:
    _ = (
        await client.enterprise.get_enterprise_edge_links.where(
            filters=F.edge_name == "a"
        )
        .send(GetEnterpriseEdges())
        .collect(10)
    )
    assert {"field": "name", "operator": "is", "value": "a"} in sent[0]["filters"][
        "and"
    ]


async def test_a_link_enum_condition_matches_the_link_state(
    client: VcoClient,
) -> None:
    items = (
        await client.enterprise.get_enterprise_edge_links.where(
            filters=F.link_state == LinkState.STABLE.value
        )
        .send(GetEnterpriseEdges())
        .collect(10)
    ).items
    assert [i.link.id_ for i in items] == [11, 21]


async def test_a_local_edge_condition_tests_each_link_edge_and_needs_its_key(
    client: VcoClient, sent: list[dict[str, Any]]
) -> None:
    paged = client.enterprise.get_enterprise_edge_links.where(
        filters=F.service_state == "IN_SERVICE"
    ).send(GetEnterpriseEdges(fields_needed=[EdgeField.ID]))
    items = (await paged.collect(10)).items
    assert [i.link.id_ for i in items] == [11, 12]
    assert sent[0]["fieldsNeeded"] == ["id", "serviceState"]


async def test_a_link_field_is_never_a_needed_edge_key(
    client: VcoClient, sent: list[dict[str, Any]]
) -> None:
    _ = (
        await client.enterprise.get_enterprise_edge_links.where(
            filters=F.isp == "Verizon"
        )
        .send(GetEnterpriseEdges(fields_needed=[EdgeField.ID]))
        .collect(10)
    )
    assert sent[0]["fieldsNeeded"] == ["id"]


async def test_a_local_edge_and_link_condition_need_only_the_edge_key(
    client: VcoClient, sent: list[dict[str, Any]]
) -> None:
    _ = (
        await client.enterprise.get_enterprise_edge_links.where(
            filters=(F.service_state == "IN_SERVICE") & (F.isp == "Verizon")
        )
        .send(GetEnterpriseEdges(fields_needed=[EdgeField.ID]))
        .collect(10)
    )
    assert sent[0]["fieldsNeeded"] == ["id", "serviceState"]


async def test_an_edge_sort_goes_to_the_vco_and_a_link_sort_is_applied_here(
    client: VcoClient, sent: list[dict[str, Any]]
) -> None:
    paged = client.enterprise.get_enterprise_edge_links.where(
        sort=[S.edge_name.asc(), S.link_id.desc()]
    ).send(GetEnterpriseEdges())
    items = (await paged.collect(10)).items
    assert sent[0]["sortBy"] == [{"attribute": "name", "type": "ASC"}]
    assert [i.link.id_ for i in items] == [12, 11, 21]


async def test_a_mixed_sort_with_needed_fields_reads_every_sort_key(
    client: VcoClient, sent: list[dict[str, Any]]
) -> None:
    items = (
        await client.enterprise.get_enterprise_edge_links.where(
            sort=[S.edge_name.asc(), S.link_id.desc()]
        )
        .send(GetEnterpriseEdges(fields_needed=[EdgeField.ID]))
        .collect(10)
    ).items
    assert sent[0]["fieldsNeeded"] == ["id", "name"]
    assert [i.link.id_ for i in items] == [12, 11, 21]


async def test_a_link_sort_alone_is_applied_here(
    client: VcoClient, sent: list[dict[str, Any]]
) -> None:
    items = (
        await client.enterprise.get_enterprise_edge_links.where(sort=[S.link_id.desc()])
        .send(GetEnterpriseEdges())
        .collect(10)
    ).items
    assert "sortBy" not in sent[0]
    assert [i.link.id_ for i in items] == [21, 12, 11]


async def test_an_unknown_link_field_is_refused(client: VcoClient) -> None:
    with pytest.raises(FilterError, match="no filter field 'nope'"):
        _ = client.enterprise.get_enterprise_edge_links.where(filters=F.nope == 1).send(
            GetEnterpriseEdges()
        )
