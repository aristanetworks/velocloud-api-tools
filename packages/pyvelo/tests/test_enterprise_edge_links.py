from collections.abc import Callable
from typing import Any

import httpx2
from pyvelo.client.enums.edge import GetEdgesWith
from pyvelo.client.schemas import EnterpriseEdgeLink
from pyvelo.client.schemas.enterprise import GetEnterpriseEdges

from ._type_support import JsonObject, MockVcoClientFactory, parse_json_object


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
    got = await client.get_enterprise_edge_links(request)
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
