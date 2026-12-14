import json
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING, Any
from unittest.mock import patch

import httpx2
import pytest
from pydantic import ValidationError
from pyvelo.client.exceptions import VcoHttpError, VcoRateLimitError
from pyvelo.client.schemas.search import SearchReply, SearchRow

from ._type_support import MockVcoClientFactory

if TYPE_CHECKING:
    from pyvelo.client.protocol import Exchange

_ENTERPRISE = "00000000-0000-4000-8000-0000000000e1"
_HIT_REPLY_PAGE: dict[str, Any] = json.loads(
    (Path(__file__).parent / "fixtures/firewall_search/hit_reply_page.json").read_text(
        encoding="utf-8"
    )
)
built_row_reply_page: dict[str, Any] = {
    "count": 1,
    "data": [
        {
            "_source": {
                "timestamp": "2026-01-01T00:00:03Z",
                "actionTaken": "DENY",
                "severity": "MINOR",
                "sessionId": 1001,
                "edgeName": "edge-a",
                "engineType": [3],
                "urlCatFiltering": {
                    "urlCategories": [11],
                    "urlCatFilterAction": "DENY",
                },
                "urlRepFiltering": {
                    "urlRepAction": "MONITOR",
                    "urlReputation": "LOW",
                },
                "malIpFiltering": {"ipCategories": [7], "malIpAction": "ALLOW"},
            }
        }
    ],
    "metaData": {"limit": 50, "more": False, "maxLimit": 2000},
}


def _replying(
    status: int, body: object, sent: list[httpx2.Request] | None = None
) -> Callable[[httpx2.Request], httpx2.Response]:
    def handler(request: httpx2.Request) -> httpx2.Response:
        if sent is not None:
            sent.append(request)
        if isinstance(body, str):
            return httpx2.Response(status, text=body)
        return httpx2.Response(status, json=body)

    return handler


async def test_search_sends_a_get_to_the_resource_path_with_the_params(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    sent: list[httpx2.Request] = []
    client = await mock_vco_client(_replying(200, _HIT_REPLY_PAGE, sent))
    params = {"from": "0", "size": "500", "DOMAIN": '{"CONTAINS":"example"}'}

    _ = await client.search("edgeFirewall", _ENTERPRISE, params)

    [request] = sent
    assert request.method == "GET"
    assert request.url.path == f"/api/search/v1/enterprises/{_ENTERPRISE}/edgeFirewall"
    assert dict(request.url.params) == params


async def test_a_hit_reply_page_parses_as_a_hit_reply(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    client = await mock_vco_client(_replying(200, _HIT_REPLY_PAGE))

    reply = await client.search("edgeFirewall", _ENTERPRISE, {})

    assert reply.form == "hit"
    assert reply.count == 3
    assert len(reply.data) == 3
    assert reply.data[0].source["edgeName"] == "edge-a"
    assert reply.meta_data.limit == 100
    assert reply.meta_data.more is False
    assert reply.meta_data.max_limit is None


def test_a_built_row_reply_page_parses_as_a_row_reply() -> None:
    reply = SearchReply.model_validate(built_row_reply_page)

    assert reply.form == "row"
    assert reply.meta_data.max_limit == 2000
    assert reply.model_dump(mode="json")["data"] == [
        {"_index": None, "_id": None, **row} for row in built_row_reply_page["data"]
    ]


def test_a_max_limit_with_hit_rows_is_a_hit_reply() -> None:
    page = {
        **_HIT_REPLY_PAGE,
        "metaData": {"limit": 50, "more": False, "maxLimit": 2000},
    }

    assert SearchReply.model_validate(page).form == "hit"


def test_a_page_past_the_result_window_has_no_rows() -> None:
    reply = SearchReply.model_validate(
        {"count": 3, "metaData": {"limit": 100, "more": False}}
    )

    assert reply.data == []


def test_a_reply_without_meta_data_has_an_empty_one() -> None:
    reply = SearchReply.model_validate({"count": 3})

    assert reply.meta_data.more is False
    assert reply.meta_data.limit is None
    assert reply.form == "hit"


async def test_a_read_only_client_searches(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    client = await mock_vco_client(_replying(200, _HIT_REPLY_PAGE), read_only=True)

    reply = await client.search("edgeFirewall", _ENTERPRISE, {})

    assert reply.form == "hit"


async def test_the_exchange_hook_sees_the_search(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    seen: list[Exchange] = []
    client = await mock_vco_client(_replying(200, _HIT_REPLY_PAGE))
    client.on_exchange(seen.append)

    _ = await client.search("edgeFirewall", _ENTERPRISE, {"size": "500"})

    [exchange] = seen
    assert exchange.method == "search/edgeFirewall"
    assert exchange.request_body == {
        "method": "search/edgeFirewall",
        "params": {"size": "500"},
    }
    assert exchange.response.status_code == 200


async def test_a_400_raises_with_the_vco_message(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    client = await mock_vco_client(_replying(400, "unknown parameter BOGUS"))

    with pytest.raises(VcoHttpError) as caught:
        _ = await client.search("edgeFirewall", _ENTERPRISE, {"BOGUS": '{"IS":"1"}'})

    assert caught.value.status_code == 400
    assert "unknown parameter BOGUS" in str(caught.value)


async def test_a_403_on_firewall_logs_names_the_privilege(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    client = await mock_vco_client(_replying(403, "Forbidden"))

    with pytest.raises(VcoHttpError) as caught:
        _ = await client.search("edgeFirewall", _ENTERPRISE, {})

    assert caught.value.status_code == 403
    assert "Forbidden" in str(caught.value)
    assert "needs the READ_FIREWALL_LOGS_SEARCH_SERVICE privilege" in str(caught.value)


async def test_a_403_on_another_resource_names_no_privilege(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    client = await mock_vco_client(_replying(403, "Forbidden"))

    with pytest.raises(VcoHttpError) as caught:
        _ = await client.search("other", _ENTERPRISE, {})

    assert caught.value.status_code == 403
    assert "privilege" not in str(caught.value)


def test_a_row_without_a_source_is_refused() -> None:
    page = {"count": 1, "data": [{"_index": "fw-1", "_id": "id-1"}]}

    with pytest.raises(ValidationError, match="_source"):
        _ = SearchReply.model_validate(page)


def test_a_search_row_round_trips_on_its_underscore_names() -> None:
    row = {"_index": "fw-1", "_id": "id-1", "_source": {"sessionId": 1}}

    parsed = SearchRow.model_validate(row)

    assert (parsed.index, parsed.id_, parsed.source) == (
        "fw-1",
        "id-1",
        {"sessionId": 1},
    )
    assert parsed.model_dump() == row


async def test_a_429_raises_rate_limited(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    client = await mock_vco_client(_replying(429, "Too Many Requests"), max_retries=1)

    with (
        patch("pyvelo.client.vco_client.asyncio.sleep", return_value=None),
        pytest.raises(VcoRateLimitError),
    ):
        _ = await client.search("edgeFirewall", _ENTERPRISE, {})
