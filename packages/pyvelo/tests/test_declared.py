from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from uuid import UUID

import httpx2
import pytest
from pydantic import ValidationError
from pyvelo.client.endpoints import (
    Counted,
    CountedRead,
)
from pyvelo.client.enums.software_update import SoftwareUpdateType
from pyvelo.client.filters.spec import FilterError
from pyvelo.client.groups.edge import EdgeGroup
from pyvelo.client.groups.enterprise import EnterpriseGroup
from pyvelo.client.groups.event import EventGroup
from pyvelo.client.schemas.edge_filter_spec import EVERY_EDGE_STATE
from pyvelo.client.schemas.enterprise import GetEnterpriseEdgeList, GetEnterpriseEdges
from pyvelo.client.schemas.event import GetEnterpriseEvents, GetEnterpriseEventsItem
from pyvelo.client.schemas.monitoring import (
    LinkInsightsInterval,
)
from pyvelo.core.base import CountResult
from pyvelo.core.filters import F
from pyvelo.testing import MockVcoClientFactory, make_jsonrpc_response

from ._type_support import (
    JsonObject,
    parse_json_object,
    recorder,
)

_PAGE: JsonObject = {"metaData": {"more": False}, "data": []}


def _recorder(
    sent: list[JsonObject], answer: Callable[[str], object]
) -> Callable[[httpx2.Request], httpx2.Response]:
    def handler(request: httpx2.Request) -> httpx2.Response:
        body = parse_json_object(request.content)
        sent.append(body)
        method = body["method"]
        assert isinstance(method, str)
        return httpx2.Response(200, json=make_jsonrpc_response(result=answer(method)))

    return handler


async def test_a_named_enterprise_wins_over_the_default(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    sent: list[JsonObject] = []
    async with await mock_vco_client(_recorder(sent, lambda _: {"id": 7})) as client:
        _ = await EdgeGroup(client, enterprise_id=42).get_edge(enterprise_id=5, id_=7)
        _ = await client.edge.get_edge(id_=7)

    assert [body["params"] for body in sent] == [
        {"enterpriseId": 5, "id": 7},
        {"id": 7},
    ]


def _fixed(
    sent: list[JsonObject], status: int, envelope: Mapping[str, object]
) -> Callable[[httpx2.Request], httpx2.Response]:
    def handler(request: httpx2.Request) -> httpx2.Response:
        body = parse_json_object(request.content)
        sent.append({**body, "id": None})
        return httpx2.Response(status, json=envelope)

    return handler


@pytest.mark.parametrize(
    "fields",
    [
        {"quick_search": "x"},
        {"quickSearch": "x"},
        {"sort_by": []},
        {"sortBy": []},
        {"filters": {"and": []}},
    ],
)
def test_a_field_pyvelo_fills_is_refused_however_it_is_spelled(
    fields: Mapping[str, object],
) -> None:
    with pytest.raises(ValidationError, match="to the operation as"):
        _ = GetEnterpriseEdgeList.model_validate({"enterpriseId": 1, **fields})


def test_a_hidden_field_with_no_refusal_is_accepted() -> None:
    request = GetEnterpriseEdgeList.model_validate(
        {"enterpriseId": 1, "nextPageLink": "c", "_filterSpec": False, "_count": True}
    )
    assert request.next_page_link == "c"
    assert request.filter_spec is False
    assert request.count is True


async def test_a_resumed_read_starts_where_the_saved_link_says(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    edges = GetEnterpriseEdges(enterprise_id=42)
    page = make_jsonrpc_response(result={"metaData": {"more": False}, "data": []})
    sent: list[JsonObject] = []
    async with await mock_vco_client(_fixed(sent, 200, page)) as client:
        _ = (
            await client.enterprise.get_enterprise_edges.where(EVERY_EDGE_STATE)
            .resume("saved")
            .send(edges)
        )
    params = sent[0]["params"]
    assert isinstance(params, dict)
    assert params["nextPageLink"] == "saved"


_DEGRADATION_DAY = LinkInsightsInterval(
    start=datetime(2026, 8, 1, tzinfo=UTC), end=datetime(2026, 8, 2, tzinfo=UTC)
)


async def test_a_count_refuses_a_filter_pyvelo_would_apply_before_sending(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    sent: list[JsonObject] = []
    async with await mock_vco_client(_fixed(sent, 200, _PAGE)) as client:
        read = client.monitoring.get_link_degradation_details
        with pytest.raises(FilterError, match="current_state"):
            _ = await read.where(F.current_state == "DOWN").count(
                interval=_DEGRADATION_DAY
            )
    assert sent == []


def _count_or_rows(
    sent: list[JsonObject], count: int
) -> Callable[[httpx2.Request], httpx2.Response]:
    def handler(request: httpx2.Request) -> httpx2.Response:
        body = parse_json_object(request.content)
        sent.append(body)
        params = body["params"]
        counted = isinstance(params, dict) and params.get("_count") is True
        result = {"count": count, "metaData": {"more": False}} if counted else _PAGE
        return httpx2.Response(200, json=make_jsonrpc_response(result=result))

    return handler


async def test_the_edge_list_count_sends_the_read_it_counts_with_count(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    sent: list[JsonObject] = []
    async with await mock_vco_client(_count_or_rows(sent, 39)) as client:
        read = EnterpriseGroup(client, enterprise_id=42).get_enterprise_edge_list
        chosen = read.where(EVERY_EDGE_STATE, quick_search="b1")
        counted = await chosen.count(only_hub_edges=True)
        _ = await chosen(only_hub_edges=True)
    assert counted == 39
    count_params, read_params = (body["params"] for body in sent)
    assert isinstance(count_params, dict)
    assert isinstance(read_params, dict)
    assert count_params.pop("_count") is True
    assert count_params.pop("limit") == 200
    assert read_params.pop("limit") == GetEnterpriseEdgeList.max_page_size
    assert count_params == read_params


async def test_the_firmware_count_sends_its_update_types(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    sent: list[JsonObject] = []
    answer = make_jsonrpc_response(result={"count": 4})
    async with await mock_vco_client(_fixed(sent, 200, answer)) as client:
        counted = await client.software_update.get_firmware_updates_list.count()
    assert counted == 4
    assert sent[0]["method"] == "softwareUpdate/getFirmwareUpdatesList"
    params = sent[0]["params"]
    assert isinstance(params, dict)
    assert params["_count"] is True
    assert params["updateType"] == ["modemimage", "platformimage", "factoryimage"]


def test_a_counted_read_needs_a_request_with_a_count_field() -> None:
    with pytest.raises(TypeError, match="no count field"):
        _ = CountedRead(
            attributes=EventGroup.get_enterprise_events.attributes,
            method="event/getEnterpriseEventsList",
            request=GetEnterpriseEvents,
            item=GetEnterpriseEventsItem,
            count=Counted(answer=CountResult, total=lambda a: a.count),
        )


async def test_update_count_rejects_contradictory_types(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    sent: list[JsonObject] = []
    async with await mock_vco_client(
        _fixed(sent, 200, make_jsonrpc_response(result={"count": 4}))
    ) as client:
        with pytest.raises(ValueError, match="update_type"):
            _ = await client.software_update.get_software_updates_list.count(
                update_type=[SoftwareUpdateType.MODEM_IMAGE]
            )
        assert not sent
        _ = await client.software_update.get_software_updates_list.count()
    assert isinstance(sent[0]["params"], dict)
    assert sent[0]["params"]["updateType"] == ["image"]


async def test_module_version_read_refuses_data(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    sent: list[JsonObject] = []
    async with await mock_vco_client(recorder(sent, [])) as client:
        with pytest.raises(ValueError, match="no_data"):
            _ = await client.configuration.get_configuration_module_versions(
                configuration_id=7, no_data=False
            )
    assert not sent


async def test_an_alternative_enterprise_selector_supersedes_the_default(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    sent: list[JsonObject] = []
    async with await mock_vco_client(
        _recorder(
            sent, lambda _: {"id": 7, "name": "test", "created": "2026-01-01T00:00:00Z"}
        )
    ) as client:
        client.enterprise.enterprise_id = 42
        _ = await client.enterprise.get_enterprise(id_=7)
        _ = await client.enterprise.get_enterprise(enterprise_logical_id=UUID(int=7))
        _ = await client.enterprise.get_enterprise()
    assert [body["params"] for body in sent] == [
        {"id": 7},
        {"enterpriseLogicalId": str(UUID(int=7))},
        {"enterpriseId": 42},
    ]


def test_the_edges_request_has_no_ignored_count_option() -> None:
    assert "count" not in GetEnterpriseEdges.model_fields
    with pytest.raises(ValidationError):
        GetEnterpriseEdges.model_validate({"_count": True})
