from collections.abc import Mapping
from dataclasses import replace
from datetime import UTC, datetime
from uuid import UUID

import pytest
from pydantic import ValidationError
from pyvelo.client.endpoints import (
    COUNT_RESULT,
    CountedRead,
)
from pyvelo.client.enums.software_update import SoftwareUpdateType
from pyvelo.client.exceptions import OtherEnterpriseNamedError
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
from pyvelo.core.filters import F
from pyvelo.testing import MockVcoClientFactory

from ._type_support import (
    JsonObject,
    recorder,
)

_PAGE: JsonObject = {"metaData": {"more": False}, "data": []}


async def test_a_group_bound_to_no_enterprise_sends_the_one_named(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    sent: list[JsonObject] = []
    async with await mock_vco_client(recorder(sent, {"id": 7})) as client:
        _ = await client.edge.get_edge(enterprise_id=5, id_=7)
        _ = await client.edge.get_edge(id_=7)

    assert sent == [
        {"enterpriseId": 5, "id": 7},
        {"id": 7},
    ]


async def test_a_group_bound_to_an_enterprise_refuses_another(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    sent: list[JsonObject] = []
    async with await mock_vco_client(recorder(sent, {"id": 7})) as client:
        with pytest.raises(OtherEnterpriseNamedError):
            _ = await EdgeGroup(client, enterprise_id=42).get_edge(
                enterprise_id=5, id_=7
            )
    assert sent == []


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
        {"enterpriseId": 1, "_filterSpec": False, "_count": True}
    )
    assert request.filter_spec is False
    assert request.count is True


async def test_a_resumed_read_starts_where_the_saved_link_says(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    edges = GetEnterpriseEdges(enterprise_id=42)
    sent: list[JsonObject] = []
    async with await mock_vco_client(recorder(sent, _PAGE)) as client:
        _ = (
            await client.enterprise.get_enterprise_edges.where(EVERY_EDGE_STATE)
            .resume("saved")
            .send(edges)
        )
    params = sent[0]
    assert params["nextPageLink"] == "saved"


_DEGRADATION_DAY = LinkInsightsInterval(
    start=datetime(2026, 8, 1, tzinfo=UTC), end=datetime(2026, 8, 2, tzinfo=UTC)
)


async def test_a_count_refuses_a_filter_pyvelo_would_apply_before_sending(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    sent: list[JsonObject] = []
    async with await mock_vco_client(recorder(sent, _PAGE)) as client:
        read = client.monitoring.get_link_degradation_details
        with pytest.raises(FilterError, match="current_state"):
            _ = await read.where(F.current_state == "DOWN").count(
                interval=_DEGRADATION_DAY
            )
    assert sent == []


async def test_the_edge_list_count_sends_the_read_it_counts_with_count(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    sent: list[JsonObject] = []
    async with await mock_vco_client(
        recorder(
            sent,
            lambda params: (
                {"count": 39, "metaData": {"more": False}}
                if params.get("_count")
                else _PAGE
            ),
        )
    ) as client:
        read = EnterpriseGroup(client, enterprise_id=42).get_enterprise_edge_list
        chosen = read.where(EVERY_EDGE_STATE, quick_search="b1")
        counted = await chosen.count(only_hub_edges=True)
        _ = await chosen(only_hub_edges=True)
    assert counted == 39
    count_params, read_params = sent
    assert count_params.pop("_count") is True
    assert count_params.pop("limit") == 200
    assert read_params.pop("limit") == GetEnterpriseEdgeList.max_page_size
    assert count_params == read_params


async def test_the_firmware_count_sends_its_update_types(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    sent: list[JsonObject] = []
    methods: list[str] = []
    async with await mock_vco_client(
        recorder(sent, {"count": 4}, methods=methods)
    ) as client:
        counted = await client.software_update.get_firmware_updates_list.count()
    assert counted == 4
    assert methods == ["softwareUpdate/getFirmwareUpdatesList"]
    params = sent[0]
    assert params["_count"] is True
    assert params["updateType"] == ["modemimage", "platformimage", "factoryimage"]


def test_a_counted_read_needs_a_request_with_a_count_field() -> None:
    with pytest.raises(TypeError, match="no count field"):
        _ = CountedRead(
            attributes=EventGroup.get_enterprise_events.attributes,
            method="event/getEnterpriseEventsList",
            request=GetEnterpriseEvents,
            item=GetEnterpriseEventsItem,
            count=COUNT_RESULT,
        )


async def test_update_count_rejects_contradictory_types(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    sent: list[JsonObject] = []
    async with await mock_vco_client(recorder(sent, {"count": 4})) as client:
        with pytest.raises(ValueError, match="update_type"):
            _ = await client.software_update.get_software_updates_list.count(
                update_type=[SoftwareUpdateType.MODEM_IMAGE]
            )
        assert not sent
        _ = await client.software_update.get_software_updates_list.count()
    assert sent[0]["updateType"] == ["image"]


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


async def test_each_way_to_name_an_enterprise_is_sent_as_given(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    sent: list[JsonObject] = []
    async with await mock_vco_client(
        recorder(sent, {"id": 7, "name": "test", "created": "2026-01-01T00:00:00Z"})
    ) as client:
        _ = await client.enterprise.get_enterprise(id_=7)
        _ = await client.enterprise.get_enterprise(enterprise_logical_id=UUID(int=7))
        _ = await client.enterprise.get_enterprise()
    assert sent == [
        {"id": 7},
        {"enterpriseLogicalId": str(UUID(int=7))},
        {},
    ]


def test_the_edges_request_has_no_ignored_count_option() -> None:
    assert "count" not in GetEnterpriseEdges.model_fields
    with pytest.raises(ValidationError):
        GetEnterpriseEdges.model_validate({"_count": True})


@pytest.mark.parametrize("key", ["next_page_link", "nextPageLink"])
def test_only_the_read_can_supply_a_page_link(key: str) -> None:
    with pytest.raises(ValidationError, match="resume"):
        _ = GetEnterpriseEdgeList.model_validate({key: "saved"})
    with pytest.raises(ValidationError, match="resume"):
        _ = GetEnterpriseEvents.model_validate({key: "saved"})


async def test_a_replaced_declaration_keeps_its_binding_and_applies_its_changes(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    sent: list[JsonObject] = []
    methods: list[str] = []
    async with await mock_vco_client(
        recorder(sent, {"id": 7}, methods=methods)
    ) as client:
        copy = replace(EdgeGroup.get_edge, method="edge/readCopy")
        assert copy.name == "get_edge"
        _ = await copy.on(client.edge)(id_=7)
    assert methods == ["edge/readCopy"]


async def test_dynamic_calls_keep_their_own_method_and_body(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    sent: list[JsonObject] = []
    methods: list[str] = []
    async with await mock_vco_client(recorder(sent, {}, methods=methods)) as client:
        for n, path in enumerate(["/edge/one", "edge/two", "edge/one"]):
            _ = await client.execute_vco_api(path, {"number": n})
    assert methods == ["edge/one", "edge/two", "edge/one"]
    assert sent == [{"number": 0}, {"number": 1}, {"number": 2}]


@pytest.mark.parametrize("key", ["prev_page_link", "prevPageLink"])
def test_edge_requests_reject_previous_page_links(key: str) -> None:
    for request in (GetEnterpriseEdges, GetEnterpriseEdgeList):
        with pytest.raises(ValidationError, match=key):
            _ = request.model_validate({key: "back"})
