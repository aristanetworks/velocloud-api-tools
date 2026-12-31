"""Tests for NoneIsMissing validator."""

import pytest
from pydantic import MISSING
from pyvelo.client.groups.edge import EdgeGroup
from pyvelo.client.groups.event import EventGroup
from pyvelo.client.schemas.configuration import GetRoutableApplications
from pyvelo.client.schemas.edge import GetEdge, GetEdgeConfigurationStack
from pyvelo.core import OptionalEnterpriseId, VcoModel
from pyvelo.testing import MockVcoClientFactory

from ._type_support import JsonObject, JsonValue, parse_json_object, recorder


class _SampleRequest(VcoModel):
    enterprise_id: OptionalEnterpriseId = MISSING
    name: str = "test"


class TestNoneIsMissing:
    def test_none_converts_to_missing(self) -> None:
        obj = _SampleRequest(enterprise_id=None)
        assert obj.enterprise_id is MISSING

    def test_int_preserved(self) -> None:
        obj = _SampleRequest(enterprise_id=42)
        assert obj.enterprise_id == 42

    def test_missing_preserved(self) -> None:
        obj = _SampleRequest()
        assert obj.enterprise_id is MISSING

    def test_serialization_excludes_none_converted(self) -> None:
        obj = _SampleRequest(enterprise_id=None)
        dumped = obj.model_dump(by_alias=True, exclude_unset=True)
        assert "enterpriseId" not in dumped

    def test_serialization_includes_int(self) -> None:
        obj = _SampleRequest(enterprise_id=42)
        dumped = obj.model_dump(by_alias=True, exclude_unset=True)
        assert dumped["enterpriseId"] == 42

    def test_json_excludes_none_converted(self) -> None:
        obj = _SampleRequest(enterprise_id=None)
        raw = obj.model_dump_json(by_alias=True, exclude_unset=True)
        parsed = parse_json_object(raw)
        assert "enterpriseId" not in parsed

    def test_applied_to_real_schemas(self) -> None:
        req = GetEdgeConfigurationStack(edge_id=1, enterprise_id=None)
        assert req.enterprise_id is MISSING
        dumped = req.model_dump(by_alias=True, exclude_unset=True)
        assert "enterpriseId" not in dumped

        req2 = GetEdgeConfigurationStack(edge_id=1, enterprise_id=5)
        assert req2.enterprise_id == 5


@pytest.mark.parametrize(("default", "scope"), [(42, {"enterpriseId": 42}), (None, {})])
async def test_none_stands_for_the_default_enterprise_of_the_group(
    default: int | None, scope: JsonObject, mock_vco_client: MockVcoClientFactory
) -> None:
    sent: list[JsonObject] = []
    async with await mock_vco_client(recorder(sent, {"id": 7})) as client:
        group = EdgeGroup(client, enterprise_id=default)
        _ = await group.get_edge(id_=7, enterprise_id=None)
        _ = await group.get_edge(id_=7, enterprise_id=5)
    assert sent == [{"id": 7, **scope}, {"id": 7, "enterpriseId": 5}]


async def test_the_partner_events_read_is_for_one_enterprise(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    sent: list[JsonObject] = []
    page: dict[str, JsonValue] = {"data": [], "metaData": {"more": False}}
    async with await mock_vco_client(recorder(sent, page)) as client:
        for default, given in ((None, None), (42, None), (42, 5)):
            events = EventGroup(client, enterprise_id=default).get_proxy_events
            _ = await events(enterprise_proxy_id=1, enterprise_id=given).collect(1)
    assert [body.get("enterpriseId", "absent") for body in sent] == ["absent", 42, 5]


def test_an_applications_read_without_an_edge_sends_none() -> None:
    assert GetRoutableApplications(edge_id=None).model_dump_json() == "{}"
    assert GetRoutableApplications(edge_id=3).model_dump_json() == '{"edgeId":3}'


@pytest.mark.parametrize(("default", "scope"), [(42, {"enterpriseId": 42}), (None, {})])
async def test_none_set_on_a_built_request_stands_for_it_too(
    default: int | None, scope: JsonObject, mock_vco_client: MockVcoClientFactory
) -> None:
    sent: list[JsonObject] = []
    request = GetEdge(id_=7, enterprise_id=5)
    request.enterprise_id = None
    async with await mock_vco_client(recorder(sent, {"id": 7})) as client:
        _ = await EdgeGroup(client, enterprise_id=default).get_edge.send(request)
    assert sent == [{"id": 7, **scope}]
