from typing import Any, Final

import httpx2
import pytest
from manage_testing import MockVcoClient, ObjectStore, RpcError, make_module_json
from pydantic import RootModel, SecretStr
from pyvelo.client.enums.edge import ActivationState
from pyvelo.client.enums.enterprise import (
    EnterpriseServicesParamsWith,
    EnterpriseServiceType,
    NetworkSegmentType,
    ObjectGroupType,
)
from pyvelo.client.schemas.configuration import DeleteConfiguration
from pyvelo.client.schemas.edge import (
    CancelEdgeReactivation,
    CreateEdge,
    DeleteEdge,
    GetEdge,
    RenewEdgeActivationKey,
    RequestEdgeReactivation,
)
from pyvelo.client.schemas.edge_filter_spec import EVERY_EDGE_STATE
from pyvelo.client.schemas.enterprise import (
    DeleteEnterpriseNetworkSegment,
    DeleteEnterpriseService,
    DeleteObjectGroup,
    GetEnterpriseEdgeList,
    GetEnterpriseEdges,
    GetEnterpriseServices,
    GetObjectGroups,
    InsertEnterpriseService,
    InsertObjectGroup,
    NetworkSegment,
    UpdateObjectGroup,
)
from pyvelo.client.schemas.generic import GenericRequest
from pyvelo.client.schemas.profiles import (
    CreateProfile,
    GetEnterpriseConfigurations,
)
from pyvelo.core import RowsModifiedConfirmation
from pyvelo.core.enums import ModelNumber
from pyvelo.core.errors import VcoError

DNS: Final = "dns"
EDGE_LOGICAL_ID: Final = "00000000-0000-4000-8000-000000000007"
SERVERS: Final = {"isPrivate": False, "ipv4Servers": ["10.0.0.1", "10.0.0.2"]}
SEGMENT_DATA: Final = {
    "delegateToEnterprise": True,
    "delegateToEnterpriseProxy": True,
    "serviceVlan": None,
}


def sent(client: MockVcoClient) -> list[tuple[str, dict[str, Any]]]:
    return [
        (m, p)
        for m, p in client.store.requests
        if not m.split("/")[1].startswith("get")
    ]


def objects(client: MockVcoClient) -> ObjectStore:
    return client.store.object_store


async def dns(client: MockVcoClient, name: str = "Corp", **data: Any) -> int:
    answer = await client.enterprise.insert_enterprise_service.send(
        InsertEnterpriseService(type_=DNS, name=name, data=data or dict(SERVERS))
    )
    return answer.id_


async def row(client: MockVcoClient, object_id: int) -> dict[str, Any]:
    answer = await client.portal(
        "enterprise/getEnterpriseNetworkService",
        GenericRequest.model_validate({"id": object_id}),
        RootModel[dict[str, Any]],
    )
    return answer.root


async def update_service(
    client: MockVcoClient, object_id: int, fields: dict[str, Any]
) -> RowsModifiedConfirmation:
    return await client.portal(
        "enterprise/updateEnterpriseService",
        GenericRequest.model_validate({"id": object_id, "_update": fields}),
        RowsModifiedConfirmation,
    )


async def insert_segment(client: MockVcoClient, name: str) -> NetworkSegment:
    return await client.portal(
        "enterprise/insertEnterpriseNetworkSegment",
        GenericRequest.model_validate(
            {
                "name": name,
                "type": NetworkSegmentType.REGULAR.value,
                "data": SEGMENT_DATA,
            }
        ),
        NetworkSegment,
    )


async def update_segment(
    client: MockVcoClient, object_id: int, fields: dict[str, Any]
) -> RowsModifiedConfirmation:
    return await client.portal(
        "enterprise/updateEnterpriseNetworkSegment",
        GenericRequest.model_validate({"id": object_id, "_update": fields}),
        RowsModifiedConfirmation,
    )


def error_of(caught: pytest.ExceptionInfo[VcoError]) -> tuple[Any, Any]:
    error: Any = caught.value
    return error.code, error.data


async def test_a_service_insert_answers_its_id_and_rows_and_reads_back_with_its_own_logical_id() -> (  # noqa: E501 (a test's name)
    None
):
    client = MockVcoClient()
    answer = await client.enterprise.insert_enterprise_service.send(
        InsertEnterpriseService(type_=DNS, name="Corp", data=dict(SERVERS))
    )
    assert sent(client) == [
        (
            "enterprise/insertEnterpriseService",
            {"type": DNS, "name": "Corp", "data": SERVERS},
        )
    ]
    held = await row(client, answer.id_)
    assert client.store.requests[-1] == (
        "enterprise/getEnterpriseNetworkService",
        {"id": answer.id_},
    )
    assert held["version"] == "0"
    assert held["name"] == "Corp"
    assert held["data"]["primary"] == "10.0.0.1"
    assert held["data"]["secondary"] == "10.0.0.2"
    assert held["data"]["ipv6Servers"] == []
    assert isinstance(held["logicalId"], str)
    raw = client.store.handle(
        "enterprise/insertEnterpriseService",
        {"type": DNS, "name": "Branch", "data": SERVERS},
    )
    assert raw == {"id": answer.id_ + 1, "rows": 1}


async def test_a_service_name_differing_only_in_case_is_refused() -> None:
    client = MockVcoClient()
    _ = await dns(client)
    with pytest.raises(VcoError) as caught:
        _ = await dns(client, "CORP")
    code, data = error_of(caught)
    assert (code, data["error"][0]["code"]) == (
        -32003,
        "INSERT_ENTERPRISE_SERVICE_0005",
    )


async def test_an_insert_keeps_the_stores_own_logical_id_over_one_sent() -> None:
    client = MockVcoClient()
    object_id = await dns(client)
    answer: Any = client.store.handle(
        "enterprise/insertEnterpriseService",
        {"type": DNS, "name": "Other", "data": SERVERS, "logicalId": "x"},
    )
    assert (await row(client, answer["id"]))["logicalId"] != "x"
    assert (await row(client, answer["id"]))["logicalId"] != (
        await row(client, object_id)
    )["logicalId"]


async def test_a_name_is_unique_within_a_service_type_only() -> None:
    client = MockVcoClient()
    _ = await dns(client)
    with pytest.raises(VcoError) as caught:
        _ = await dns(client)
    code, data = error_of(caught)
    assert code == -32003
    assert data["error"][0]["code"] == "INSERT_ENTERPRISE_SERVICE_0005"
    assert data["error"][0]["path"] == "name"
    _ = await client.enterprise.insert_enterprise_service.send(
        InsertEnterpriseService(type_="prefixTag", name="Corp", data={"tag": "a"})
    )
    assert {
        o["type"] for o in client.store.objects.values() if o["name"] == "Corp"
    } == {
        DNS,
        "prefixTag",
    }


async def test_an_update_replaces_data_whole_and_moves_the_version_only_when_data_changes() -> (  # noqa: E501 (a test's name)
    None
):
    client = MockVcoClient()
    object_id = await dns(client)
    first = await row(client, object_id)
    renamed = {"name": "Corp 2", "data": first["data"]}
    answer = await update_service(client, object_id, renamed)
    assert answer.rows == 1
    assert sent(client)[-1] == (
        "enterprise/updateEnterpriseService",
        {"id": object_id, "_update": {"name": "Corp 2", "data": first["data"]}},
    )
    second = await row(client, object_id)
    assert (second["name"], second["version"]) == ("Corp 2", first["version"])
    assert second["logicalId"] == first["logicalId"]
    part = {"data": {"ipv4Servers": ["10.0.0.9"], "extra": 1}}
    _ = await update_service(client, object_id, part)
    third = await row(client, object_id)
    assert third["version"] != second["version"]
    assert third["data"] == {
        "ipv4Servers": ["10.0.0.9"],
        "extra": 1,
        "primary": "10.0.0.9",
        "secondary": "",
        "ipv6Servers": [],
    }


async def test_dns_primary_and_secondary_are_derived_only_when_absent() -> None:
    client = MockVcoClient()
    object_id = await dns(client)
    held = (await row(client, object_id))["data"]
    stale = {**held, "ipv4Servers": ["10.0.0.5"]}
    _ = await update_service(client, object_id, {"data": stale})
    assert (await row(client, object_id))["data"]["primary"] == "10.0.0.1"
    only_primary = {"primary": "10.0.0.9", "secondary": ""}
    _ = await update_service(client, object_id, {"data": only_primary})
    assert (await row(client, object_id))["data"]["ipv4Servers"] == ["10.0.0.9"]
    v6 = {"ipv6Servers": ["::1"]}
    _ = await update_service(client, object_id, {"data": v6})
    found = (await row(client, object_id))["data"]
    assert (found["primary"], found["secondary"]) == ("", "")


async def test_a_dns_update_without_data_and_an_update_of_an_unknown_id_are_refused() -> (  # noqa: E501 (a test's name)
    None
):
    client = MockVcoClient()
    object_id = await dns(client)
    with pytest.raises(RpcError) as refused:
        _ = client.store.handle(
            "enterprise/updateEnterpriseService",
            {"id": object_id, "_update": {"name": "x"}},
        )
    assert refused.value.code == -32603
    with pytest.raises(VcoError) as caught:
        _ = await update_service(client, 999, {"data": dict(SERVERS)})
    code, data = error_of(caught)
    assert (code, data["error"][0]["code"]) == (
        -32003,
        "UPDATE_ENTERPRISE_SERVICE_0005",
    )


async def test_a_delete_answers_its_rows_and_a_second_delete_is_refused() -> None:
    client = MockVcoClient()
    object_id = await dns(client)
    answer = await client.enterprise.delete_enterprise_service.send(
        DeleteEnterpriseService(id_=object_id)
    )
    assert answer.rows == 1
    assert sent(client)[-1] == ("enterprise/deleteEnterpriseService", {"id": object_id})
    with pytest.raises(VcoError) as caught:
        _ = await client.enterprise.delete_enterprise_service.send(
            DeleteEnterpriseService(id_=object_id)
        )
    code, data = error_of(caught)
    assert (code, data["error"][0]["code"]) == (
        -32003,
        "DELETE_ENTERPRISE_SERVICE_0003",
    )


def _uses(client: MockVcoClient, object_id: int) -> None:
    client.store.add_configuration(
        {
            "id": 100,
            "name": "P1",
            "modules": [
                {
                    "id": 110,
                    "name": "deviceSettings",
                    "data": {},
                    "refs": {
                        "deviceSettings:dns:primaryProvider": {
                            "configurationId": 100,
                            "moduleId": 110,
                            "enterpriseObjectId": object_id,
                            "segmentObjectId": 1,
                        }
                    },
                }
            ],
        }
    )


async def test_a_delete_of_a_service_a_configurations_refs_name_is_refused() -> None:
    client = MockVcoClient()
    object_id = await dns(client)
    _uses(client, object_id)
    with pytest.raises(VcoError) as caught:
        _ = await client.enterprise.delete_enterprise_service.send(
            DeleteEnterpriseService(id_=object_id)
        )
    assert error_of(caught)[0] == -32603
    assert object_id in client.store.objects


async def test_the_usage_of_a_service_lists_each_configuration_and_no_edges() -> None:
    client = MockVcoClient()
    object_id = await dns(client)
    _uses(client, object_id)
    (listed,) = await client.enterprise.get_enterprise_service_rows(
        GetEnterpriseServices(
            type_=EnterpriseServiceType.DNS,
            with_=[
                EnterpriseServicesParamsWith.CONFIGURATION,
                EnterpriseServicesParamsWith.EDGE_USAGE,
            ],
        )
    )
    assert listed["edgeUsage"] == []
    (used,) = listed["configuration"]
    assert (used["id"], used["name"], used["moduleId"]) == (100, "P1", 110)
    assert used["segmentObjectId"] == 1


async def test_a_listing_of_services_answers_each_row_as_stored() -> None:
    client = MockVcoClient()
    object_id = await dns(client)
    (listed,) = await client.enterprise.get_enterprise_service_rows(
        GetEnterpriseServices(type_=EnterpriseServiceType.DNS)
    )
    assert listed == await row(client, object_id)


async def test_object_groups_answer_as_measured() -> None:
    client = MockVcoClient()
    entries = [{"ip": "10.0.0.0", "mask": "255.0.0.0", "rule_type": "netmask"}]
    answer = await client.enterprise.insert_object_group.send(
        InsertObjectGroup(
            name="Servers", type_=ObjectGroupType.ADDRESS_GROUP, data=entries
        )
    )
    with pytest.raises(VcoError) as caught:
        _ = await client.enterprise.insert_object_group.send(
            InsertObjectGroup(
                name="Servers", type_=ObjectGroupType.ADDRESS_GROUP, data=entries
            )
        )
    assert error_of(caught)[0] == -32603
    (first,) = await client.enterprise.get_object_group_rows(
        GetObjectGroups(type_=ObjectGroupType.ADDRESS_GROUP)
    )
    assert (first["version"], first["name"]) == ("0", "Servers")
    with pytest.raises(RpcError) as refused:
        _ = client.store.handle(
            "enterprise/updateObjectGroup", {"id": answer.id_, "name": "x"}
        )
    assert refused.value.code == -32603
    _ = await client.enterprise.update_object_group.send(
        UpdateObjectGroup(id_=answer.id_, description="d", data=entries)
    )
    (same,) = await client.enterprise.get_object_group_rows(
        GetObjectGroups(type_=ObjectGroupType.ADDRESS_GROUP)
    )
    assert (same["version"], same["description"]) == ("0", "d")
    _ = await client.enterprise.update_object_group.send(
        UpdateObjectGroup(id_=answer.id_, data=[])
    )
    (emptied,) = await client.enterprise.get_object_group_rows(
        GetObjectGroups(type_=ObjectGroupType.ADDRESS_GROUP)
    )
    assert (emptied["data"], emptied["version"] != "0") == ([], True)
    gone = await client.enterprise.delete_object_group.send(
        DeleteObjectGroup(id_=answer.id_)
    )
    again = await client.enterprise.delete_object_group.send(
        DeleteObjectGroup(id_=answer.id_)
    )
    assert (gone.rows, again.rows) == (1, 0)


async def test_a_new_segment_takes_the_first_unused_number_and_keeps_it() -> None:
    client = MockVcoClient()
    first = await insert_segment(client, "Guest")
    assert sent(client)[-1] == (
        "enterprise/insertEnterpriseNetworkSegment",
        {"name": "Guest", "type": "REGULAR", "data": SEGMENT_DATA},
    )
    second = await insert_segment(client, "Voice")
    assert (first.data.segment_id, second.data.segment_id) == (1, 2)
    _ = await client.enterprise.delete_enterprise_network_segment.send(
        DeleteEnterpriseNetworkSegment(id_=first.id_)
    )
    third = await insert_segment(client, "Cameras")
    assert third.data.segment_id == 1
    renamed = {
        "name": "Phones",
        "type": NetworkSegmentType.REGULAR.value,
        "data": {**SEGMENT_DATA, "segmentId": 2},
    }
    answer = await update_segment(client, second.id_, renamed)
    assert answer.rows == 1
    assert sent(client)[-1][0] == "enterprise/updateEnterpriseNetworkSegment"
    segments = await client.portal(
        "enterprise/getEnterpriseNetworkSegments",
        GenericRequest(),
        RootModel[list[dict[str, Any]]],
    )
    names = {s["name"] for s in segments.root}
    assert names == {"Global Segment", "Cameras", "Phones"}
    moved = {
        "name": "Phones",
        "type": NetworkSegmentType.REGULAR.value,
        "data": {**SEGMENT_DATA, "segmentId": 7},
    }
    with pytest.raises(VcoError):
        _ = await update_segment(client, second.id_, moved)


TEMPLATE: Final = 50


def _template(client: MockVcoClient) -> None:
    client.store.add_configuration(
        {
            "id": TEMPLATE,
            "name": "Enterprise Template",
            "logicalId": "00000000-0000-0000-0000-000000000032",
            "modules": [
                {"id": 51, "name": "deviceSettings", "data": {"segments": []}},
                {"id": 52, "name": "QOS", "data": {"segments": []}},
            ],
        }
    )
    objects(client).template = TEMPLATE


async def test_a_new_profile_is_a_clone_of_the_enterprise_template() -> None:
    client = MockVcoClient()
    _template(client)
    made = await client.configuration.create_enterprise_profile.send(
        CreateProfile(name="Branch-2", description="new")
    )
    assert sent(client)[-1] == (
        "configuration/cloneEnterpriseTemplate",
        {"name": "Branch-2", "description": "new"},
    )
    config = client.store.configurations[made.id_]
    assert (config["name"], config["description"]) == ("Branch-2", "new")
    assert config["logicalId"] != "00000000-0000-0000-0000-000000000032"
    modules = [
        r for r in client.store.rows.values() if r["configurationId"] == made.id_
    ]
    assert sorted(m["name"] for m in modules) == ["QOS", "deviceSettings"]
    assert {m["id"] for m in modules}.isdisjoint({51, 52})
    listed = await client.enterprise.get_enterprise_configurations.send(
        GetEnterpriseConfigurations()
    )
    assert {p.name for p in listed} == {"Enterprise Template", "Branch-2"}
    gone = await client.configuration.delete_enterprise_profile.send(
        DeleteConfiguration(id_=made.id_)
    )
    assert gone.rows == 1
    assert made.id_ not in client.store.configurations


async def test_an_edge_provision_answers_its_id_and_activation_key_and_reads_back() -> (
    None
):
    client = MockVcoClient()
    _template(client)
    profile = await client.configuration.create_enterprise_profile.send(
        CreateProfile(name="Branch-2")
    )
    made = await client.edge.create_edge.send(
        CreateEdge(
            configuration_id=profile.id_,
            name="Store-9",
            model_number=ModelNumber.EDGE6_X0,
            edge_license_id=9,
        )
    )
    assert made.activation_key
    method, params = sent(client)[-1]
    assert method == "edge/edgeProvision"
    assert params == {
        "configurationId": profile.id_,
        "name": "Store-9",
        "modelNumber": "edge6X0",
        "edgeLicenseId": 9,
    }
    edge = await client.edge.get_edge.send(GetEdge(id_=made.id_))
    assert edge.name == "Store-9"
    assert edge.logical_id is not None
    await client.edge.delete_edge.send(DeleteEdge(id_=made.id_))
    assert made.id_ not in client.store.edges


async def test_object_writes_count_with_module_writes_for_fail_writes_and_lose_answers() -> (  # noqa: E501 (a test's name)
    None
):
    client = MockVcoClient()
    client.store.fail_writes = {1}
    with pytest.raises(VcoError):
        _ = await dns(client)
    assert [o for o in client.store.objects.values() if o["type"] == DNS] == []
    client.store.lose_answers = {2}
    with pytest.raises(httpx2.ReadTimeout):
        _ = await dns(client)
    (held,) = [o for o in client.store.objects.values() if o["type"] == DNS]
    assert held["name"] == "Corp"


async def test_a_listing_of_profiles_answers_each_row_as_stored() -> None:
    client = MockVcoClient()
    profile = {"id": 100, "name": "P1", "configurationType": "SEGMENT_BASED"}
    client.store.add_configuration({**profile, "unmodelled": [1]})
    rows = await client.enterprise.get_enterprise_configuration_rows(
        GetEnterpriseConfigurations()
    )
    assert rows == [{**profile, "unmodelled": [1]}]


async def test_the_edge_list_answers_each_edge_as_its_json() -> None:
    client = MockVcoClient()
    client.store.add_edge(7, logical_id=EDGE_LOGICAL_ID, name="e1", model_number="x1")
    rows = await client.enterprise.get_enterprise_edge_list_rows(
        GetEnterpriseEdgeList()
    )
    assert rows == [
        {"id": 7, "logicalId": EDGE_LOGICAL_ID, "name": "e1", "modelNumber": "x1"}
    ]


async def test_a_canceled_reactivation_leaves_the_first_key_and_the_later_expiry() -> (
    None
):
    client = MockVcoClient()
    client.store.add_edge(7, logical_id=EDGE_LOGICAL_ID, name="e1")
    client.store.edges[7].update(
        activationState="ACTIVATED",
        activationKey="FIRST",
        activationKeyExpires="2020-01-01T00:00:00.000Z",
    )

    async def activation() -> tuple[object, ...]:
        (edge,) = await client.enterprise.get_enterprise_edges.where(
            EVERY_EDGE_STATE
        ).send(GetEnterpriseEdges(edge_ids=[7]))
        assert isinstance(edge.activation_key, SecretStr)
        return (
            edge.activation_state,
            edge.activation_key.get_secret_value(),
            edge.activation_key_expires,
        )

    request, cancel = RequestEdgeReactivation(edge_id=7), CancelEdgeReactivation(id_=7)
    with pytest.raises(VcoError, match="for this operation: ACTIVATED"):
        _ = await client.edge.cancel_edge_reactivation.send(cancel)
    made = await client.edge.request_edge_reactivation.send(request)
    assert made.activation_key.get_secret_value() != "FIRST"
    assert await activation() == (
        "REACTIVATION_PENDING",
        made.activation_key.get_secret_value(),
        made.activation_key_expires,
    )
    with pytest.raises(VcoError, match="for this operation: REACTIVATION_PENDING"):
        _ = await client.edge.request_edge_reactivation.send(request)
    _ = await client.edge.cancel_edge_reactivation.send(cancel)
    assert await activation() == ("ACTIVATED", "FIRST", made.activation_key_expires)


@pytest.mark.parametrize("state", ActivationState)
async def test_a_renewal_replaces_the_key_in_any_state(state: ActivationState) -> None:
    client = MockVcoClient()
    client.store.add_edge(7, logical_id=EDGE_LOGICAL_ID, name="e1")
    edge = client.store.edges[7]
    edge.update(activationState=state, activationKey="FIRST")
    made = await client.edge.renew_edge_activation_key.send(
        RenewEdgeActivationKey(id_=7)
    )
    assert made.activation_key.get_secret_value() != "FIRST"
    assert (edge["activationState"], edge["activationKey"]) == (
        state,
        made.activation_key.get_secret_value(),
    )


async def test_a_stack_answers_each_configuration_with_its_module_rows() -> None:
    client = MockVcoClient()
    module = make_module_json(
        "deviceSettings", {"unmodelled": 1}, module_id=5, configuration_id=200
    )
    own = {"id": 200, "name": "Edge Specific Profile"}
    client.store.add_configuration({**own, "modules": [module]})
    client.store.add_configuration({"id": 100, "name": "P1"})
    client.store.add_stack(200, 100, edge_id=7)
    assert await client.edge.get_edge_configuration_stack(edge_id=7) == (
        {**own, "modules": [module]},
        {"id": 100, "name": "P1", "modules": []},
    )
