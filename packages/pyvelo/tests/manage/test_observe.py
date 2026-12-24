import json
from collections.abc import Mapping
from dataclasses import replace
from typing import Final, cast

import httpx2
import pytest
from fake_vco import FakeVco
from lab_stages import SPOKE_EDGES_STAGE, snapshot
from lab_vco import ENTERPRISE, VERSION_READ, LabVco, catalogue, catalogue_classes
from manage_testing import make_jsonrpc_response, make_transport
from pyvelo.client import VcoClient
from pyvelo.client.schemas.configuration import GetApplicationsResult
from pyvelo.core.json import Json
from pyvelo.manage.bindings.desired import Desired
from pyvelo.manage.bindings.helpers import as_object, rows_at
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.observe import ObserveError, observe, read_catalogue
from pyvelo.manage.ownership import Kind
from pyvelo.manage.read import read_snapshot
from pyvelo.manage.snapshot import Snapshot
from schedule_documents import DOCS

STACK: Final = "edge/getEdgeConfigurationStack"
CATALOGUE: Final = "configuration/getIdentifiableApplications"
EVERYTHING: Final[Mapping[Kind, frozenset[str]]] = {
    "Profile": frozenset({"ut1-hub", "ut1-spoke"}),
    "Edge": frozenset({"ut1-hub-1", "ut1-spoke-1", "ut1-spoke-2"}),
    "AddressGroup": frozenset({"ut1-dc-servers"}),
}


def as_observed(found: Snapshot) -> Snapshot:
    services = tuple(
        s for s in found.services if s["type"] in {"edgeHub", "cloudSecurityService"}
    )
    categories = dict(enumerate(catalogue_classes()))
    assert categories.items() >= found.categories.items()
    return replace(
        found,
        services=services,
        categories=categories,
        enterprise_id=1,
        release="7.0.1.2",
    )


async def test_observe_reads_what_the_fixtures_hold() -> None:
    vco = LabVco(SPOKE_EDGES_STAGE)
    found = await observe(vco.client(), enterprise=ENTERPRISE, names=EVERYTHING, ids={})
    assert found == as_observed(snapshot(SPOKE_EDGES_STAGE))
    assert vco.count(STACK) == 3
    assert vco.count("configuration/getConfiguration") == 2


async def test_observe_reads_only_the_named_edges_stacks() -> None:
    vco = LabVco(SPOKE_EDGES_STAGE)
    names: Mapping[Kind, frozenset[str]] = {"Edge": frozenset({"ut1-spoke-1"})}
    found = await observe(vco.client(), enterprise=ENTERPRISE, names=names, ids={})
    expected = snapshot(SPOKE_EDGES_STAGE)
    assert found.profiles == {}
    assert found.address_groups == {}
    assert found.edges == {"ut1-spoke-1": expected.edges["ut1-spoke-1"]}
    assert found.edge_families == expected.edge_families
    assert len(found.edge_families) == 3
    assert vco.count(STACK) == 1
    assert vco.count("configuration/getConfiguration") == 0


async def test_a_subset_reads_as_the_whole_stage_reads_it() -> None:
    vco = LabVco(SPOKE_EDGES_STAGE)
    names: Mapping[Kind, frozenset[str]] = {
        "Profile": frozenset({"ut1-spoke"}),
        "Edge": frozenset({"ut1-spoke-1"}),
    }
    found = await observe(vco.client(), enterprise=ENTERPRISE, names=names, ids={})
    whole = read_snapshot(snapshot(SPOKE_EDGES_STAGE))
    keys = {ResourceKey("Profile", "ut1-spoke"), ResourceKey("Edge", "ut1-spoke-1")}
    assert read_snapshot(found) == {key: whole[key] for key in keys}


async def test_observe_finds_a_recorded_id_under_its_new_name() -> None:
    vco = LabVco(SPOKE_EDGES_STAGE)
    old = ResourceKey("Edge", "ut1-spoke-1-old")
    names: Mapping[Kind, frozenset[str]] = {"Edge": frozenset({old.name})}
    found = await observe(
        vco.client(), enterprise=ENTERPRISE, names=names, ids={old: 7591}
    )
    assert set(found.edges) == {"ut1-spoke-1"}
    assert vco.count(STACK) == 1


async def test_observe_refuses_another_enterprise() -> None:
    vco = LabVco(SPOKE_EDGES_STAGE, enterprise="another")
    with pytest.raises(ObserveError, match="'another', not 'example'"):
        _ = await observe(vco.client(), enterprise=ENTERPRISE, names=EVERYTHING, ids={})
    assert [method for method, _ in vco.calls] == ["enterprise/getEnterprise"]


async def test_observe_stops_on_a_failed_read() -> None:
    vco = LabVco(SPOKE_EDGES_STAGE)
    vco.failing.add((STACK, 7591))
    with pytest.raises(ObserveError, match="edge 'ut1-spoke-1'") as raised:
        _ = await observe(vco.client(), enterprise=ENTERPRISE, names=EVERYTHING, ids={})
    assert "ut1-hub-1" not in str(raised.value)


async def test_a_failed_hub_service_read_is_named_in_words() -> None:
    fake = FakeVco(SPOKE_EDGES_STAGE)
    fake.fail_next("enterprise/getEnterpriseServices")
    with pytest.raises(ObserveError, match="cannot read the hub services"):
        _ = await observe(
            fake.client(), enterprise=DOCS.target.enterprise, names=EVERYTHING, ids={}
        )


async def test_observe_stops_on_a_failed_list_page() -> None:
    vco = LabVco(SPOKE_EDGES_STAGE)
    vco.failing.add(("enterprise/getEnterpriseEdgeList", None))
    with pytest.raises(ObserveError, match="the edge list"):
        _ = await observe(vco.client(), enterprise=ENTERPRISE, names=EVERYTHING, ids={})
    assert vco.count(STACK) == 0


async def test_observe_stops_on_an_edge_without_device_settings() -> None:
    vco = LabVco(SPOKE_EDGES_STAGE)
    modules = vco.edges["ut1-hub-1"]["modules"]
    assert isinstance(modules, dict)
    del modules["deviceSettings"]
    with pytest.raises(
        ObserveError,
        match=(
            r"^cannot read edge 'ut1-hub-1':"
            r" its configuration lacks module device settings$"
        ),
    ):
        _ = await observe(vco.client(), enterprise=ENTERPRISE, names=EVERYTHING, ids={})


async def test_observe_stops_on_a_profile_without_firewall() -> None:
    vco = LabVco(SPOKE_EDGES_STAGE)
    modules = vco.profiles["ut1-spoke"]["modules"]
    assert isinstance(modules, dict)
    del modules["firewall"]
    with pytest.raises(ObserveError) as raised:
        _ = await observe(vco.client(), enterprise=ENTERPRISE, names=EVERYTHING, ids={})
    assert str(raised.value) == (
        "cannot read profile 'ut1-spoke': its configuration lacks module firewall\n"
        "cannot read edge 'ut1-spoke-1': its configuration lacks module firewall\n"
        "cannot read edge 'ut1-spoke-2': its configuration lacks module firewall"
    )


async def test_observe_refuses_two_objects_of_one_name() -> None:
    vco = LabVco(SPOKE_EDGES_STAGE)
    spoke = vco.profiles["ut1-spoke"]
    record = {**cast("dict[str, Json]", spoke["record"]), "id": 9999}
    vco.profiles["ut1-spoke-copy"] = {**spoke, "record": record}
    with pytest.raises(ObserveError) as raised:
        _ = await observe(vco.client(), enterprise=ENTERPRISE, names=EVERYTHING, ids={})
    assert str(raised.value) == (
        "which profile to change is ambiguous: 2 profiles are named 'ut1-spoke';"
        " nothing is changed until one is renamed"
    )
    assert vco.count("configuration/getConfiguration") == 0


async def test_observe_reads_the_cloud_security_services() -> None:
    fake = FakeVco(None)
    found = await observe(fake.client(), enterprise=ENTERPRISE, names={}, ids={})
    assert Desired.of(found, "v", comment_stamp=None).cloud_security_service(
        "zscaler-arista-demo"
    )


async def test_observe_reads_the_catalogue_once_when_given() -> None:
    vco = LabVco(SPOKE_EDGES_STAGE)
    given = await observe(vco.client(), enterprise=ENTERPRISE, names={}, ids={})
    assert vco.count(CATALOGUE) == 1
    _ = await observe(
        vco.client(),
        enterprise=ENTERPRISE,
        names={},
        ids={},
        catalogue=GetApplicationsResult.model_validate(catalogue()),
    )
    assert vco.count(CATALOGUE) == 1
    assert given.enterprise_id == 1


async def test_a_catalogue_with_a_null_application_flag_is_read() -> None:
    answer = as_object(catalogue())
    for application in rows_at(answer, "applications"):
        application["mustNotPerformDpi"] = None

    vco = LabVco(SPOKE_EDGES_STAGE)

    def answering(request: httpx2.Request) -> httpx2.Response:
        if json.loads(request.content)["method"] == CATALOGUE:
            return httpx2.Response(200, json=make_jsonrpc_response(answer))
        return vco.handle(request)

    client = VcoClient(
        "vco.example.invalid",
        "test-token",
        max_retries=0,
        transport=make_transport(answering),
        read_only=True,
    )
    found = await read_catalogue(client, enterprise=ENTERPRISE)
    assert len(found.applications) == len(rows_at(answer, "applications"))


async def test_observe_reads_the_release_once_unless_given() -> None:
    vco = LabVco(SPOKE_EDGES_STAGE)
    read = await observe(vco.client(), enterprise=ENTERPRISE, names={}, ids={})
    given = await observe(
        vco.client(), enterprise=ENTERPRISE, names={}, ids={}, release="7.0.2.1M"
    )
    assert (read.release, given.release) == ("7.0.1.2", "7.0.2.1M")
    assert vco.count(VERSION_READ) == 1


async def test_observe_stops_on_a_failed_release_read() -> None:
    vco = LabVco(SPOKE_EDGES_STAGE)
    vco.failing.add((VERSION_READ, None))
    with pytest.raises(ObserveError, match="cannot read the VCO's release"):
        _ = await observe(vco.client(), enterprise=ENTERPRISE, names=EVERYTHING, ids={})
    assert vco.count("configuration/getConfiguration") == 0


@pytest.mark.parametrize("answer", [{"build": "R7012-GA"}, {"version": ""}])
async def test_observe_stops_on_an_answer_without_a_release(
    answer: dict[str, Json],
) -> None:
    vco = LabVco(SPOKE_EDGES_STAGE)

    def answering(request: httpx2.Request) -> httpx2.Response:
        if json.loads(request.content)["method"] == VERSION_READ:
            return httpx2.Response(200, json=make_jsonrpc_response(answer))
        return vco.handle(request)

    client = VcoClient(
        "vco.example.invalid",
        "test-token",
        max_retries=0,
        transport=make_transport(answering),
        read_only=True,
    )
    with pytest.raises(
        ObserveError, match="cannot read the VCO's release: its answer holds none"
    ):
        _ = await observe(client, enterprise=ENTERPRISE, names=EVERYTHING, ids={})
