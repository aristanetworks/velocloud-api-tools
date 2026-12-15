import copy
import json
from pathlib import Path
from typing import Any, Final, cast

import httpx2
from fake_vco import FakeVco, held, rpc
from lab_replay import (
    EDGE_SPECIFIC,
    Exchange,
    Ids,
    answer,
    is_write,
    lab_edge_module,
    recorded,
    recording,
    resources,
)
from pyvelo.client import VcoClient
from pyvelo.config.run import apply
from pyvelo.config.state_folder import FolderStore
from pyvelo.core.json import Json
from pyvelo.testing import make_transport
from schedule_documents import DOCS
from wire_approx import comparable

type Row = dict[str, Any]

GROUPS: Final = "enterprise/getObjectGroups"
EDGES: Final = "enterprise/getEnterpriseEdgeList"
PROVISION: Final = "edge/edgeProvision"
READ: Final = "configuration/getConfiguration"
UPDATE: Final = "configuration/updateConfigurationModule"
STACK: Final = "edge/getEdgeConfigurationStack"


def clone(fake: FakeVco, name: str) -> int:
    params = {"name": name}
    return rpc(fake, "configuration/cloneEnterpriseTemplate", params)["result"]["id"]


def provision(fake: FakeVco, config_id: int) -> Row:
    params = {
        "configurationId": config_id,
        "name": "ut1-hub-1",
        "modelNumber": "edge6X0",
        "edgeLicenseId": fake.store.object_store.licenses[0]["id"],
    }
    return rpc(fake, PROVISION, params)["result"]


def lab_module(name: str, which: str, after: int = 0) -> Row:
    found = next(
        cast("Row", e.result)
        for e in recording()[after:]
        if e.method == READ and cast("Row", e.result)["name"] == name
    )
    (module,) = (m for m in found["modules"] if m["name"] == which)
    return module


def same(lab: Json, fake: Json) -> list[str]:
    return Ids().differences(comparable(lab), comparable(fake))


async def fake_run(tmp_path: Path) -> list[Exchange]:
    fake = FakeVco()
    seen: list[Exchange] = []

    def handler(request: httpx2.Request) -> httpx2.Response:
        answered = fake(request)
        body = json.loads(request.content)
        params = body.get("params") or {}
        seen.append(Exchange(body["method"], params, answered.json().get("result")))
        return answered

    client = VcoClient(
        "vco.example.invalid",
        "test-token",
        max_retries=0,
        transport=make_transport(handler),
        read_only=False,
    )
    report = await apply(
        DOCS, client, FolderStore(tmp_path, "lab"), commit="c", version=lambda: "v"
    )
    assert report.ok
    return seen


async def test_the_fake_matches_the_lab_run_step_by_step(tmp_path: Path) -> None:
    lab, fake = recording(), await fake_run(tmp_path)
    assert [e.method for e in fake] == [e.method for e in lab]
    ids = Ids()
    found: list[str] = []
    for n, (want, got) in enumerate(zip(lab, fake, strict=True), start=1):
        found += ids.differences(
            resources(want.method, want.params, want.result),
            resources(got.method, got.params, got.result),
            f"{n} {want.method}",
        )
        found += ids.differences(
            comparable(want.params), comparable(got.params), f"{n} {want.method} sent"
        )
        if is_write(want.method):
            found += ids.differences(
                answer(want.method, want.result),
                answer(got.method, got.result),
                f"{n} {want.method} answered",
            )
    assert found == []


def test_an_address_group_row_names_no_edge_and_no_parent_group() -> None:
    fake = FakeVco()
    rpc(
        fake,
        "enterprise/insertObjectGroup",
        recorded("enterprise/insertObjectGroup").params,
    )
    (row,) = rpc(fake, GROUPS, {"type": "address_group"})["result"]
    (want,) = cast("list[Row]", recorded(GROUPS, holding=True).result)
    keys = ("edgeId", "parentGroupId")
    assert {k: row[k] for k in keys} == {k: want[k] for k in keys}


def test_provisioning_answers_the_new_edges_logical_id() -> None:
    fake = FakeVco()
    made = provision(fake, clone(fake, "ut1-hub"))
    (row,) = rpc(fake, EDGES, {"with": ["licenses"]})["result"]["data"]
    assert made.keys() == cast("Row", recorded(PROVISION).result).keys()
    assert made["logicalId"] == row["logicalId"]


def test_the_edge_list_spells_the_device_family_as_the_vco_does() -> None:
    fake = FakeVco()
    provision(fake, clone(fake, "ut1-hub"))
    (row,) = rpc(fake, EDGES, {"with": ["licenses"]})["result"]["data"]
    want = next(
        r
        for e in recording()
        if e.method == EDGES
        for r in cast("Row", e.result)["data"]
    )
    assert row["deviceFamily"] == want["deviceFamily"]


def test_a_clone_holds_the_templates_never_saved_device_settings() -> None:
    fake = FakeVco()
    config_id = clone(fake, "ut1-hub")
    assert same(lab_module("ut1-hub", "deviceSettings"), held(fake, config_id)) == []


def test_provisioning_leaves_the_cloud_security_deployment_unset() -> None:
    fake = FakeVco()
    edge = provision(fake, clone(fake, "ut1-hub"))
    edge_config, _ = fake.store.stacks[edge["id"]]
    want = lab_edge_module("deviceSettings")["data"]["zscaler"]["deployment"]
    deployment = held(fake, edge_config)["data"]["zscaler"]["deployment"]
    assert deployment == want


def test_conditional_backhaul_on_a_profile_marks_its_segments_business_rules() -> None:
    fake = FakeVco()
    config_id = clone(fake, "ut1-spoke")
    settings = held(fake, config_id)
    data = copy.deepcopy(settings["data"])
    data["segments"][0]["vpn"]["conditionalBackhaul"] = True
    rpc(fake, UPDATE, {"id": settings["id"], "_update": {"data": data}})
    turned_on = next(
        n
        for n, e in enumerate(recording())
        if e.method == UPDATE
        and any(
            s.get("vpn", {}).get("conditionalBackhaul")
            for s in e.params["_update"]["data"].get("segments", [])
        )
    )
    before = lab_module("ut1-spoke", "QOS")
    after = lab_module("ut1-spoke", "QOS", turned_on)
    assert before != after
    assert same(after, held(fake, config_id, "QOS")) == []


def test_an_edges_own_configuration_is_typed_as_its_profile() -> None:
    fake = FakeVco()
    edge = provision(fake, clone(fake, "ut1-hub"))
    read = rpc(fake, STACK, {"edgeId": edge["id"]})["result"]
    (own,) = (c for c in read if c["name"] == EDGE_SPECIFIC)
    (want,) = (
        c
        for c in cast("list[Row]", recorded(STACK).result)
        if c["name"] == EDGE_SPECIFIC
    )
    keys = ("configurationType", "schemaVersion")
    assert {k: own[k] for k in keys} == {k: want[k] for k in keys}
