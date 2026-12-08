import copy
import uuid
from dataclasses import replace
from typing import Any, Final, cast

import httpx2
import pytest
from engine_save_support import EDGE_CONFIG as EDGE_MODULE_CONFIG
from engine_save_support import (
    EDGE_FW_ID,
    EDGE_ID,
    GLOBAL_NAME,
    MODULE_IDS,
    TARGETS,
    global_rules,
    hub_world,
    in_global,
    save_module_before,
    stored_data,
    world,
)
from enterprise_helpers import (
    EDGE,
    EDGE_CONFIG,
    P1,
    add_edge_configuration,
    enterprise_client,
)
from hub_helpers import HUB_A
from pyvelo.client.engine_save import plan_configuration_document
from pyvelo.client.enterprise_reads import plan_enterprise_save
from pyvelo.client.exceptions import (
    ConfigConflictError,
    VcoOperationError,
    VersionRequiredError,
)
from pyvelo.client.operations.edge import GetEdgeConfigurationStackResult
from pyvelo.client.plan_send import (
    ConfigurationPlan,
    ModuleTarget,
    PlanChanged,
    SaveResult,
    UnsentValues,
    send_plan,
    send_save,
)
from pyvelo.client.schemas.configuration import (
    AnyStoredModule,
    UpdateConfigurationModule,
)
from pyvelo.client.schemas.edge import DeleteEdge, GetEdgeConfigurationStack
from pyvelo.config import ConfigPipeline
from pyvelo.core import ConfigContext
from pyvelo.engine.contracts import CallStep, ModuleStep, placeholder
from pyvelo.engine.findings import Finding
from pyvelo.engine.json import Json
from pyvelo.engine.paths import FieldStep, ItemStep, Path
from pyvelo.engine.schedule import Plan
from pyvelo.engine.secrets import HeldSecrets, SecretProvider, as_provider, reference
from pyvelo.testing import MockVcoClient, answers, make_module_json
from refs_helpers import CONFIG, DNS_A, DS_ID, PRIMARY, SEG0, SEG0_OBJECT, service_row
from segment_helpers import GLOBAL, GUEST, descriptor
from ui_bases import ui_edge

UPDATE: Final = "configuration/updateConfigurationModule"
INSERT: Final = "configuration/insertConfigurationModule"
MODULES: Final = "configuration/getConfigurationModules"
ENABLE: Final = "edge/enableEdgeForEdgeHub"
PROFILE: Final = ModuleTarget(profile_id=CONFIG)
DENY_B: Final = in_global("outbound", {"b": {"action": {"allow_or_deny": "deny"}}})
HUB_SERVICE_ID: Final = 10_000
STACK: Final = "edge/getEdgeConfigurationStack"
EDGE_DS_ID: Final = 63
NSD_ID: Final = "a0000000-0000-4000-8000-00000000000a"
SITE_ID: Final = "b0000000-0000-4000-8000-00000000000b"
NEW_SITE_ID: Final = "c0000000-0000-4000-8000-00000000000c"
LINK_ID: Final = "d0000000-0000-4000-8000-00000000000d"


def sends(client: MockVcoClient) -> list[tuple[str, dict[str, Any]]]:
    return [
        (method, params)
        for method, params in client.store.requests
        if method in {UPDATE, INSERT, MODULES, ENABLE}
    ]


def steps_of(planned: ConfigurationPlan) -> list[ModuleStep | CallStep]:
    return [step for each in planned.plan.rounds for step in each]


def with_rounds(
    planned: ConfigurationPlan, *rounds: tuple[ModuleStep | CallStep, ...]
) -> ConfigurationPlan:
    return replace(planned, plan=replace(planned.plan, rounds=rounds))


def all_held(result: SaveResult) -> bool:
    return all(
        s.checked is not None and s.checked.lost == () and s.checked.held
        for s in result.sent
        if isinstance(s.step, ModuleStep)
    )


EDGE_SEGMENT_BGP: Final[Json] = {
    "aggregation": [],
    "enabled": False,
    "override": True,
    "isEdge": True,
    "routerId": None,
    "ASN": None,
    "networks": [],
    "neighbors": [],
    "overlayPrefix": True,
    "disableASPathCarryOver": False,
    "uplinkCommunity": None,
    "connectedRoutes": True,
    "propagateUplink": False,
    "enableGracefulRestart": False,
    "ospf": {"enabled": False, "metric": 20},
    "defaultRoute": {"enabled": False, "advertise": "CONDITIONAL"},
    "v6Detail": {
        "aggregation": [],
        "networks": [],
        "connectedRoutes": True,
        "defaultRoute": {"enabled": False, "advertise": "CONDITIONAL"},
        "overlayPrefix": True,
        "disableASPathCarryOver": False,
        "propagateUplink": False,
        "neighbors": [],
        "ospf": {"enabled": False, "metric": 20},
    },
}


def _site_world() -> MockVcoClient:
    client = world()
    client.store.add_edge(
        EDGE_ID,
        logical_id=str(uuid.UUID(int=EDGE_ID)),
        name="E",
        model_number="edge610",
    )
    client.store.rows[EDGE_DS_ID] = make_module_json(
        "deviceSettings",
        {
            "lan": {"networks": []},
            "routedInterfaces": ui_edge()["deviceSettings"]["routedInterfaces"],
            "segments": [
                {
                    "segment": descriptor(GLOBAL),
                    "bgp": EDGE_SEGMENT_BGP,
                    "edgeDirect": {
                        "override": True,
                        "enabled": True,
                        "providers": [
                            {
                                "logicalId": NSD_ID,
                                "config": {"enabled": True},
                                "sites": [
                                    {
                                        "logicalId": SITE_ID,
                                        "data": {
                                            "enabled": True,
                                            "linkInternalLogicalId": LINK_ID,
                                        },
                                    }
                                ],
                            }
                        ],
                    },
                }
            ],
        },
        module_id=EDGE_DS_ID,
        configuration_id=EDGE_MODULE_CONFIG,
        version="e3",
    )
    return client


def _site_data(row: dict[str, Any]) -> list[dict[str, Any]]:
    return row["data"]["segments"][0]["edgeDirect"]["providers"][0].setdefault(
        "sites", []
    )


async def _site_plan(
    client: MockVcoClient,
    sites: Json,
    *,
    secrets: SecretProvider | None = None,
    **settings: Json,
) -> ConfigurationPlan:
    return await plan_configuration_document(
        client,
        TARGETS["edge"],
        {
            "deviceSettings": {
                "segments": {
                    GLOBAL_NAME: {
                        "edgeDirect": {
                            "providers": {NSD_ID: {"sites": sites}},
                            **settings,
                        }
                    }
                }
            }
        },
        secrets=secrets,
    )


def _strip_sites_from_update_answer(
    client: MockVcoClient, patch: pytest.MonkeyPatch
) -> None:
    send = client.update_configuration_module

    async def write(*args: Any, **kwargs: Any) -> Any:
        answer = await send(*args, **kwargs)
        assert answer is not None
        raw = cast("dict[str, Any]", answer.raw_data)
        for segment in raw["segments"]:
            for provider in segment.get("edgeDirect", {}).get("providers", []):
                _ = provider.pop("sites", None)
        return answer

    patch.setattr(client, "update_configuration_module", write)


@pytest.mark.parametrize(
    ("delete", "swallowed"), [(False, True), (True, True), (True, False)]
)
async def test_site_verification_distinguishes_swallowed_writes_from_deletion(
    monkeypatch: pytest.MonkeyPatch, *, delete: bool, swallowed: bool
) -> None:
    client = _site_world()
    _strip_sites_from_update_answer(client, monkeypatch)
    change: Json = {"_op": "delete"} if delete else {"data": {"enabled": False}}
    planned = await _site_plan(client, {SITE_ID: change})
    client.store.requests.clear()

    def swallow(new: dict[str, Any], old: dict[str, Any] | None) -> None:
        assert old is not None
        _site_data(new)[:] = _site_data(old)

    if swallowed:
        client.store.on_store.append(swallow)
    result = await send_plan(client, TARGETS["edge"], planned)

    assert result.ok is not swallowed
    assert len(result.sent) == 1
    assert result.failed is None
    if swallowed:
        (finding,) = result.findings
        assert finding.rule == "edge_direct_site_unapplied"
        assert finding.path.steps[-1] == ItemStep(SITE_ID)
        assert finding.data["operation"] == ("delete" if delete else "update")
    else:
        assert not result.findings
        assert _site_data(client.store.rows[EDGE_DS_ID]) == []
    assert [method for method, _ in client.store.requests].count(STACK) == 1


@pytest.mark.parametrize(
    "outcome", ["confirmed", "unavailable", "unapplied", "ambiguous"]
)
async def test_a_later_module_write_reuses_only_a_confirmed_site_id(
    monkeypatch: pytest.MonkeyPatch,
    *,
    outcome: str,
) -> None:
    client = _site_world()
    _strip_sites_from_update_answer(client, monkeypatch)
    planned = await _site_plan(
        client,
        {
            "+site": {
                "_op": "add",
                "data": {
                    "enabled": True,
                    "linkInternalLogicalId": LINK_ID,
                },
            }
        },
    )
    (first,) = steps_of(planned)
    assert isinstance(first, ModuleStep)
    later = cast("dict[str, Any]", copy.deepcopy(first.data))
    later["segments"][0]["edgeDirect"]["enabled"] = False
    if outcome == "ambiguous":
        _site_data({"data": later})[-1]["data"]["interfaceLogicalName"] = "GE4"
    second = replace(first, version=placeholder("version", 0), data=later)
    client.store.requests.clear()
    if outcome == "unavailable":
        client.store.fail_calls.add(STACK)

    def assign(new: dict[str, Any], _old: dict[str, Any] | None) -> None:
        rows = _site_data(new)
        if outcome == "unapplied":
            rows[:] = [site for site in rows if "logicalId" in site]
            return
        for site in rows:
            if "logicalId" not in site:
                site["logicalId"] = NEW_SITE_ID
                site["data"]["useCustomSourceIp"] = False
        rows.reverse()

    client.store.on_store.append(assign)
    result = await send_plan(
        client, TARGETS["edge"], with_rounds(planned, (first,), (second,))
    )

    observable = outcome == "confirmed"
    assert result.failed is None
    assert result.ok is observable
    assert len(result.sent) == (2 if observable else 1)
    assert result.not_sent == (() if observable else (second,))
    actual_ids = {row["logicalId"] for row in _site_data(client.store.rows[EDGE_DS_ID])}
    assert actual_ids == (
        {SITE_ID} if outcome == "unapplied" else {SITE_ID, NEW_SITE_ID}
    )
    if outcome == "unapplied":
        (finding,) = result.sent[0].verification
        assert finding.rule == "edge_direct_site_unapplied"
        assert finding.data["operation"] == "add"
    if outcome == "ambiguous":
        assert any(
            finding.rule == "edge_direct_site_assignment_ambiguous"
            for finding in result.findings
        )
    if observable:
        write, later_write = [
            params for method, params in client.store.requests if method == UPDATE
        ]
        assert [row.get("logicalId") for row in _site_data(write["_update"])] == [
            SITE_ID,
            None,
        ]
        assert [row.get("logicalId") for row in _site_data(later_write["_update"])] == [
            SITE_ID,
            NEW_SITE_ID,
        ]
        assert (
            later_write["version"]
            == cast("dict[str, Json]", result.sent[0].answer)["version"]
        )
    assert [method for method, _ in client.store.requests].count(STACK) == 1


async def test_a_deleted_site_id_is_retired_before_a_later_identical_add(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client = _site_world()
    _strip_sites_from_update_answer(client, monkeypatch)
    planned = await _site_plan(
        client, {"+site": {"_op": "add", "data": {"linkInternalLogicalId": LINK_ID}}}
    )
    (first,) = steps_of(planned)
    assert isinstance(first, ModuleStep)
    drop = cast("dict[str, Any]", copy.deepcopy(first.data))
    del _site_data({"data": drop})[-1]
    second = replace(first, version=placeholder("version", 0), data=drop)
    third = replace(first, version=placeholder("version", 1))
    last_id = "e0000000-0000-4000-8000-00000000000e"
    fresh_ids = iter((NEW_SITE_ID, last_id))

    def assign(new: dict[str, Any], _old: dict[str, Any] | None) -> None:
        for site in _site_data(new):
            if "logicalId" not in site:
                site["logicalId"] = next(fresh_ids)

    client.store.on_store.append(assign)
    result = await send_plan(
        client, TARGETS["edge"], with_rounds(planned, (first,), (second,), (third,))
    )

    assert result.ok
    assert len(result.sent) == 3
    (last_write,) = [
        params for method, params in client.store.requests if method == UPDATE
    ][-1:]
    assert [row.get("logicalId") for row in _site_data(last_write["_update"])] == [
        SITE_ID,
        None,
    ]
    assert [row["logicalId"] for row in _site_data(client.store.rows[EDGE_DS_ID])] == [
        SITE_ID,
        last_id,
    ]


async def test_a_missing_site_read_back_is_reported_without_marking_the_write_failed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client = _site_world()
    _strip_sites_from_update_answer(client, monkeypatch)
    planned = await _site_plan(client, {SITE_ID: {"data": {"enabled": False}}})
    client.store.fail_calls.add(STACK)

    result = await send_plan(client, TARGETS["edge"], planned)

    assert len(result.sent) == 1
    assert result.failed is None
    assert not result.ok
    assert [finding.rule for finding in result.findings] == [
        "edge_direct_site_verification_unavailable"
    ]


async def test_a_site_check_reports_ordinary_module_loss(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client = _site_world()
    _strip_sites_from_update_answer(client, monkeypatch)
    planned = await _site_plan(
        client, {SITE_ID: {"data": {"enabled": False}}}, enabled=False
    )

    def hold_site_only(new: dict[str, Any], _old: dict[str, Any] | None) -> None:
        new["data"]["segments"][0]["edgeDirect"]["enabled"] = True
        _site_data(new)[0]["data"]["interfaceLogicalName"] = "GE4"

    client.store.on_store.append(hold_site_only)
    result = await send_plan(client, TARGETS["edge"], planned)

    assert result.failed is None
    assert len(result.sent) == 1
    assert not result.sent[0].verification
    (lost,) = result.lost["deviceSettings"]
    assert lost.path.steps[-2:] == (FieldStep("edgeDirect"), FieldStep("enabled"))


async def test_a_missing_sites_list_does_not_confirm_a_deletion() -> None:
    client = _site_world()
    planned = await _site_plan(client, {SITE_ID: {"_op": "delete"}})

    def omit(new: dict[str, Any], _old: dict[str, Any] | None) -> None:
        _ = new["data"]["segments"][0]["edgeDirect"]["providers"][0].pop("sites", None)

    client.store.on_store.append(omit)
    result = await send_plan(client, TARGETS["edge"], planned)

    assert result.failed is None
    (finding,) = result.sent[0].verification
    assert finding.rule == "edge_direct_site_verification_unavailable"
    assert finding.data == {"operation": "delete", "reason": "site_list_not_returned"}


async def test_a_missing_retained_site_is_reported_alongside_the_edit() -> None:
    client = _site_world()
    known = _site_data(client.store.rows[EDGE_DS_ID])
    known.append({**copy.deepcopy(known[0]), "logicalId": NEW_SITE_ID})
    planned = await _site_plan(client, {SITE_ID: {"data": {"enabled": False}}})

    def lose_retained(new: dict[str, Any], _old: dict[str, Any] | None) -> None:
        del _site_data(new)[1:]

    client.store.on_store.append(lose_retained)
    result = await send_plan(client, TARGETS["edge"], planned)

    assert result.failed is None
    (finding,) = result.sent[0].verification
    assert finding.rule == "edge_direct_site_unapplied"
    assert finding.path.steps[-1] == ItemStep(NEW_SITE_ID)
    assert finding.data == {"operation": "retain"}


async def test_a_removed_provider_makes_its_site_deletion_unobservable() -> None:
    client = _site_world()
    document: Json = {"segments": {GLOBAL_NAME: {"edgeDirect": {"override": False}}}}
    planned = await plan_configuration_document(
        client, TARGETS["edge"], {"deviceSettings": document}
    )

    result = await send_plan(client, TARGETS["edge"], planned)

    assert result.failed is None
    (finding,) = result.sent[0].verification
    assert finding.rule == "edge_direct_site_verification_unavailable"
    assert finding.path.steps[-1] == ItemStep(SITE_ID)
    assert finding.data == {"operation": "delete", "reason": "provider_not_visible"}


@pytest.mark.parametrize("outcome", ["applied", "unapplied", "decode_unavailable"])
async def test_site_read_back_verifies_tunnel_secrets_without_exposing_them(
    monkeypatch: pytest.MonkeyPatch,
    *,
    outcome: str,
) -> None:
    client = _site_world()
    if outcome != "decode_unavailable":
        _strip_sites_from_update_answer(client, monkeypatch)
    values = {
        "{ENCRYPTED}tunnel": "tunnel-test-value",
        "{ENCRYPTED}neighbor": "neighbor-test-value",
    }

    async def decode(_enterprise: object, encrypted: str) -> str:
        if outcome == "decode_unavailable":
            raise httpx2.ReadTimeout("test decode timeout")
        return values[encrypted]

    monkeypatch.setattr(client, "decode_enterprise_key", decode)
    held = HeldSecrets()
    psk, md5 = [reference(held.put(value)) for value in values.values()]
    wanted: Json = {
        SITE_ID: {
            "data": {
                "primaryTunnel": {
                    "ikeAuth": {"psk": psk},
                    "bgpNeighbor": {"md5Password": md5},
                }
            }
        }
    }
    planned = await _site_plan(client, wanted, secrets=as_provider(held))

    def encrypt(new: dict[str, Any], _old: dict[str, Any] | None) -> None:
        data = _site_data(new)[0]["data"]
        tunnel = data["primaryTunnel"]
        assert {tunnel["ikeAuth"]["psk"], tunnel["bgpNeighbor"]["md5Password"]} == set(
            values.values()
        )
        if outcome != "unapplied":
            tunnel["ikeAuth"]["psk"] = "{ENCRYPTED}tunnel"
            tunnel["bgpNeighbor"]["md5Password"] = "{ENCRYPTED}neighbor"
        else:
            del data["primaryTunnel"]

    client.store.on_store.append(encrypt)
    result = await send_plan(client, TARGETS["edge"], planned)

    assert result.failed is None
    assert len(result.sent) == 1
    assert result.ok is (outcome == "applied")
    assert bool(result.sent[0].verification) is (outcome != "applied")
    if outcome == "decode_unavailable":
        (finding,) = result.sent[0].verification
        assert finding.rule == "edge_direct_site_verification_unavailable"
    assert all(value not in repr(result) for value in (*values, *values.values()))


GUEST_WITH_HUB: Final[Any] = {
    "deviceSettings": {
        "segments": {
            GUEST[1]: {
                "_op": "add",
                "vpn": {
                    "enabled": True,
                    "hub_edges": {
                        "enabled": True,
                        "vpn_hubs": {
                            HUB_A.logical_id: {
                                "_op": "add",
                                "name": HUB_A.name,
                                "type": "edgeHub",
                            }
                        },
                    },
                },
            }
        }
    }
}


HUB_IN_GUEST: Final[Any] = {
    "deviceSettings": {
        "segments": {
            GUEST[1]: {
                "vpn": {
                    "hub_edges": {
                        "enabled": True,
                        "vpn_hubs": {
                            HUB_A.logical_id: {
                                "_op": "add",
                                "name": HUB_A.name,
                                "type": "edgeHub",
                            }
                        },
                    }
                }
            }
        }
    }
}


async def three_rounds(client: MockVcoClient) -> ConfigurationPlan:
    planned = await plan_configuration_document(client, PROFILE, GUEST_WITH_HUB)
    assert [len(r) for r in planned.plan.rounds] == [3, 1, 1]
    client.store.requests.clear()
    return planned


@pytest.mark.parametrize("collection", ["profiles", "edges"])
@pytest.mark.parametrize(
    ("answer", "applied"),
    [({"rows": 0}, False), ({}, False), ({}, True), ({"rows": 1}, True)],
    ids=["zero", "missing-count", "confirmed-absent", "positive-count"],
)
async def test_create_record_deletes_require_confirmation(
    monkeypatch: pytest.MonkeyPatch,
    collection: str,
    answer: dict[str, int],
    *,
    applied: bool,
) -> None:
    client = enterprise_client((P1, "P1"))
    client.store.enterprise_id = 7
    if collection == "edges":
        add_edge_configuration(client, EDGE, EDGE_CONFIG, P1)
        name, candidate, records = "Hub", EDGE, client.store.edges
        delete = "edge/deleteEdge"
        listing = "enterprise/getEnterpriseEdgeList"
    else:
        name, candidate, records = "P1", P1, client.store.configurations
        delete = "configuration/deleteConfiguration"
        listing = "enterprise/getEnterpriseConfigurations"
    planned = await plan_enterprise_save(
        client, 7, creates={collection: {name: {"_op": "delete"}}}
    )
    handle = client.store.handle

    def reply(method: str, params: dict[str, Any]) -> object:
        if method == delete:
            if applied:
                _ = handle(method, params)
            return answer
        return handle(method, params)

    monkeypatch.setattr(client.store, "handle", reply)
    client.store.requests.clear()
    result = await send_save(client, planned)

    assert result.ok is applied
    assert (candidate not in records) is applied
    if not applied:
        assert result.failed is not None
        assert isinstance(result.failed[1], LookupError)
    requests = client.store.requests
    deleted_at = next(i for i, (method, _) in enumerate(requests) if method == delete)
    after = requests[deleted_at + 1 :]
    if collection == "profiles" and answer.get("rows") == 1:
        assert not after
    else:
        assert len(after) == 1
        [(method, params)] = after
        assert method == listing
        assert params["enterpriseId"] == 7
        if collection == "edges":
            assert params["edgeIds"] == [candidate]


async def test_an_edge_delete_without_an_identifiable_readback_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client = enterprise_client((P1, "P1"))
    add_edge_configuration(client, EDGE, EDGE_CONFIG, P1)
    planned = await plan_enterprise_save(
        client, None, creates={"edges": {"Hub": {"_op": "delete"}}}
    )
    handle = client.store.handle

    def ambiguous(method: str, params: dict[str, Any]) -> object:
        if method == "edge/deleteEdge":
            return {"rows": 0}
        if method == "enterprise/getEnterpriseEdgeList" and params.get("edgeIds") == [
            EDGE
        ]:
            return {"metaData": {"more": False}, "data": [{"name": "Hub"}]}
        return handle(method, params)

    monkeypatch.setattr(client.store, "handle", ambiguous)
    result = await send_save(client, planned)

    assert not result.ok
    assert result.failed is not None
    assert isinstance(result.failed[1], LookupError)


@pytest.mark.parametrize("refused", [True, False], ids=["refused", "unconfirmed"])
async def test_a_planned_edge_delete_dispatches_through_the_client_operation(
    monkeypatch: pytest.MonkeyPatch, *, refused: bool
) -> None:
    client = enterprise_client((P1, "P1"))
    add_edge_configuration(client, EDGE, EDGE_CONFIG, P1)
    planned = await plan_enterprise_save(
        client, None, creates={"edges": {"Hub": {"_op": "delete"}}}
    )

    async def delete_with_custom_policy(request: DeleteEdge) -> None:
        assert request.id_ == EDGE
        if refused:
            raise PermissionError("custom deletion policy")

    monkeypatch.setattr(client, "delete_edge", delete_with_custom_policy)
    result = await send_save(client, planned)

    assert result.failed is not None
    assert isinstance(result.failed[1], PermissionError if refused else LookupError)
    assert EDGE in client.store.edges


async def test_a_one_module_plan_is_sent_and_every_edit_held() -> None:
    client = world()
    planned = await plan_configuration_document(client, PROFILE, {"firewall": DENY_B})
    client.store.requests.clear()
    result = await send_plan(client, PROFILE, planned)
    assert result.ok
    assert all_held(result)
    assert (result.failed, result.not_sent, result.stale) == (None, (), ())
    (guard, (method, update)) = sends(client)
    assert guard == (MODULES, {"configurationId": CONFIG, "noData": True})
    assert method == UPDATE
    assert update["returnData"] is True
    assert update["version"] == planned.units["firewall"].version
    rules = global_rules(stored_data(client, "profile", "firewall"), "outbound")
    assert rules[1]["action"]["allow_or_deny"] == "deny"


def _active_ha_client() -> MockVcoClient:
    client = enterprise_client((P1, "Profile"))
    add_edge_configuration(client, EDGE, EDGE_CONFIG, P1)
    module_id = EDGE_CONFIG + 10
    row = client.store.rows[module_id]
    row["data"]["ha"] = {"enabled": True, "interface": "GE1"}
    row["data"]["lan"]["interfaces"] = [
        {"name": port, "type": "wired", "portMode": "access", "override": True}
        for port in ("GE1", "GE2")
    ]
    client.store.processor_refs[module_id] = {}
    return client


async def test_staged_ha_writes_preserve_the_edge_segment_association() -> None:
    client = _active_ha_client()
    row = client.store.rows[EDGE_CONFIG + 10]
    target = ModuleTarget(edge_id=EDGE)
    planned = await plan_configuration_document(
        client, target, {"deviceSettings": {"ha": {"interface": "GE2"}}}
    )
    result = await send_plan(client, target, planned)

    assert result.ok
    first, last = result.sent
    segment_ref = "deviceSettings:segment"
    initial = row["refs"][segment_ref]["enterpriseObjectId"]
    for sent in (first, last):
        answer = cast("dict[str, Any]", sent.answer)
        assert answer["refs"][segment_ref]["enterpriseObjectId"] == initial
    writes = [params for method, params in sends(client) if method == UPDATE]
    assert [w["_update"]["data"]["ha"]["enabled"] for w in writes] == [False, True]
    assert isinstance(first.answer, dict)
    assert writes[1]["version"] == first.answer["version"]


HA_TUNNELS = ("primaryTunnel", "backupTunnel")
HA_TUNNEL_PATH = "segments[].edgeDirect.providers[].sites[].data"
PREFIX_TAG_REF = "deviceSettings:interface:prefixTag"


def _ike_auth(module: Json, tunnel: str) -> dict[str, Any]:
    data = cast("dict[str, Any]", module)
    return data["segments"][0]["edgeDirect"]["providers"][0]["sites"][0]["data"][
        tunnel
    ]["ikeAuth"]


def _hold_tunnel_psks(client: MockVcoClient, psks: dict[str, str]) -> None:
    data = client.store.rows[EDGE_CONFIG + 10]["data"]
    link = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"
    data["segments"][0]["edgeDirect"] = {
        "override": True,
        "providers": [
            {
                "logicalId": "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
                "config": {},
                "sites": [
                    {
                        "logicalId": "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
                        "data": {
                            "linkInternalLogicalId": link,
                            **{
                                tunnel: {"ikeAuth": {"psk": psk}}
                                for tunnel, psk in psks.items()
                            },
                        },
                    }
                ],
            }
        ],
    }


def _ha_successor(planned: ConfigurationPlan, case: str) -> ConfigurationPlan:
    if case not in ("explicit", "unlinked"):
        return planned
    first, last = steps_of(planned)
    assert isinstance(last, ModuleStep)
    if case == "explicit":
        changed = copy.deepcopy(last.data)
        _ike_auth(changed, "primaryTunnel")["psk"] = "{ENCRYPTED}mock-newly-requested"
        last = replace(last, data=changed)
    else:
        last = replace(last, version="unlinked-version")
    return with_rounds(planned, (first,), (last,))


def _alter_ha_stack(module: AnyStoredModule, case: str) -> None:
    if case == "stale":
        module.version = "other-version"
    elif case == "wrong-config":
        module.configuration_id = EDGE_CONFIG + 1
    elif case == "drift":
        cast("dict[str, Any]", module.raw_data)["ha"]["interface"] = "GE9"
    elif case == "missing-data":
        cast("dict[str, Any]", module.raw_data).clear()
    elif case == "lost-ref":
        cast("dict[str, Any]", module.raw_refs).clear()
    elif case in ("extra-ref", "extra-prefix-tag"):
        name = PRIMARY if case == "extra-ref" else PREFIX_TAG_REF
        cast("dict[str, Any]", module.raw_refs)[name] = service_row(
            name, DNS_A, 701, SEG0_OBJECT, SEG0
        )
    elif case == "lost-prefix-tag":
        del cast("dict[str, Any]", module.raw_refs)[PREFIX_TAG_REF]
    elif case == "indeterminate-ref":
        cast("dict[str, Any]", module.raw_refs)[PREFIX_TAG_REF] = {
            "id": 802,
            "ref": PREFIX_TAG_REF,
            "name": "Unverified read-back binding",
        }
    elif case == "unknown-refs":
        module._raw_refs = None  # pyright: ignore[reportPrivateUsage]


def _different_ha_answer(
    monkeypatch: pytest.MonkeyPatch, case: str
) -> list[GetEdgeConfigurationStack]:
    update = MockVcoClient.update_configuration_module
    stack = MockVcoClient.get_edge_configuration_stack
    reads: list[GetEdgeConfigurationStack] = []

    async def rendered(
        client: MockVcoClient,
        request: UpdateConfigurationModule,
        *,
        level: ConfigContext | None = None,
    ) -> AnyStoredModule | None:
        answer = await update(client, request, level=level)
        if answer is not None and request.update.data["ha"]["enabled"] is False:
            for tunnel in HA_TUNNELS:
                rendered_value = "mock-decoded-answer" if case == "decoded" else "***"
                _ike_auth(cast("Json", answer.raw_data), tunnel)["psk"] = rendered_value
        return answer

    async def read(
        client: MockVcoClient, request: GetEdgeConfigurationStack
    ) -> GetEdgeConfigurationStackResult:
        edge, profile = await stack(client, request)
        if client.store.rows[EDGE_CONFIG + 10]["data"]["ha"]["enabled"]:
            return edge, profile
        reads.append(request)
        if case == "read-error":
            raise RuntimeError("synthetic stack read failed")
        assert isinstance(edge.modules, list)
        (module,) = edge.modules
        _alter_ha_stack(module, case)
        return edge, profile

    monkeypatch.setattr(MockVcoClient, "update_configuration_module", rendered)
    monkeypatch.setattr(MockVcoClient, "get_edge_configuration_stack", read)
    return reads


@pytest.mark.parametrize(
    "case",
    [
        "decoded",
        "masked",
        "same",
        "stale",
        "wrong-config",
        "drift",
        "missing-data",
        "read-error",
        "lost-ref",
        "extra-ref",
        "lost-prefix-tag",
        "extra-prefix-tag",
        "indeterminate-ref",
        "unknown-refs",
    ],
)
async def test_ha_uses_exact_edge_stack_readback_when_update_hides_psks(
    monkeypatch: pytest.MonkeyPatch, case: str
) -> None:
    client = _active_ha_client()
    if case == "unknown-refs":
        client.store.rows[EDGE_CONFIG + 10]["refs"].clear()
    elif case == "lost-prefix-tag":
        client.store.rows[EDGE_CONFIG + 10]["refs"][PREFIX_TAG_REF] = service_row(
            PREFIX_TAG_REF, DNS_A, 701, SEG0_OBJECT, SEG0
        )
    elif case == "indeterminate-ref":
        client.store.rows[EDGE_CONFIG + 10]["refs"][PREFIX_TAG_REF] = {
            "id": 801,
            "ref": PREFIX_TAG_REF,
            "name": "Unverified staged binding",
        }
    before = {tunnel: f"{{ENCRYPTED}}mock-original-{tunnel}" for tunnel in HA_TUNNELS}
    after = {tunnel: f"{{ENCRYPTED}}mock-readback-{tunnel}" for tunnel in HA_TUNNELS}
    _hold_tunnel_psks(client, before)
    rereads = _different_ha_answer(monkeypatch, case)
    if case != "same":
        rewrites = tuple(
            answers.Rewrite(
                "deviceSettings",
                "edge",
                f"{HA_TUNNEL_PATH}.{tunnel}.ikeAuth.psk",
                before[tunnel],
                after[tunnel],
                "synthetic",
                "update",
            )
            for tunnel in HA_TUNNELS
        )
        monkeypatch.setattr(answers, "ANSWERS", (*answers.ANSWERS, *rewrites))

    async def decode(_client: MockVcoClient, enterprise_id: object, cipher: str) -> str:
        assert enterprise_id == 9
        assert cipher in (*before.values(), *after.values())
        return "synthetic same secret"

    monkeypatch.setattr(MockVcoClient, "decode_enterprise_key", decode)
    target = ModuleTarget(edge_id=EDGE, enterprise_id=9)
    planned = await plan_configuration_document(
        client, target, {"deviceSettings": {"ha": {"interface": "GE2"}}}
    )

    result = await send_plan(client, target, planned)

    assert result.failed is None
    assert len(rereads) == 1
    assert (rereads[0].edge_id, rereads[0].enterprise_id) == (EDGE, 9)
    writes = [params for method, params in sends(client) if method == UPDATE]
    if case in ("decoded", "masked", "same"):
        assert result.ok
        assert not result.server_changes
        first, _ = result.sent
        authoritative = cast("dict[str, Json]", first.answer)
        assert writes[1]["version"] == authoritative["version"]
        expected = before if case == "same" else after
        for tunnel in HA_TUNNELS:
            assert _ike_auth(authoritative["data"], tunnel)["psk"] == expected[tunnel]
            assert (
                _ike_auth(writes[1]["_update"]["data"], tunnel)["psk"]
                == expected[tunnel]
            )
        assert result.secrets.decrypts == (0 if case == "same" else 4)
    else:
        assert len(result.sent) == len(result.not_sent) == 1
        assert result.server_changes
        assert result.secrets.decrypts == 0


@pytest.mark.parametrize(
    "case",
    [
        "equal",
        "different",
        "refused",
        "decoder-error",
        "unrelated",
        "ordinary",
        "explicit",
        "plaintext",
        "mask",
        "unlinked",
    ],
)
async def test_ha_stage_holds_back_unless_unedited_psks_compare_equal(
    monkeypatch: pytest.MonkeyPatch, case: str
) -> None:
    client = _active_ha_client()
    original = {tunnel: f"{{ENCRYPTED}}mock-original-{tunnel}" for tunnel in HA_TUNNELS}
    readback = {tunnel: f"{{ENCRYPTED}}mock-readback-{tunnel}" for tunnel in HA_TUNNELS}
    if case in ("plaintext", "mask"):
        readback["primaryTunnel"] = "***" if case == "mask" else "mock-plaintext"
    _hold_tunnel_psks(client, original)
    rewrites = [
        answers.Rewrite(
            "deviceSettings",
            "edge",
            f"{HA_TUNNEL_PATH}.{tunnel}.ikeAuth.psk",
            original[tunnel],
            readback[tunnel],
            "synthetic",
            "update",
        )
        for tunnel in HA_TUNNELS
    ]
    if case == "unrelated":
        rewrites.append(
            answers.Rewrite(
                "deviceSettings",
                "edge",
                f"{HA_TUNNEL_PATH}.primaryTunnel.syntheticField",
                answers.ANY,
                "192.0.2.1",
                "synthetic",
                "update",
            )
        )
    monkeypatch.setattr(answers, "ANSWERS", (*answers.ANSWERS, *rewrites))
    decoded: list[str] = []

    async def decode(
        _client: MockVcoClient, enterprise_id: object, ciphertext: str
    ) -> str:
        assert enterprise_id == 9
        decoded.append(ciphertext)
        if case == "refused":
            raise VcoOperationError("decode", "fixture refusal")
        if case == "decoder-error":
            raise RuntimeError("synthetic decoder error")
        if case == "different" and ciphertext == readback["primaryTunnel"]:
            return "fixture-different"
        return "fixture-equal"

    monkeypatch.setattr(MockVcoClient, "decode_enterprise_key", decode)
    target = ModuleTarget(edge_id=EDGE, enterprise_id=9)
    desired: Json = (
        {"auto_sim_switchover": {"enabled": True}}
        if case == "ordinary"
        else {"ha": {"interface": "GE2"}}
    )
    planned = await plan_configuration_document(
        client, target, {"deviceSettings": desired}
    )
    result = await send_plan(client, target, _ha_successor(planned, case))

    assert result.failed is None
    assert not result.lost
    assert not result.reference_losses
    assert result.secrets.decrypts == len(decoded)
    writes = [params for method, params in sends(client) if method == UPDATE]
    if case == "equal":
        assert result.ok
        assert not result.server_changes
        first, last = result.sent
        assert all(isinstance(step, ModuleStep) for step in (first.step, last.step))
        raw_answer = cast("dict[str, Json]", first.answer)
        assert writes[1]["version"] == raw_answer["version"]
        for tunnel in HA_TUNNELS:
            assert _ike_auth(raw_answer["data"], tunnel)["psk"] == readback[tunnel]
            assert (
                _ike_auth(writes[1]["_update"]["data"], tunnel)["psk"]
                == readback[tunnel]
            )
        assert set(decoded) == set(original.values()) | set(readback.values())
    else:
        assert len(writes) == len(result.sent) == 1
        assert bool(result.not_sent) is (case != "ordinary")
        assert bool(decoded) is (case in ("different", "refused", "decoder-error"))
        assert bool(result.server_changes) is (case != "ordinary")


async def test_a_new_segment_with_a_hub_is_sent_in_three_rounds_with_the_versions_answered(  # noqa: E501 (a long test name)
) -> None:
    client = await hub_world()
    planned = await three_rounds(client)
    result = await send_plan(client, PROFILE, planned)
    assert result.failed is None
    assert result.not_sent == ()
    methods = [method for method, _ in sends(client)]
    assert methods == [MODULES, UPDATE, MODULES, UPDATE, UPDATE, ENABLE, UPDATE]
    ds_writes = [p for m, p in sends(client) if m == UPDATE and p["id"] == DS_ID]
    first, second = ds_writes
    answered = result.sent[0].answer
    assert isinstance(answered, dict)
    assert first["version"] == planned.units["deviceSettings"].version
    assert second["version"] == answered["version"]
    assert second["version"] != first["version"]


async def test_a_new_segment_with_a_hub_is_accepted_by_the_vcos_hub_check() -> None:
    client = await hub_world()
    client.store.vpn_check = True
    result = await send_plan(client, PROFILE, await three_rounds(client))
    assert result.failed is None
    assert result.ok
    writes = [
        (method, params)
        for method, params in sends(client)
        if method == ENABLE or (method == UPDATE and params["id"] == DS_ID)
    ]
    (first_method, first), (role_method, role), (last_method, last) = writes
    assert (first_method, role_method, last_method) == (UPDATE, ENABLE, UPDATE)
    assert role["segmentObjectId"] == GUEST[3]
    assert (
        first["_update"]["data"]["segments"][1]["vpn"]["edgeToEdgeHub"]["enabled"]
        is False
    )
    final = last["_update"]["data"]["segments"][1]["vpn"]["edgeToEdgeHub"]
    assert final["enabled"] is True
    assert [hub["logicalId"] for hub in final["vpnHubs"]] == [HUB_A.logical_id]
    assert (
        client.store.rows[DS_ID]["data"]["segments"][1]["vpn"]["edgeToEdgeHub"] == final
    )


async def test_an_inserted_modules_id_fills_the_later_step() -> None:
    client = world()
    del client.store.rows[EDGE_FW_ID]
    target = TARGETS["edge"]
    planned = await plan_configuration_document(client, target, {"firewall": DENY_B})
    (insert,) = steps_of(planned)
    assert isinstance(insert, ModuleStep)
    assert insert.insert
    data = copy.deepcopy(cast("dict[str, Any]", insert.data))
    global_rules(data, "outbound")[0]["name"] = "renamed"
    later = ModuleStep(
        "firewall",
        placeholder("answer", 0, "id"),
        placeholder("version", 0),
        data,
        None,
        insert=False,
    )
    client.store.requests.clear()
    result = await send_plan(client, target, with_rounds(planned, (insert,), (later,)))
    assert result.failed is None
    (inserted,) = [p for m, p in sends(client) if m == INSERT]
    (updated,) = [p for m, p in sends(client) if m == UPDATE]
    (row_id,) = [
        i
        for i, row in client.store.rows.items()
        if row["name"] == "firewall"
        and row["configurationId"] == inserted["configurationId"]
    ]
    assert updated["id"] == row_id
    assert updated["version"] == result.sent[0].answer["version"]  # pyright: ignore[reportIndexIssue, reportOptionalSubscript, reportCallIssue, reportArgumentType]
    names = [
        r["name"] for r in global_rules(client.store.rows[row_id]["data"], "outbound")
    ]
    assert names[0] == "renamed"


async def test_a_role_calls_answer_fills_the_refs_of_the_next_write() -> None:
    client = await hub_world()
    planned = await three_rounds(client)
    last = steps_of(planned)[-1]
    assert isinstance(last, ModuleStep)
    assert last.refs is not None
    result = await send_plan(client, PROFILE, planned)
    assert result.failed is None
    enabled = result.sent[3].answer
    assert isinstance(enabled, dict)
    service = enabled["id"]
    assert isinstance(service, int)
    *_, (method, params) = sends(client)
    assert method == UPDATE
    (row,) = params["_update"]["refs"]["deviceSettings:vpn:edgeHub"]
    assert row["enterpriseObjectId"] == service
    assert "_placeholder" not in repr(params)


async def test_a_placeholder_left_in_a_payload_stops_the_step_with_nothing_sent() -> (
    None
):
    client = world()
    planned = await plan_configuration_document(client, PROFILE, {"firewall": DENY_B})
    (step,) = steps_of(planned)
    assert isinstance(step, ModuleStep)
    data = copy.deepcopy(cast("dict[str, Any]", step.data))
    global_rules(data, "outbound")[0]["name"] = placeholder("version", 7)
    bad = replace(step, data=data)
    client.store.requests.clear()
    result = await send_plan(client, PROFILE, with_rounds(planned, (bad,)))
    assert result.failed is not None
    failed, error = result.failed
    assert failed is bad
    assert isinstance(error, UnsentValues)
    assert len(error.paths) == 1
    assert [m for m, _ in sends(client) if m == UPDATE] == []
    assert not result.ok


async def test_a_change_by_another_writer_before_the_save_refuses_it_with_the_fresh_plan(  # noqa: E501 (a long test name)
) -> None:
    client = world()
    fw_id = MODULE_IDS["profile", "firewall"]
    documents: Any = {"firewall": DENY_B}

    async def replan() -> ConfigurationPlan:
        return await plan_configuration_document(client, PROFILE, documents)

    planned = await replan()

    def deny_b(row: dict[str, Any]) -> None:
        global_rules(row["data"], "outbound")[1]["action"]["allow_or_deny"] = "deny"

    client.store.other_writer(fw_id, deny_b)
    client.store.requests.clear()
    with pytest.raises(PlanChanged) as raised:
        _ = await send_plan(client, PROFILE, planned, replan=replan)
    assert raised.value.fresh is not None
    assert raised.value.fresh.plan.rounds == ()
    assert [f.rule for f in raised.value.findings] == ["plan_changed"]
    with pytest.raises(PlanChanged) as unplanned:
        _ = await send_plan(client, PROFILE, planned)
    assert unplanned.value.fresh is None
    assert [m for m, _ in sends(client) if m == UPDATE] == []


async def test_an_unrelated_change_by_another_writer_sends_the_fresh_plan() -> None:
    client = world()
    fw_id = MODULE_IDS["profile", "firewall"]
    documents: Any = {"firewall": DENY_B}

    async def replan() -> ConfigurationPlan:
        return await plan_configuration_document(client, PROFILE, documents)

    planned = await replan()

    def rename_a(row: dict[str, Any]) -> None:
        global_rules(row["data"], "outbound")[0]["name"] = "z"

    client.store.other_writer(fw_id, rename_a)
    result = await send_plan(client, PROFILE, planned, replan=replan)
    assert result.ok
    names = [
        r["name"]
        for r in global_rules(stored_data(client, "profile", "firewall"), "outbound")
    ]
    assert names == ["z", "b"]


async def test_a_lost_answer_reads_back_and_a_clean_read_lets_the_next_write_go() -> (
    None
):
    client = await hub_world()
    planned = await three_rounds(client)
    client.store.lose_answers = {1}
    result = await send_plan(client, PROFILE, planned)
    assert result.failed is None
    assert (result.not_sent, result.stale) == ((), ())
    methods = [m for m, _ in sends(client)]
    assert methods[:3] == [MODULES, UPDATE, MODULES]
    ds_writes = [p for m, p in sends(client) if m == UPDATE and p["id"] == DS_ID]
    assert len(ds_writes) == 2
    read = result.sent[0].answer
    assert isinstance(read, dict)
    assert ds_writes[1]["version"] == read["version"]


async def test_a_lost_answer_with_another_writers_change_stops_the_unit_as_stale() -> (
    None
):
    client = await hub_world()
    planned = await three_rounds(client)
    client.store.lose_answers = {1}
    read = client.get_configuration_modules
    changed: list[bool] = []

    async def read_after_another_writer(*args: Any, **kwargs: Any) -> Any:
        if not changed:
            changed.append(True)

            def edit(row: dict[str, Any]) -> None:
                row["data"]["segments"][0]["vpn"]["edgeToEdge"] = True

            client.store.other_writer(DS_ID, edit)
        return await read(*args, **kwargs)

    client.get_configuration_modules = read_after_another_writer  # pyright: ignore[reportAttributeAccessIssue] (another writer between the lost answer and the read back)
    result = await send_plan(client, PROFILE, planned)
    steps = steps_of(planned)
    assert result.failed is None
    assert result.stale == ("deviceSettings",)
    assert result.not_sent == (steps[3], steps[4])
    assert ENABLE not in [m for m, _ in client.store.requests]
    assert result.server_changes["deviceSettings"]
    assert not result.ok
    ds_writes = [p for m, p in sends(client) if m == UPDATE and p["id"] == DS_ID]
    assert len(ds_writes) == 1


def another_writer_before_the_first_write(client: MockVcoClient) -> None:
    update = client.update_configuration_module
    changed: list[bool] = []

    async def write_after_another_writer(*args: Any, **kwargs: Any) -> Any:
        if not changed:
            changed.append(True)

            def edit(row: dict[str, Any]) -> None:
                row["data"]["segments"][0]["vpn"]["edgeToEdge"] = True

            client.store.other_writer(DS_ID, edit)
        return await update(*args, **kwargs)

    client.update_configuration_module = write_after_another_writer  # pyright: ignore[reportAttributeAccessIssue] (another writer between the guard and the first write)


async def test_a_version_refusal_stops_the_save_before_any_later_step() -> None:
    client = await hub_world()
    client.store.conditional_check = True
    planned = await three_rounds(client)
    another_writer_before_the_first_write(client)
    result = await send_plan(client, PROFILE, planned)
    steps = steps_of(planned)
    assert result.failed is not None
    assert result.failed[0] is steps[0]
    assert isinstance(result.failed[1], ConfigConflictError)
    assert result.sent == ()
    assert result.not_sent == tuple(steps[1:])
    assert not result.ok
    methods = [m for m, _ in client.store.requests]
    assert ENABLE not in methods
    assert [p["id"] for m, p in sends(client) if m == UPDATE] == [DS_ID]


async def test_a_stale_answer_from_a_vco_with_its_check_off_stops_the_save_and_keeps_the_other_writers_change(  # noqa: E501 (a long test name)
) -> None:
    client = await hub_world()
    planned = await three_rounds(client)
    another_writer_before_the_first_write(client)
    result = await send_plan(client, PROFILE, planned)
    steps = steps_of(planned)
    assert result.failed is not None
    assert result.failed[0] is steps[0]
    assert result.not_sent == tuple(steps[1:])
    assert not result.ok
    assert ENABLE not in [m for m, _ in client.store.requests]
    assert [p["id"] for m, p in sends(client) if m == UPDATE] == [DS_ID]
    assert client.store.rows[DS_ID]["data"]["segments"][0]["vpn"]["edgeToEdge"]


async def test_a_failed_step_stops_the_save_and_lists_what_was_not_sent() -> None:
    client = await hub_world()
    planned = await three_rounds(client)
    client.store.fail_writes = {2}
    result = await send_plan(client, PROFILE, planned)
    steps = steps_of(planned)
    assert result.failed is not None
    assert result.failed[0] is steps[1]
    assert [s.step for s in result.sent] == [steps[0]]
    assert result.not_sent == tuple(steps[2:])
    assert not result.ok
    assert [m for m, _ in sends(client)][-1] == UPDATE


async def test_a_save_stopped_after_an_enable_finishes_without_a_second_enable() -> (
    None
):
    client = await hub_world()
    client.store.vpn_check = True
    planned = await three_rounds(client)
    client.store.fail_writes = {4}
    first = await send_plan(client, PROFILE, planned)
    assert first.failed is not None
    assert isinstance(first.failed[0], ModuleStep)
    assert [type(s.step) for s in first.sent][-1] is CallStep
    again = await plan_configuration_document(client, PROFILE, HUB_IN_GUEST)
    assert all(isinstance(s, ModuleStep) for s in steps_of(again))
    second = await send_plan(client, PROFILE, again)
    assert second.ok
    enables = [m for m, _ in client.store.requests if m == ENABLE]
    assert len(enables) == 1
    replayed = await plan_configuration_document(client, PROFILE, HUB_IN_GUEST)
    assert replayed.plan.rounds == ()


async def pipeline_save(
    client: MockVcoClient, target: ModuleTarget, module: str, document: Json
) -> SaveResult:
    pipeline = ConfigPipeline(client)
    state = await (
        pipeline.load(target.edge_id)
        if target.edge_id is not None
        else pipeline.load_profile(cast("int", target.profile_id))
    )
    state = await pipeline.apply(state, document, at=module)
    return await pipeline.save(state)


@pytest.mark.parametrize("layer", ["edge", "profile"])
@pytest.mark.parametrize(
    ("module", "document"),
    [
        ("firewall", DENY_B),
        ("QOS", in_global("rules", {"voice": {"match": {"dscp": 5}}})),
    ],
    ids=["firewall", "QOS"],
)
async def test_a_pipeline_save_sends_through_send_plan(
    layer: str, module: str, document: Json
) -> None:
    client = world()
    result = await pipeline_save(client, TARGETS[layer], module, document)
    assert result.ok
    assert all_held(result)
    (guard, (method, update)) = [
        (m, p)
        for m, p in client.store.requests
        if m == UPDATE or (m == MODULES and p.get("noData"))
    ]
    assert guard[0] == MODULES
    assert method == UPDATE
    assert update["id"] == MODULE_IDS[layer, module]
    assert update["returnData"] is True
    replay = await pipeline_save(client, TARGETS[layer], module, document)
    assert replay.sent == ()
    assert replay.ok


async def test_a_refused_plan_sends_nothing() -> None:
    client = world()
    planned = await plan_configuration_document(
        client, PROFILE, {"qos": in_global("rules", {"web": {"match": {"dscp": 9}}})}
    )
    client.store.requests.clear()
    result = await send_plan(client, PROFILE, planned)
    assert not result.ok
    assert result.sent == ()
    assert sends(client) == []
    assert planned.plan == Plan((), planned.plan.findings)


@pytest.mark.parametrize("version", [None, ""])
async def test_an_update_of_a_module_with_no_version_fails_with_nothing_sent(
    version: str | None,
) -> None:
    client = world()
    planned = await plan_configuration_document(client, PROFILE, {"firewall": DENY_B})
    (step,) = steps_of(planned)
    assert isinstance(step, ModuleStep)
    unversioned = replace(step, version=version)
    client.store.requests.clear()
    result = await send_plan(client, PROFILE, with_rounds(planned, (unversioned,)))
    assert result.failed is not None
    assert result.failed[0] is unversioned
    assert isinstance(result.failed[1], VersionRequiredError)
    assert "unconditional" not in str(result.failed[1])
    assert "write_module" not in str(result.failed[1])
    assert result.sent == ()
    assert [m for m, _ in sends(client) if m == UPDATE] == []
    assert not result.ok


def drop_the_guest_add_from_the_first_write(client: MockVcoClient) -> None:
    update = client.update_configuration_module
    dropped: list[bool] = []

    async def write_without_guest(request: Any, **kwargs: Any) -> Any:
        if not dropped and request.configuration_module_id == DS_ID:
            dropped.append(True)
            request = request.model_copy(deep=True)
            data = request.update.data
            data["segments"] = [s for s in data["segments"] if GUEST[2] not in repr(s)]
        return await update(request, **kwargs)

    client.update_configuration_module = write_without_guest  # pyright: ignore[reportAttributeAccessIssue] (the VCO stores the write without the new segment)


async def test_a_lost_segment_add_holds_back_the_enable_of_the_next_round() -> None:
    client = await hub_world()
    planned = await three_rounds(client)
    client.store.lose_answers = {1}
    drop_the_guest_add_from_the_first_write(client)
    result = await send_plan(client, PROFILE, planned)
    steps = steps_of(planned)
    assert result.failed is None
    assert result.lost["deviceSettings"]
    assert result.stale == ("deviceSettings",)
    assert ENABLE not in [m for m, _ in client.store.requests]
    assert steps[3] in result.not_sent
    assert steps[4] in result.not_sent
    assert not result.ok


async def test_a_replan_with_a_refusal_sends_nothing() -> None:
    client = world()
    planned = await plan_configuration_document(client, PROFILE, {"firewall": DENY_B})
    refusal = Finding(
        Path((FieldStep("firewall"),)), Path(()), "refused", "refusal", {}
    )
    refused = replace(planned, plan=replace(planned.plan, findings=(refusal,)))

    async def changed(*_: object) -> frozenset[str]:
        return frozenset({"firewall"})

    async def replan() -> ConfigurationPlan:
        return refused

    client.store.requests.clear()
    result = await send_plan(
        client, PROFILE, planned, changed_since=changed, replan=replan
    )
    assert result.sent == ()
    assert result.findings == (refusal,)
    assert not result.ok
    assert [m for m, _ in sends(client) if m == UPDATE] == []


@pytest.mark.parametrize(
    "reviewed_target",
    [ModuleTarget(profile_id=CONFIG, enterprise_id=7), ModuleTarget(edge_id=CONFIG)],
    ids=["enterprise", "target-kind"],
)
async def test_send_refuses_approval_from_another_destination(
    reviewed_target: ModuleTarget,
) -> None:
    client = world()
    documents: Any = {"firewall": DENY_B}
    planned = await plan_configuration_document(client, PROFILE, documents)
    reviewed = await plan_configuration_document(client, reviewed_target, documents)
    # Isolate target identity from the resolved ID and the contents of the edit.
    reviewed = replace(
        reviewed, plan=planned.plan, units=planned.units, configuration_id=CONFIG
    )
    client.store.requests.clear()

    with pytest.raises(PlanChanged):
        _ = await send_plan(client, PROFILE, planned, expect=reviewed)

    assert not [m for m, _ in sends(client) if m in {UPDATE, INSERT, ENABLE}]


async def test_send_refuses_an_approval_without_a_target() -> None:
    client = world()
    planned = await plan_configuration_document(client, PROFILE, {"firewall": DENY_B})
    reviewed = ConfigurationPlan(planned.plan, planned.units, planned.configuration_id)
    client.store.requests.clear()

    with pytest.raises(PlanChanged):
        _ = await send_plan(client, PROFILE, planned, expect=reviewed)

    assert not [m for m, _ in sends(client) if m in {UPDATE, INSERT, ENABLE}]


@pytest.mark.parametrize("replan_destination", [False, True], ids=["preview", "replan"])
async def test_send_refuses_a_changed_configuration_id(
    *, replan_destination: bool
) -> None:
    client = world()
    planned = await plan_configuration_document(client, PROFILE, {"firewall": DENY_B})
    other = replace(planned, configuration_id=909)
    client.store.requests.clear()

    async def changed(*_args: object) -> frozenset[str]:
        return frozenset({"firewall"})

    async def replan() -> ConfigurationPlan:
        return other

    if replan_destination:
        with pytest.raises(PlanChanged):
            _ = await send_plan(
                client,
                PROFILE,
                planned,
                expect=planned,
                changed_since=changed,
                replan=replan,
            )
    else:
        with pytest.raises(PlanChanged):
            _ = await send_plan(client, PROFILE, planned, expect=other)

    assert not [m for m, _ in sends(client) if m in {UPDATE, INSERT, ENABLE}]


async def test_leaving_nat_dual_rules_out_sends_the_appended_rule_once() -> None:
    def entry(*addresses: str) -> dict[str, Any]:
        return {
            "segment": descriptor(GLOBAL),
            "nat": {
                "dualRules": [
                    {
                        "srcInsideCidrIp": address,
                        "srcInsideCidrPrefix": 24,
                        "srcInsideNetmask": "255.255.255.0",
                        "srcOutsideCidrIp": "10.9.0.0",
                        "srcOutsideCidrPrefix": 24,
                        "srcOutsideNetmask": "255.255.255.0",
                        "destInsideCidrIp": "",
                        "destInsideCidrPrefix": -1,
                        "destInsideNetmask": "",
                        "destOutsideCidrIp": "",
                        "destOutsideCidrPrefix": -1,
                        "destOutsideNetmask": "",
                    }
                    for address in addresses
                ]
            },
        }

    before = entry("10.0.0.0", "10.1.0.0")
    appended = entry("10.2.0.0")
    client = world(
        ds_entries=[
            entry("10.0.0.0", "10.1.0.0", "10.2.0.0"),
            {"segment": descriptor(GUEST)},
        ],
    )
    result = await save_module_before(
        client, PROFILE, "deviceSettings", {}, before={"segments": [before]}
    )
    assert result.ok
    (write,) = [
        p for method, p in sends(client) if method == UPDATE and p["id"] == DS_ID
    ]
    rules = write["_update"]["data"]["segments"][0]["nat"]["dualRules"]
    assert rules == appended["nat"]["dualRules"]
