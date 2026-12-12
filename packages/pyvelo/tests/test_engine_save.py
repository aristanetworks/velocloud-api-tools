import copy
import uuid
from types import SimpleNamespace
from typing import Any, Final, NamedTuple, cast

import hub_helpers
import pytest
from engine_save_support import (
    BRANCH_EDGE,
    BRANCH_QOS,
    CSS,
    EDGE_CONFIG,
    EDGE_ID,
    EDGE_QOS_ID,
    GLOBAL_NAME,
    HUB_PROFILE,
    HUB_SERVICE,
    MODULE_IDS,
    NSD_EDGE,
    NSD_GATEWAY,
    TARGETS,
    WEB,
    Service,
    firewall_rule,
    global_rules,
    hub_b_on_a_profile_without_global,
    in_global,
    module_data,
    plan_module,
    plan_module_before,
    profile_with_a_cluster_hub,
    profile_with_a_used_hub,
    qos_rule,
    save_module,
    save_module_before,
    serve_segments,
    service_world,
    stored_data,
    updates,
    world,
)
from enterprise_helpers import add_security_object
from hub_helpers import CLUSTER, HUB_A, HUB_B, backhaul_entry
from hub_helpers import backhaul_rule as _edge_backhaul_rule
from pydantic import MISSING
from pyvelo.client import engine_save
from pyvelo.client.engine_save import (
    edit_configuration,
    plan_configuration_document,
)
from pyvelo.client.enterprise_reads import plan_enterprise_save
from pyvelo.client.hub_reads import BACKHAUL_REF
from pyvelo.client.models.configuration import DeviceSettingsData
from pyvelo.client.plan_send import ModuleTarget
from pyvelo.client.schemas.edge import GetEdgeConfigurationStack
from pyvelo.config import ConfigPipeline
from pyvelo.engine import contracts
from pyvelo.engine.contracts import CallStep, ModuleStep
from pyvelo.engine.diff import Set, diff
from pyvelo.engine.document import document as written_document
from pyvelo.engine.document import named, read_document
from pyvelo.engine.draft import UnitKey
from pyvelo.engine.findings import refusals
from pyvelo.engine.paths import FieldStep, ItemStep, Path
from pyvelo.engine.places import Layer, Scope
from pyvelo.engine.roles import RoleKey
from pyvelo.engine.schema import MODULE_ROOTS, schema_of
from pyvelo.engine.views import items as items_of
from pyvelo.resolvers.registry import IDENTITIES, identity_named
from pyvelo.testing import MockVcoClient, make_module_json
from refs_helpers import CONFIG, QOS_ID
from resets import parse_reset
from segment_helpers import (
    GLOBAL,
    GUEST,
    descriptor,
    ds_entry,
)
from ui_bases import ui_module, ui_routed, ui_segment_entry

from .engine.document_support import profile_for

type Document = dict[str, Any]

WRITE_VERBS: Final = ("update", "insert", "delete", "enable", "disable")


def is_write(method: str) -> bool:
    return method.rpartition("/")[2].startswith(WRITE_VERBS)


EDGE_DS_ID: Final = 77

type Case = tuple[Document, list[str], bool]


def _new_qos_rule() -> dict[str, Any]:
    rule = qos_rule("video", "e")
    del rule["ruleLogicalId"], rule["name"]
    return rule


FIREWALL_CASES: dict[str, Case] = {
    "added": (
        in_global(
            "outbound", {"c": {"action": {"allow_or_deny": "deny"}, "match": {}}}
        ),
        ["a", "b", "c"],
        True,
    ),
    "changed": (
        in_global("outbound", {"b": {"action": {"allow_or_deny": "deny"}}}),
        ["a", "b"],
        True,
    ),
    "deleted": (in_global("outbound", {"b": {"_op": "delete"}}), ["a"], True),
    "renamed": (in_global("outbound", {"a": {"name": "z"}}), ["z", "b"], False),
}

QOS_CASES: dict[str, Case] = {
    "added_after_voice_and_changed": (
        in_global(
            "rules",
            {
                "video": {**_new_qos_rule(), "_position": {"after": "voice"}},
                "web": {"match": {"dscp": 9}},
            },
        ),
        ["voice", "video", "web"],
        True,
    ),
    "changed": (
        in_global("rules", {"voice": {"match": {"dscp": 5}}}),
        ["voice", "web"],
        True,
    ),
    "deleted": (in_global("rules", {"web": {"_op": "delete"}}), ["voice"], True),
    "renamed": (in_global("rules", {"voice": {"name": "z"}}), ["z", "web"], False),
}


class Scenario(NamedTuple):
    module: str
    key: str
    layer: str
    document: Document
    names: list[str]
    idempotent: bool


SCENARIOS = [
    pytest.param(
        Scenario(module, key, layer, *cases[case]), id=f"{module}-{layer}-{case}"
    )
    for module, key, cases in (
        ("firewall", "outbound", FIREWALL_CASES),
        ("QOS", "rules", QOS_CASES),
    )
    for layer in ("edge", "profile")
    for case in cases
]


@pytest.mark.parametrize("scenario", SCENARIOS)
async def test_a_document_saves_in_one_write(scenario: Scenario) -> None:
    client = world()
    target = TARGETS[scenario.layer]
    await save_module(client, target, scenario.module, scenario.document)
    (sent,) = updates(client)
    assert sent["id"] == MODULE_IDS[scenario.layer, scenario.module]
    data = stored_data(client, scenario.layer, scenario.module)
    assert sent["_update"]["data"] == data
    rules = global_rules(data, scenario.key)
    assert [r["name"] for r in rules] == scenario.names
    if scenario.idempotent:
        replay = await plan_module(client, target, scenario.module, scenario.document)
        assert replay.plan.rounds == ()


ADD_DOCUMENT = QOS_CASES["added_after_voice_and_changed"][0]
LAYERS = ["edge", "profile"]
MODULE_NAMES = ["firewall", "QOS"]


def a_change(module: str) -> Document:
    return (FIREWALL_CASES if module == "firewall" else QOS_CASES)["changed"][0]


@pytest.mark.parametrize("module", MODULE_NAMES)
async def test_an_edge_module_that_lacks_a_profile_segment_gets_the_empty_entry(
    module: str,
) -> None:
    client = world()
    await save_module(client, TARGETS["edge"], module, a_change(module))
    data = stored_data(client, "edge", module)
    assert [s["segment"]["name"] for s in data["segments"]] == [GLOBAL_NAME, "Guest"]
    replay = await plan_module(client, TARGETS["edge"], module, a_change(module))
    assert replay.plan.rounds == ()


@pytest.mark.parametrize("layer", LAYERS)
async def test_a_business_policy_rule_added_after_another_is_saved_once(
    layer: str,
) -> None:
    client = world()
    first = await save_module(client, TARGETS[layer], "QOS", ADD_DOCUMENT)
    second = await save_module(client, TARGETS[layer], "QOS", ADD_DOCUMENT)
    assert (len(first.sent), second.sent) == (1, ())
    assert len(updates(client)) == 1


@pytest.mark.parametrize("layer", LAYERS)
async def test_a_changed_rule_the_vco_gives_a_new_id_is_held(layer: str) -> None:
    client = world(issue_rule_ids=True)
    document = a_change("firewall")
    write = await save_module(client, TARGETS[layer], "firewall", document)
    assert write.ok
    assert write.server_changes == {}
    rules = global_rules(stored_data(client, layer, "firewall"), "outbound")
    assert rules[1]["ruleLogicalId"] != firewall_rule("b", "b")["ruleLogicalId"]
    replay = await plan_module(client, TARGETS[layer], "firewall", document)
    assert replay.plan.rounds == ()


async def test_a_segment_named_in_a_document_is_found_by_loading_the_names() -> None:
    client = world(edge_firewall=[{"segment": descriptor(GUEST), "outbound": []}])
    document = in_global(
        "outbound", {"c": {"action": {"allow_or_deny": "deny"}, "match": {}}}
    )
    planned = await plan_module(client, TARGETS["edge"], "firewall", document)
    names = [
        name for name, _ in client.calls if name == "get_enterprise_network_segments"
    ]
    assert names == ["get_enterprise_network_segments"]
    entry = next(
        s
        for s in module_data(planned, "firewall")["segments"]
        if s["segment"]["name"] == GLOBAL_NAME
    )
    assert entry["segment"] == {
        "segmentId": 0,
        "name": GLOBAL_NAME,
        "type": "REGULAR",
        "segmentLogicalId": "00000000-0000-0000-0000-000000000000",
    }


PRINTERS_RULE: Final[Any] = in_global(
    "outbound",
    {
        "c": {
            "action": {"allow_or_deny": "deny"},
            "match": {"sAddressGroup": "printers"},
        }
    },
)


OBJECT_GROUPS: Final = "enterprise/getObjectGroups"


def assert_each_group_type_read_once(client: MockVcoClient) -> None:
    types = [p.get("type") for m, p in client.store.requests if m == OBJECT_GROUPS]
    assert "address_group" in types
    assert len(types) == len(set(types)), types


async def test_a_name_that_needs_another_resolver_loads_it_once() -> None:
    client = world()
    _, logical_id = add_security_object(client, "address_group", "printers", [])
    planned = await plan_module(client, TARGETS["profile"], "firewall", PRINTERS_RULE)
    assert_each_group_type_read_once(client)
    added = global_rules(module_data(planned, "firewall"), "outbound")[-1]
    assert added["match"]["sAddressGroup"] == logical_id


async def test_a_name_the_loaded_names_lack_is_refused_as_names(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client = world()

    async def no_groups(_request: object) -> list[SimpleNamespace]:
        return []

    monkeypatch.setattr(client, "get_object_groups", no_groups, raising=False)
    document = in_global(
        "outbound",
        {
            "c": {
                "action": {"allow_or_deny": "deny"},
                "match": {"sAddressGroup": "printers"},
            }
        },
    )
    planned = await plan_module(client, TARGETS["profile"], "firewall", document)
    (refused,) = refusals(planned.plan.findings)
    assert refused.rule == "names"
    assert planned.plan.rounds == ()


async def test_a_configuration_plan_loads_a_name_it_needs_once() -> None:
    client = world()
    _, logical_id = add_security_object(client, "address_group", "printers", [])
    planned = await plan_configuration_document(
        client, TARGETS["profile"], {"firewall": PRINTERS_RULE}
    )
    found = planned.plan
    assert refusals(found.findings) == ()
    assert_each_group_type_read_once(client)
    ((step,),) = found.rounds
    assert isinstance(step, ModuleStep)
    data: Any = step.data
    added = global_rules(data, "outbound")[-1]
    assert added["match"]["sAddressGroup"] == logical_id


@pytest.mark.parametrize("objects", [None, {}], ids=["without", "with"])
async def test_an_enterprise_plan_reads_each_group_type_once(objects: Any) -> None:
    client = world()
    _ = add_security_object(client, "address_group", "printers", [])
    planned = await plan_enterprise_save(
        client,
        None,
        objects=objects,
        configurations={TARGETS["profile"]: {"firewall": PRINTERS_RULE}},
    )
    assert refusals(planned.plan.findings) == ()
    assert_each_group_type_read_once(client)


async def test_a_configuration_plan_refuses_a_name_the_loaded_names_lack(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client = world()

    async def no_groups(_request: object) -> list[SimpleNamespace]:
        return []

    monkeypatch.setattr(client, "get_object_groups", no_groups, raising=False)
    planned = await plan_configuration_document(
        client, TARGETS["profile"], {"firewall": PRINTERS_RULE}
    )
    (refused,) = refusals(planned.plan.findings)
    assert (refused.rule, refused.unit, refused.data["identity"]) == (
        "names",
        Path((FieldStep("firewall"),)),
        "AddressGroupIdentity",
    )
    assert planned.plan.rounds == ()


@pytest.mark.parametrize("identity", IDENTITIES)
def test_a_names_refusal_names_the_identity_the_adapter_loads(identity: type) -> None:
    assert identity_named(identity.__name__) is identity


SERVICE = HUB_SERVICE.logical_id
ROUTE = "edge2EdgeRouteAction"
CLOUD_ROUTE = "edge2CloudRouteAction"
DATA_CENTER_ROUTE = "edge2DataCenterRouteAction"
DATA_CENTER = "deviceSettings:dataCenter"
NSD = "deviceSettings:vpn:dataCenter"
WSS = "deviceSettings:wssIntegration"
CONFIGURATIONS = {"edge": (EDGE_CONFIG, EDGE_QOS_ID), "profile": (CONFIG, QOS_ID)}
QOS_ROOT = schema_of(MODULE_ROOTS["QOS"])


def hub_row_of(layer: str) -> dict[str, Any]:
    configuration_id, module_id = CONFIGURATIONS[layer]
    return hub_helpers.backhaul_row(
        HUB_A,
        service_id=HUB_SERVICE.object_id,
        service_logical_id=SERVICE,
        segment=GLOBAL,
        configuration_id=configuration_id,
        module_id=module_id,
    )


def backhaul_rule(name: str, *entries: dict[str, Any]) -> dict[str, Any]:
    rule = _edge_backhaul_rule(name, *entries)
    action = rule["action"]
    action[CLOUD_ROUTE]["routeCfg"] = action[ROUTE].pop("routeCfg")
    return rule


def backhaul_world() -> Any:
    return service_world(
        qos_rules=(backhaul_rule("hubbed", backhaul_entry(HUB_A, SERVICE)),),
        qos_refs={BACKHAUL_REF: hub_row_of("profile")},
        edge_qos_refs={BACKHAUL_REF: hub_row_of("edge")},
    )


def route(edges: dict[str, Any]) -> Document:
    return {"action": {CLOUD_ROUTE: {"routeCfg": {"backhaulEdges": edges}}}}


def _new_hub_rule() -> dict[str, Any]:
    rule = _new_qos_rule()
    rule["action"][CLOUD_ROUTE]["routeCfg"] = {
        "type": "edge",
        "backhaulEdges": {HUB_A.logical_id: backhaul_entry(HUB_A, SERVICE)},
    }
    return rule


def _css_rule(service: Service) -> dict[str, Any]:
    rule = _new_qos_rule()
    action = rule["action"]
    action["routeType"] = "edge2Cloud"
    action[CLOUD_ROUTE]["routePolicy"] = "backhaul"
    action[CLOUD_ROUTE]["routeCfg"] = {
        "type": service.type_,
        "name": service.name,
        "logicalId": service.logical_id,
    }
    return rule


def _nsd_rule(service: Service) -> dict[str, Any]:
    rule = _new_qos_rule()
    rule["match"]["dip"] = f"dc:{service.logical_id}"
    rule["action"]["routeType"] = "edge2DataCenter"
    rule["action"][DATA_CENTER_ROUTE]["routeCfg"] = {
        "name": service.name,
        "logicalId": service.logical_id,
    }
    return rule


def stored_refs(client: Any, layer: str) -> dict[str, Any]:
    return copy.deepcopy(client.store.rows[MODULE_IDS[layer, "QOS"]].get("refs", {}))


def stored_keys(client: Any, layer: str, name: str) -> list[tuple[str, int]]:
    held = stored_refs(client, layer).get(name, [])
    rows = held if isinstance(held, list) else [held]
    return sorted((row["logicalId"], row["segmentObjectId"]) for row in rows)


def sent_refs(client: Any) -> dict[str, Any]:
    return updates(client)[-1]["_update"]["refs"]


BACKHAUL_CASES: dict[str, Document] = {
    "an_entry_deleted": in_global(
        "rules", {"hubbed": route({HUB_A.name: {"_op": "delete"}})}
    ),
    "a_rule_with_entries_deleted": in_global("rules", {"hubbed": {"_op": "delete"}}),
}


@pytest.mark.parametrize("layer", LAYERS)
@pytest.mark.parametrize("case", list(BACKHAUL_CASES))
async def test_the_last_use_of_a_hub_deleted_sends_the_refs_without_its_row(
    layer: str, case: str
) -> None:
    client = backhaul_world()
    write = await save_module(client, TARGETS[layer], "QOS", BACKHAUL_CASES[case])
    assert BACKHAUL_REF not in sent_refs(client)
    assert stored_keys(client, layer, BACKHAUL_REF) == []
    assert write.ok


@pytest.mark.parametrize("layer", LAYERS)
async def test_a_hub_entry_added_in_a_rule_sends_the_row_the_data_difference_gives(
    layer: str,
) -> None:
    client = backhaul_world()
    for document in (
        BACKHAUL_CASES["a_rule_with_entries_deleted"],
        in_global("rules", {"more": _new_hub_rule()}),
    ):
        write = await save_module(client, TARGETS[layer], "QOS", document)
    configuration_id, module_id = CONFIGURATIONS[layer]
    assert sent_refs(client)[BACKHAUL_REF] == [
        {
            "configurationId": configuration_id,
            "moduleId": module_id,
            "enterpriseObjectId": HUB_SERVICE.object_id,
            "ref": BACKHAUL_REF,
            "segmentObjectId": GLOBAL[3],
        }
    ]
    assert stored_keys(client, layer, BACKHAUL_REF) == [(SERVICE, GLOBAL[3])]
    assert write.ok


async def test_a_default_rules_backhaul_entry_sends_its_row() -> None:
    client = backhaul_world()
    await save_module(
        client, TARGETS["profile"], "QOS", BACKHAUL_CASES["a_rule_with_entries_deleted"]
    )
    assert stored_keys(client, "profile", BACKHAUL_REF) == []
    document = in_global(
        "defaults",
        {
            "Default-Internet-UDP": route(
                {HUB_A.logical_id: backhaul_entry(HUB_A, SERVICE)}
            )
        },
    )
    await save_module(client, TARGETS["profile"], "QOS", document)
    assert stored_keys(client, "profile", BACKHAUL_REF) == [(SERVICE, GLOBAL[3])]


@pytest.mark.parametrize("layer", LAYERS)
async def test_a_module_whose_rows_disagree_with_its_data_saves_an_unrelated_edit(
    layer: str,
) -> None:
    orphan = {
        "configurationId": CONFIGURATIONS[layer][0],
        "moduleId": CONFIGURATIONS[layer][1],
        "enterpriseObjectId": NSD_GATEWAY.object_id,
        "ref": NSD,
        "logicalId": NSD_GATEWAY.logical_id,
        "segmentObjectId": GLOBAL[3],
        "segmentLogicalId": GLOBAL[2],
    }
    client = service_world(
        qos_rules=(backhaul_rule("hubbed", backhaul_entry(HUB_A, SERVICE)),),
        qos_refs={NSD: orphan},
        edge_qos_refs={NSD: orphan},
    )
    document = in_global("rules", {"web": {"match": {"dscp": 9}}})
    planned = await plan_module(client, TARGETS[layer], "QOS", document)
    assert {note.names for note in planned.plan.findings} == {
        (BACKHAUL_REF, SERVICE),
        (NSD, NSD_GATEWAY.logical_id),
    }
    assert all(
        isinstance(step, ModuleStep) for each in planned.plan.rounds for step in each
    )
    await save_module(client, TARGETS[layer], "QOS", document)
    assert stored_keys(client, layer, NSD) == [(NSD_GATEWAY.logical_id, GLOBAL[3])]
    assert stored_keys(client, layer, BACKHAUL_REF) == []
    rules = global_rules(stored_data(client, layer, "QOS"), "rules")
    assert next(r for r in rules if r["name"] == "web")["match"]["dscp"] == 9


@pytest.mark.parametrize("layer", LAYERS)
async def test_a_row_read_twice_is_a_warning_the_caller_of_a_module_plan_sees(
    layer: str,
) -> None:
    row = hub_row_of(layer)
    client = service_world(
        qos_rules=(backhaul_rule("hubbed", backhaul_entry(HUB_A, SERVICE)),),
        qos_refs={BACKHAUL_REF: [row, copy.deepcopy(row)]},
        edge_qos_refs={BACKHAUL_REF: [row, copy.deepcopy(row)]},
    )
    document = in_global("rules", {"web": {"match": {"dscp": 9}}})
    planned = await plan_module(client, TARGETS[layer], "QOS", document)
    repeated = [f for f in planned.plan.findings if f.rule == "rows_repeated"]
    assert [(f.severity, f.data) for f in repeated] == [
        ("warning", {"ref": BACKHAUL_REF, "logical_id": SERVICE})
    ]


@pytest.mark.parametrize("layer", LAYERS)
async def test_a_target_changed_swaps_the_rows_and_a_shared_row_stays(
    layer: str,
) -> None:
    client = service_world()
    both = {
        "one": copy.deepcopy(_css_rule(CSS)),
        "two": copy.deepcopy(_css_rule(CSS)),
    }
    await save_module(client, TARGETS[layer], "QOS", in_global("rules", both))
    assert stored_keys(client, layer, DATA_CENTER) == [(CSS.logical_id, GLOBAL[3])]
    other = Service("css-two", CSS.logical_id.replace("01", "05"), 705, CSS.type_)
    client.store.add_object(
        other.object_id,
        logical_id=other.logical_id,
        name=other.name,
        type_=other.type_,
    )
    first = _css_rule(other)["action"][CLOUD_ROUTE]["routeCfg"]
    move = {"one": {"action": {CLOUD_ROUTE: {"routeCfg": first}}}}
    await save_module(client, TARGETS[layer], "QOS", in_global("rules", move))
    assert stored_keys(client, layer, DATA_CENTER) == sorted(
        [(CSS.logical_id, GLOBAL[3]), (other.logical_id, GLOBAL[3])]
    )
    move_back = {"two": {"action": {CLOUD_ROUTE: {"routeCfg": first}}}}
    await save_module(client, TARGETS[layer], "QOS", in_global("rules", move_back))
    assert stored_keys(client, layer, DATA_CENTER) == [(other.logical_id, GLOBAL[3])]


@pytest.mark.parametrize("layer", LAYERS)
async def test_a_change_beside_the_backhaul_and_a_plain_rule_are_saved(
    layer: str,
) -> None:
    client = backhaul_world()
    document = in_global(
        "rules",
        {"hubbed": {"match": {"dscp": 7}}, "plain": _new_qos_rule()},
    )
    await save_module(client, TARGETS[layer], "QOS", document)
    rules = global_rules(stored_data(client, layer, "QOS"), "rules")
    assert [r["name"] for r in rules] == ["voice", "web", "hubbed", "plain"]
    assert stored_keys(client, layer, BACKHAUL_REF) == [(SERVICE, GLOBAL[3])]


SERVICE_RULES = {
    "css": (_css_rule(CSS), DATA_CENTER, CSS),
    "nsd_gateway": (_nsd_rule(NSD_GATEWAY), NSD, NSD_GATEWAY),
    "nsd_edge": (_nsd_rule(NSD_EDGE), NSD, NSD_EDGE),
}


@pytest.mark.parametrize("layer", LAYERS)
@pytest.mark.parametrize("kind", list(SERVICE_RULES))
async def test_a_rule_to_a_service_added_and_deleted_sends_the_row_and_drops_it(
    layer: str, kind: str
) -> None:
    rule, name, service = SERVICE_RULES[kind]
    client = service_world()
    write = await save_module(
        client,
        TARGETS[layer],
        "QOS",
        in_global("rules", {"fresh": copy.deepcopy(rule)}),
    )
    configuration_id, module_id = CONFIGURATIONS[layer]
    assert sent_refs(client)[name] == [
        {
            "configurationId": configuration_id,
            "moduleId": module_id,
            "enterpriseObjectId": service.object_id,
            "ref": name,
            "segmentObjectId": GLOBAL[3],
        }
    ]
    assert stored_keys(client, layer, name) == [(service.logical_id, GLOBAL[3])]
    assert write.ok
    replay = await plan_module(
        client,
        TARGETS[layer],
        "QOS",
        in_global("rules", {"fresh": copy.deepcopy(rule)}),
    )
    assert replay.plan.rounds == ()
    assert replay.plan.findings == ()
    write = await save_module(
        client, TARGETS[layer], "QOS", in_global("rules", {"fresh": {"_op": "delete"}})
    )
    assert name not in sent_refs(client)
    assert stored_keys(client, layer, name) == []
    assert write.ok


@pytest.mark.parametrize("layer", LAYERS)
async def test_a_new_web_security_rule_sends_no_row_and_the_second_plan_is_unchanged(
    layer: str,
) -> None:
    client = service_world()
    rule = _css_rule(WEB)
    document = in_global("rules", {"fresh": rule})
    await save_module(client, TARGETS[layer], "QOS", document)
    assert WSS not in sent_refs(client)
    configuration_id, module_id = CONFIGURATIONS[layer]
    row = {
        "configurationId": configuration_id,
        "moduleId": module_id,
        "enterpriseObjectId": WEB.object_id,
        "ref": WSS,
        "segmentObjectId": GLOBAL[3],
    }
    client.store.rows[MODULE_IDS[layer, "QOS"]].setdefault("refs", {})[WSS] = row
    replay = await plan_module(client, TARGETS[layer], "QOS", document)
    assert replay.plan.rounds == ()
    assert replay.plan.findings == ()
    assert len(updates(client)) == 1


FRESH = "fresh"
ROUTE_ACTIONS = ("edge2EdgeRouteAction", "edge2DataCenterRouteAction")
CLOUD = "edge2CloudRouteAction"
MATCH_ONLY: Document = {"proto": 6, "dport_low": 80, "dport_high": 80}


def _fresh_rule(client: Any, layer: str) -> dict[str, Any]:
    rules = global_rules(stored_data(client, layer, "QOS"), "rules")
    return next(r for r in rules if r["name"] == FRESH)


def _choices_document(**choices: Any) -> Document:
    return in_global("rules", {FRESH: {"match": MATCH_ONLY, **choices}})


def _later(**choices: Any) -> Document:
    return in_global("rules", {FRESH: choices})


@pytest.mark.parametrize("layer", LAYERS)
async def test_a_rule_given_by_its_choices_alone_is_saved_complete_in_one_write(
    layer: str,
) -> None:
    client = world()
    document = _choices_document(network_service="multipath", priority="high")
    await save_module(client, TARGETS[layer], "QOS", document)
    (sent,) = updates(client)
    rule = _fresh_rule(client, layer)
    assert sent["_update"]["data"] == stored_data(client, layer, "QOS")
    template = qos_rule("template", "t")
    assert set(template["action"]) <= set(rule["action"])
    assert rule["match"]["dip"] == "any"
    for name in ROUTE_ACTIONS:
        assert rule["action"][name]["routePolicy"] == "auto"
    assert rule["action"][CLOUD]["routePolicy"] == "gateway"
    for name in (*ROUTE_ACTIONS, CLOUD):
        assert rule["action"][name]["linkOuterDscpTag"] == "CS0"
    assert rule["action"]["QoS"]["txScheduler"]["priority"] == "high"
    assert rule["action"]["QoS"]["rxScheduler"]["priority"] == "high"
    assert rule["action"]["allowConditionalBh"] is False


@pytest.mark.parametrize("layer", LAYERS)
async def test_the_second_plan_of_a_rule_given_by_its_choices_changes_nothing(
    layer: str,
) -> None:
    client = world()
    document = _choices_document(network_service="multipath", priority="high")
    await save_module(client, TARGETS[layer], "QOS", document)
    replay = await plan_module(client, TARGETS[layer], "QOS", document)
    assert replay.plan.rounds == ()
    assert len(updates(client)) == 1


@pytest.mark.parametrize("layer", LAYERS)
async def test_direct_sets_the_cloud_route_and_keeps_the_outer_tags(
    layer: str,
) -> None:
    client = world()
    first = _choices_document(network_service="multipath", priority="high")
    await save_module(client, TARGETS[layer], "QOS", first)
    direct = _later(network_service="direct")
    await save_module(client, TARGETS[layer], "QOS", direct)
    assert len(updates(client)) == 2
    action = _fresh_rule(client, layer)["action"]
    assert action[CLOUD]["routePolicy"] == "direct"
    for name in (*ROUTE_ACTIONS, CLOUD):
        assert action[name]["linkOuterDscpTag"] == "CS0"
    for name in ROUTE_ACTIONS:
        assert action[name]["routePolicy"] == "auto"
    assert action["QoS"]["txScheduler"]["priority"] == "high"
    replay = await plan_module(client, TARGETS[layer], "QOS", direct)
    assert replay.plan.rounds == ()


@pytest.mark.parametrize("layer", LAYERS)
async def test_multipath_after_direct_fills_the_tags_again(layer: str) -> None:
    client = world()
    await save_module(
        client,
        TARGETS[layer],
        "QOS",
        _choices_document(network_service="direct"),
    )
    action = _fresh_rule(client, layer)["action"]
    assert action[CLOUD]["routePolicy"] == "direct"
    assert action[CLOUD]["linkOuterDscpTag"] is None
    await save_module(
        client, TARGETS[layer], "QOS", _later(network_service="multipath")
    )
    action = _fresh_rule(client, layer)["action"]
    assert action[CLOUD]["routePolicy"] == "gateway"
    for name in (*ROUTE_ACTIONS, CLOUD):
        assert action[name]["linkOuterDscpTag"] == "CS0"


@pytest.mark.parametrize("layer", LAYERS)
@pytest.mark.parametrize("word", ["true", "false"])
async def test_conditional_backhaul_beside_direct_sets_both_flags(
    layer: str, word: str
) -> None:
    flag = word == "true"
    client = world()
    document = _choices_document(network_service="direct", conditional_backhaul=flag)
    await save_module(client, TARGETS[layer], "QOS", document)
    action = _fresh_rule(client, layer)["action"]
    assert action["allowConditionalBh"] is flag
    assert action["userDisableConditionalBh"] is (not flag)
    assert action[CLOUD]["routePolicy"] == "direct"
    replay = await plan_module(client, TARGETS[layer], "QOS", document)
    assert replay.plan.rounds == ()


@pytest.mark.parametrize("layer", LAYERS)
async def test_a_conditional_backhaul_added_to_a_stored_direct_rule_sets_the_flags(
    layer: str,
) -> None:
    client = world()
    await save_module(
        client,
        TARGETS[layer],
        "QOS",
        _choices_document(network_service="direct", priority="low"),
    )
    await save_module(client, TARGETS[layer], "QOS", _later(conditional_backhaul=True))
    action = _fresh_rule(client, layer)["action"]
    assert action["allowConditionalBh"] is True
    assert action["userDisableConditionalBh"] is False
    assert action[CLOUD]["routePolicy"] == "direct"
    assert action["QoS"]["txScheduler"]["priority"] == "low"


@pytest.mark.parametrize("layer", LAYERS)
async def test_a_conditional_backhaul_without_a_network_service_is_refused(
    layer: str,
) -> None:
    client = world()
    saved = await save_module(
        client,
        TARGETS[layer],
        "QOS",
        _choices_document(conditional_backhaul=True),
    )
    (refused,) = refusals(saved.findings)
    assert refused.rule == "choice_unsupported"
    assert updates(client) == []


@pytest.mark.parametrize("layer", LAYERS)
async def test_a_choice_on_a_rule_to_a_data_center_service_is_refused(
    layer: str,
) -> None:
    client = world()
    document = in_global(
        "rules",
        {FRESH: {"match": {"dip": "dc:service"}, "network_service": "direct"}},
    )
    saved = await save_module(client, TARGETS[layer], "QOS", document)
    (refused,) = refusals(saved.findings)
    assert refused.rule == "choice_unsupported"
    assert updates(client) == []


BACKHAUL_TARGETS: dict[str, tuple[Document, str, Service]] = {
    "hubs": ({"backhaul": {"hubs": [HUB_A.name]}}, BACKHAUL_REF, HUB_SERVICE),
    "css": ({"backhaul": {"cloud_security_service": CSS.name}}, DATA_CENTER, CSS),
    "web": ({"backhaul": {"web_security": WEB.name}}, WSS, WEB),
}


def _row_of(layer: str, name: str, service: Service) -> dict[str, Any]:
    configuration_id, module_id = CONFIGURATIONS[layer]
    return {
        "configurationId": configuration_id,
        "moduleId": module_id,
        "enterpriseObjectId": service.object_id,
        "ref": name,
        "segmentObjectId": GLOBAL[3],
    }


@pytest.mark.parametrize("layer", LAYERS)
@pytest.mark.parametrize("kind", list(BACKHAUL_TARGETS))
async def test_a_rule_given_a_backhaul_choice_alone_is_saved_in_one_write_with_its_row(
    layer: str, kind: str
) -> None:
    value, name, service = BACKHAUL_TARGETS[kind]
    client = service_world()
    document = _choices_document(network_service=copy.deepcopy(value))
    write = await save_module(client, TARGETS[layer], "QOS", document)
    (sent,) = updates(client)
    rule = _fresh_rule(client, layer)
    assert sent["_update"]["data"] == stored_data(client, layer, "QOS")
    assert rule["action"][CLOUD]["routePolicy"] == "backhaul"
    assert rule["action"]["routeType"] == "edge2Cloud"
    for route in (*ROUTE_ACTIONS, CLOUD):
        assert rule["action"][route]["linkOuterDscpTag"] == "CS0"
    if kind == "web":
        assert name not in sent_refs(client)
        return
    assert sent_refs(client)[name] == [_row_of(layer, name, service)]
    assert stored_keys(client, layer, name) == [(service.logical_id, GLOBAL[3])]
    assert write.ok
    if kind == "hubs":
        (entry,) = rule["action"][CLOUD]["routeCfg"]["backhaulEdges"]
        assert entry["logicalId"] == HUB_SERVICE.logical_id
        assert entry["name"] == HUB_A.name


@pytest.mark.parametrize("layer", LAYERS)
@pytest.mark.parametrize("kind", list(BACKHAUL_TARGETS))
async def test_the_second_plan_of_a_backhaul_choice_changes_nothing(
    layer: str, kind: str
) -> None:
    value, name, service = BACKHAUL_TARGETS[kind]
    client = service_world()
    document = _choices_document(network_service=copy.deepcopy(value))
    await save_module(client, TARGETS[layer], "QOS", document)
    if kind == "web":
        stored = client.store.rows[MODULE_IDS[layer, "QOS"]]
        stored.setdefault("refs", {})[name] = _row_of(layer, name, service)
    replay = await plan_module(client, TARGETS[layer], "QOS", document)
    assert replay.plan.rounds == ()
    assert replay.plan.findings == ()
    assert len(updates(client)) == 1


@pytest.mark.parametrize("layer", LAYERS)
@pytest.mark.parametrize("kind", list(BACKHAUL_TARGETS))
async def test_a_switch_from_a_backhaul_target_to_direct_removes_its_row(
    layer: str, kind: str
) -> None:
    value, name, service = BACKHAUL_TARGETS[kind]
    client = service_world()
    first = _choices_document(network_service=copy.deepcopy(value))
    await save_module(client, TARGETS[layer], "QOS", first)
    if kind == "web":
        stored = client.store.rows[MODULE_IDS[layer, "QOS"]]
        stored.setdefault("refs", {})[name] = _row_of(layer, name, service)
    await save_module(client, TARGETS[layer], "QOS", _later(network_service="direct"))
    rule = _fresh_rule(client, layer)
    assert rule["action"][CLOUD]["routePolicy"] == "direct"
    assert _reads_as(layer, _sent_data(client), {CLOUD: {}})
    assert len(updates(client)) == 2
    if kind == "web":
        assert sent_refs(client)[name] == _row_of(layer, name, service)
        return
    assert name not in sent_refs(client)
    assert stored_keys(client, layer, name) == []


def _sent_data(client: Any) -> dict[str, Any]:
    return updates(client)[-1]["_update"]["data"]


def _reads_as(layer: str, data: dict[str, Any], configs: dict[str, Any]) -> bool:
    expected = copy.deepcopy(data)
    rule = next(r for r in global_rules(expected, "rules") if r["name"] == FRESH)
    for route, config in configs.items():
        rule["action"][route]["routeCfg"] = copy.deepcopy(config)
    return diff(QOS_ROOT, data, expected, _scope(layer)) == ()


def _scope(layer: str) -> Scope:
    return Scope(layer=cast("Layer", layer), module="QOS")


def _shown(layer: str, data: dict[str, Any]) -> dict[str, Any]:
    scope = _scope(layer)
    exported = cast(
        "dict[str, Any]", named(QOS_ROOT, data, scope, profile=profile_for(scope))
    )
    (segment,) = [
        s for s in exported["segments"] if s["segment"]["name"] == GLOBAL_NAME
    ]
    return next(r for r in segment["rules"] if r["name"] == FRESH)


def _edits_document(layer: str, before: Any, after: Any) -> dict[str, Any]:
    edits = diff(QOS_ROOT, before, after, _scope(layer))
    written: Any = written_document(QOS_ROOT, edits, before, _scope(layer))
    return written["segments"][f'"{GLOBAL_NAME}"']["rules"][FRESH]


@pytest.mark.parametrize("layer", LAYERS)
@pytest.mark.parametrize("kind", ["hubs", "css"])
async def test_a_switch_from_direct_to_a_backhaul_target_sends_its_row_and_its_choice(
    layer: str, kind: str
) -> None:
    value, name, service = BACKHAUL_TARGETS[kind]
    client = service_world()
    await save_module(
        client, TARGETS[layer], "QOS", _choices_document(network_service="direct")
    )
    before = stored_data(client, layer, "QOS")
    match = {"destination": "internet"}
    if kind == "css":
        match["ipVersion"] = "IPv4"
    later = _later(match=match, network_service=copy.deepcopy(value))
    await save_module(client, TARGETS[layer], "QOS", later)
    sent = _sent_data(client)
    assert sent == stored_data(client, layer, "QOS")
    fresh = _fresh_rule(client, layer)
    assert fresh["action"]["routeType"] == "edge2Cloud"
    assert fresh["match"]["ipVersion"] == match.get("ipVersion", "IPv4v6")
    cloud = fresh["action"][CLOUD]
    assert cloud["routePolicy"] == "backhaul"
    assert _reads_as(layer, sent, {ROUTE: {}, DATA_CENTER_ROUTE: {}})
    if kind == "css":
        assert _reads_as(
            layer,
            sent,
            {
                CLOUD: {
                    "type": service.type_,
                    "name": service.name,
                    "logicalId": service.logical_id,
                }
            },
        )
    else:
        (entry,) = cloud["routeCfg"]["backhaulEdges"]
        assert entry["logicalId"] == HUB_SERVICE.logical_id
    assert sent_refs(client)[name] == [_row_of(layer, name, service)]
    assert stored_keys(client, layer, name) == [(service.logical_id, GLOBAL[3])]
    assert _shown(layer, sent)["network_service"] == value
    body = _edits_document(layer, before, sent)
    assert body["network_service"] == value
    assert body["match"] == match
    assert "action" not in body
    replay = await plan_module(client, TARGETS[layer], "QOS", later)
    assert replay.plan.rounds == ()


@pytest.mark.parametrize("layer", LAYERS)
@pytest.mark.parametrize("kind", ["gateway", "edge"])
async def test_a_switch_from_a_css_rule_to_an_nsd_sends_its_row_and_its_choice(
    layer: str, kind: str
) -> None:
    service, policy = NSD_TARGETS[kind]
    value, css_ref, css = BACKHAUL_TARGETS["css"]
    client = service_world()
    await save_module(
        client,
        TARGETS[layer],
        "QOS",
        _choices_document(network_service=copy.deepcopy(value)),
    )
    before = stored_data(client, layer, "QOS")
    later = _later(match={"nsd": service.name})
    await save_module(client, TARGETS[layer], "QOS", later)
    sent = _sent_data(client)
    assert sent == stored_data(client, layer, "QOS")
    rule = _fresh_rule(client, layer)
    assert rule["match"]["dip"] == f"dc:{service.logical_id}"
    assert rule["action"]["routeType"] == "edge2DataCenter"
    assert rule["action"][DATA_CENTER_ROUTE]["routePolicy"] == policy
    assert rule["action"]["allowConditionalBh"] is False
    assert rule["action"]["userDisableConditionalBh"] is True
    center = {
        "name": service.name,
        "logicalId": service.logical_id,
    }
    assert _reads_as(layer, sent, {ROUTE: {}, DATA_CENTER_ROUTE: center, CLOUD: {}})
    assert sent_refs(client)[NSD] == [_row_of(layer, NSD, service)]
    assert stored_keys(client, layer, NSD) == [(service.logical_id, GLOBAL[3])]
    assert css_ref not in sent_refs(client)
    assert stored_keys(client, layer, css_ref) == []
    assert css.logical_id != service.logical_id
    assert _shown(layer, sent)["match"]["nsd"] == service.name
    body = _edits_document(layer, before, sent)
    assert body["match"]["nsd"] == service.name
    assert "dip" not in body["match"]
    assert "network_service" not in body
    action = body.get("action", {})
    assert not set(action) - {"allowConditionalBh", "userDisableConditionalBh", CLOUD}
    assert action.get(CLOUD, {}) == {"routePolicy": "gateway"}
    replay = await plan_module(client, TARGETS[layer], "QOS", later)
    assert replay.plan.rounds == ()


@pytest.mark.parametrize("layer", LAYERS)
async def test_a_hub_entry_with_no_service_is_refused_naming_the_hub_by_its_name(
    layer: str,
) -> None:
    client = service_world()
    entry = backhaul_entry(HUB_A, str(uuid.UUID(int=99)))
    rule = _new_qos_rule()
    rule["action"][CLOUD_ROUTE]["routeCfg"] = {
        "type": "edge",
        "backhaulEdges": {HUB_A.logical_id: entry},
    }
    document = in_global("rules", {FRESH: rule})
    planned = await plan_module(client, TARGETS[layer], "QOS", document)
    (refused,) = refusals(planned.plan.findings)
    assert refused.rule == "hub_service_missing"
    assert refused.data["hub"] == str(uuid.UUID(int=99))
    assert planned.plan.rounds == ()


def test_a_row_for_a_segment_the_vco_lacks_says_the_segment_is_missing() -> None:
    error = (
        "The VCO has no segment with segment ID 77, "
        "so the deviceSettings:backHaulEdge row it goes with cannot be added."
    )
    assert "no segment" in error
    assert "77" in error


NSD_TARGETS: dict[str, tuple[Service, str]] = {
    "gateway": (NSD_GATEWAY, "gateway"),
    "edge": (NSD_EDGE, "direct"),
}


def _nsd_document(service: Service) -> Document:
    return in_global("rules", {FRESH: {"match": {"nsd": service.name}}})


@pytest.mark.parametrize("layer", LAYERS)
@pytest.mark.parametrize("kind", list(NSD_TARGETS))
async def test_a_rule_given_its_nsd_alone_is_saved_in_one_write_with_its_row(
    layer: str, kind: str
) -> None:
    service, policy = NSD_TARGETS[kind]
    client = service_world()
    write = await save_module(client, TARGETS[layer], "QOS", _nsd_document(service))
    (sent,) = updates(client)
    rule = _fresh_rule(client, layer)
    assert sent["_update"]["data"] == stored_data(client, layer, "QOS")
    assert rule["match"]["dip"] == f"dc:{service.logical_id}"
    assert rule["action"]["routeType"] == "edge2DataCenter"
    center = rule["action"][DATA_CENTER_ROUTE]
    assert center["routePolicy"] == policy
    assert center["routeCfg"] == {
        "name": service.name,
        "logicalId": service.logical_id,
    }
    assert rule["action"]["allowConditionalBh"] is False
    assert rule["action"]["userDisableConditionalBh"] is True
    assert sent_refs(client)[NSD] == [_row_of(layer, NSD, service)]
    assert stored_keys(client, layer, NSD) == [(service.logical_id, GLOBAL[3])]
    assert write.ok


@pytest.mark.parametrize("layer", LAYERS)
@pytest.mark.parametrize("kind", list(NSD_TARGETS))
async def test_the_second_plan_of_an_nsd_rule_changes_nothing(
    layer: str, kind: str
) -> None:
    service, _ = NSD_TARGETS[kind]
    client = service_world()
    document = _nsd_document(service)
    await save_module(client, TARGETS[layer], "QOS", document)
    replay = await plan_module(client, TARGETS[layer], "QOS", document)
    assert replay.plan.rounds == ()
    assert replay.plan.findings == ()
    assert len(updates(client)) == 1


@pytest.mark.parametrize("layer", LAYERS)
@pytest.mark.parametrize("kind", list(NSD_TARGETS))
async def test_deleting_an_nsd_rule_removes_its_row(layer: str, kind: str) -> None:
    service, _ = NSD_TARGETS[kind]
    client = service_world()
    await save_module(client, TARGETS[layer], "QOS", _nsd_document(service))
    await save_module(
        client, TARGETS[layer], "QOS", in_global("rules", {FRESH: {"_op": "delete"}})
    )
    assert len(updates(client)) == 2
    assert NSD not in sent_refs(client)
    assert stored_keys(client, layer, NSD) == []


@pytest.mark.parametrize("layer", LAYERS)
async def test_a_swap_of_two_policy_rule_names_by_their_ids_saves_once_and_then_plans_nothing(  # noqa: E501
    layer: str,
) -> None:
    web, mail = qos_rule("Web", "a"), qos_rule("Mail", "b")
    client = world(issue_rule_ids=True, qos_rules=(web, mail))
    ids = {web["ruleLogicalId"]: "Mail", mail["ruleLogicalId"]: "Web"}
    document = in_global("rules", {id_: {"name": name} for id_, name in ids.items()})
    await save_module(client, TARGETS[layer], "QOS", document)
    assert len(updates(client)) == 1
    rules = global_rules(stored_data(client, layer, "QOS"), "rules")
    names = {r["ruleLogicalId"]: r["name"] for r in rules}
    assert {id_: names[id_] for id_ in ids} == ids
    replay = await plan_module(client, TARGETS[layer], "QOS", document)
    assert replay.plan.rounds == ()


async def test_a_rule_selector_in_id_form_that_names_nothing_writes_nothing() -> None:
    client = world(issue_rule_ids=True)
    unknown = "99999999-9999-4999-8999-999999999999"
    document = in_global("rules", {unknown: {"priority": "low"}})
    saved = await save_module(client, TARGETS["profile"], "QOS", document)
    (refused,) = refusals(saved.findings)
    assert refused.rule == "no_item"
    assert updates(client) == []


@pytest.mark.parametrize(
    "entry",
    [
        {"Renamed": {"_was": ["Guest"]}},
        {"2": {"segment": {"name": "Renamed"}}},
        {"Renamed": {"segment": {"segmentId": 2}}},
    ],
    ids=["former name", "id selector", "stated id"],
)
async def test_a_module_never_renames_its_segment_entry_away_from_the_record(
    entry: dict[str, Any],
) -> None:
    client = world()
    saved = await save_module(client, TARGETS["profile"], "QOS", {"segments": entry})
    (refused,) = refusals(saved.findings)
    assert (refused.rule, refused.data["record"]) == ("record", "segment")
    assert updates(client) == []
    names = [
        s["segment"]["name"] for s in stored_data(client, "profile", "QOS")["segments"]
    ]
    assert "Guest" in names


def _dscp_in(data: dict[str, Any], name: str) -> Any:
    (found,) = [r for r in global_rules(data, "rules") if r["name"] == name]
    return found["match"]["dscp"]


async def _drifted(
    client: MockVcoClient, target: ModuleTarget, layer: str
) -> dict[str, Any]:
    nine = {"match": {"dscp": 9}}
    first = in_global("rules", {"web": nine, "voice": copy.deepcopy(nine)})
    await save_module(client, target, "QOS", first)
    held = client.store.rows[MODULE_IDS[layer, "QOS"]]["data"]
    (voice,) = [r for r in global_rules(held, "rules") if r["name"] == "voice"]
    voice["match"]["dscp"] = 30
    return first


@pytest.mark.parametrize("layer", LAYERS)
async def test_a_change_only_three_way_save_sends_the_intent_and_keeps_the_drift(
    layer: str,
) -> None:
    client = world()
    target = TARGETS[layer]
    first = await _drifted(client, target, layer)
    second = copy.deepcopy(first)
    second["segments"][GLOBAL_NAME]["rules"]["web"] = {"match": {"dscp": 12}}
    planned = await plan_module_before(
        client, target, "QOS", second, before=first, enforce=False
    )
    drift = planned.drift["QOS"]
    assert [(e.path.steps[-1], e) for e in drift] == [
        (FieldStep("dscp"), Set(drift[0].path, 9, 30))
    ]
    await save_module_before(client, target, "QOS", second, before=first, enforce=False)
    _, sent = updates(client)
    data = sent["_update"]["data"]
    assert (_dscp_in(data, "web"), _dscp_in(data, "voice")) == (12, 30)
    replay = await plan_module_before(
        client, target, "QOS", second, before=second, enforce=False
    )
    assert replay.plan.rounds == ()
    assert replay.drift["QOS"] == drift


@pytest.mark.parametrize("layer", LAYERS)
async def test_a_three_way_save_reverts_drift_at_a_place_the_document_states(
    layer: str,
) -> None:
    client = world()
    target = TARGETS[layer]
    first = await _drifted(client, target, layer)
    second = copy.deepcopy(first)
    second["segments"][GLOBAL_NAME]["rules"]["web"] = {"match": {"dscp": 12}}
    await save_module_before(client, target, "QOS", second, before=first)
    _, sent = updates(client)
    data = sent["_update"]["data"]
    assert (_dscp_in(data, "web"), _dscp_in(data, "voice")) == (12, 9)
    replay = await plan_module_before(client, target, "QOS", second, before=second)
    assert (replay.plan.rounds, replay.drift["QOS"]) == ((), ())


@pytest.mark.parametrize("layer", LAYERS)
async def test_a_reset_puts_an_unstated_field_back_without_the_document(
    layer: str,
) -> None:
    client = world()
    target = TARGETS[layer]
    document = in_global("rules", {"web": {"match": {"proto": 6}}})
    await save_module(client, target, "QOS", document)
    held = client.store.rows[MODULE_IDS[layer, "QOS"]]["data"]
    (web,) = [r for r in global_rules(held, "rules") if r["name"] == "web"]
    web["match"]["dscp"] = 30
    reset = parse_reset(
        "segments[*].rules[*].match.dscp", schema_of(MODULE_ROOTS["QOS"])
    )
    unreset = await plan_module_before(client, target, "QOS", document, before=document)
    assert unreset.plan.rounds == ()
    await save_module_before(
        client, target, "QOS", document, before=document, resets=(reset,)
    )
    _, sent = updates(client)
    assert _dscp_in(sent["_update"]["data"], "web") == -1


async def test_a_profile_plan_knows_the_roles_held_and_the_edges_using_a_hub() -> None:
    client = await profile_with_a_used_hub()
    gone: Any = {HUB_A.logical_id: {"_op": "delete"}}
    vpn: Any = {"hub_edges": {"enabled": False, "vpn_hubs": gone}}
    documents: Any = {"deviceSettings": {"segments": {GLOBAL_NAME: {"vpn": vpn}}}}
    planned = await plan_configuration_document(
        client, TARGETS["profile"], documents, in_use="warn"
    )
    found = planned.plan
    (used,) = [f for f in found.findings if f.rule == "hub_in_use"]
    assert (used.severity, used.data) == (
        "warning",
        {"hub": HUB_A.logical_id, "segment_id": GLOBAL[0], "edges": [BRANCH_EDGE]},
    )
    calls = [s for each in found.rounds for s in each if isinstance(s, CallStep)]
    assert [(c.key, c.enable) for c in calls] == [
        (RoleKey(HUB_A.logical_id, CONFIG, GLOBAL[0], "hub"), False)
    ]


async def test_a_profile_plan_reads_the_roles_a_cluster_holds() -> None:
    client = await profile_with_a_cluster_hub()
    gone: Any = {CLUSTER.logical_id: {"_op": "delete"}}
    vpn: Any = {"hub_edges": {"enabled": False, "vpn_hubs": gone}}
    documents: Any = {"deviceSettings": {"segments": {GLOBAL_NAME: {"vpn": vpn}}}}
    planned = await plan_configuration_document(
        client, TARGETS["profile"], documents, in_use="warn"
    )
    found = planned.plan
    calls = [s for each in found.rounds for s in each if isinstance(s, CallStep)]
    assert [(c.key, c.enable) for c in calls] == [
        (RoleKey(CLUSTER.logical_id, CONFIG, GLOBAL[0], "hub"), False)
    ]


async def test_an_edge_plan_adds_a_backhaul_rule_to_a_hub_of_its_profile() -> None:
    client = await profile_with_a_used_hub(backhaul=True)
    rule: Any = {
        "_op": "add",
        "match": {"appid": 5},
        "network_service": {"backhaul": {"hubs": [HUB_A.name]}},
    }
    documents: Any = {"QOS": in_global("rules", {"web": rule})}
    planned = await plan_configuration_document(
        client, ModuleTarget(edge_id=BRANCH_EDGE), documents
    )
    found = planned.plan
    assert refusals(found.findings) == ()
    ((step,),) = found.rounds
    assert isinstance(step, ModuleStep)
    assert (step.module, step.id) == ("QOS", BRANCH_QOS)
    data: Any = step.data
    (added,) = [r for r in global_rules(data, "rules") if r["name"] == "web"]
    route = added["action"]["edge2CloudRouteAction"]["routeCfg"]
    assert [h["edgeLogicalId"] for h in route["backhaulEdges"]] == [HUB_A.logical_id]


SERVICES: Final = "enterprise/getEnterpriseServices"


def services_requests(client: MockVcoClient) -> list[dict[str, Any]]:
    return [
        p
        for m, p in client.store.requests
        if m == SERVICES and "configuration" in (p.get("with") or ())
    ]


async def test_an_edge_plan_of_a_firewall_document_reads_no_hub_services() -> None:
    client = await profile_with_a_used_hub(backhaul=True)
    document = a_change("firewall")
    _ = await plan_configuration_document(
        client, ModuleTarget(edge_id=BRANCH_EDGE), {"firewall": document}
    )
    assert services_requests(client) == []


async def test_an_edge_qos_plan_reads_the_services_without_qos_usage() -> None:
    client = await profile_with_a_used_hub(backhaul=True)
    rule: Any = {
        "_op": "add",
        "match": {"appid": 5},
        "network_service": {"backhaul": {"hubs": [HUB_A.name]}},
    }
    _ = await plan_configuration_document(
        client,
        ModuleTarget(edge_id=BRANCH_EDGE),
        {"QOS": in_global("rules", {"web": rule})},
    )
    asked = services_requests(client)
    assert [p["with"] for p in asked] == [["configuration"]]


async def test_a_configuration_plan_refuses_a_module_name_it_does_not_know() -> None:
    client = world()
    documents: Any = {"qos": in_global("rules", {"web": {"match": {"dscp": 9}}})}
    planned = await plan_configuration_document(client, TARGETS["profile"], documents)
    assert planned.plan.rounds == ()
    assert [
        (f.unit, f.path, f.rule, f.data) for f in refusals(planned.plan.findings)
    ] == [(Path((FieldStep("qos"),)), Path(()), "unknown_module", {"module": "qos"})]
    assert updates(client) == []


async def test_a_configuration_read_without_an_id_is_not_planned(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client = world()
    read = engine_save._read  # pyright: ignore[reportPrivateUsage] (the read the test strips the ID from)

    async def without_id(*args: Any) -> Any:
        own, profile = await read(*args)
        return own.model_copy(update={"id_": MISSING}), profile

    monkeypatch.setattr(engine_save, "_read", without_id)
    with pytest.raises(LookupError, match="no ID"):
        _ = await plan_configuration_document(client, TARGETS["profile"], {})


def stacks_read(client: MockVcoClient) -> list[Any]:
    return [
        r.edge_id for _, r in client.calls if isinstance(r, GetEdgeConfigurationStack)
    ]


@pytest.mark.parametrize("documents", [{}, {"deviceSettings": {}}])
async def test_an_edge_plan_reads_only_its_own_stack(documents: Any) -> None:
    client = await profile_with_a_used_hub()
    target = ModuleTarget(edge_id=BRANCH_EDGE)
    _ = await plan_configuration_document(client, target, documents)
    assert stacks_read(client) == [BRANCH_EDGE]


async def test_a_profile_plan_reads_the_stack_of_each_hub_it_adds() -> None:
    client = await profile_with_a_used_hub()
    added: Any = {
        HUB_B.logical_id: {"_op": "add", "name": HUB_B.name, "type": "edgeHub"}
    }
    vpn: Any = {"hub_edges": {"vpn_hubs": added}}
    documents: Any = {"deviceSettings": {"segments": {GLOBAL_NAME: {"vpn": vpn}}}}
    _ = await plan_configuration_document(client, TARGETS["profile"], documents)
    assert stacks_read(client) == [HUB_B.id]


def _adding_hub_b(segment: str, *, flags: bool = False) -> Any:
    added: Any = {
        HUB_B.logical_id: {"_op": "add", "name": HUB_B.name, "type": "edgeHub"}
    }
    vpn: Any = {"hub_edges": {"vpn_hubs": added}}
    if flags:
        vpn = {"enabled": True, "hub_edges": {"enabled": True, "vpn_hubs": added}}
    return {"deviceSettings": {"segments": {segment: {"vpn": vpn}}}}


async def test_an_edge_plan_adding_a_hub_is_refused_as_a_profile_section() -> None:
    client = await profile_with_a_used_hub()
    hub_b_on_a_profile_without_global(client)
    planned = await plan_configuration_document(
        client,
        ModuleTarget(edge_id=BRANCH_EDGE),
        _adding_hub_b(GLOBAL_NAME, flags=True),
    )
    assert stacks_read(client) == [BRANCH_EDGE]
    vpn = Path((FieldStep("segments"), ItemStep(GLOBAL_NAME), FieldStep("vpn")))
    assert [(f.rule, f.severity, f.path) for f in planned.plan.findings] == [
        ("layer", "refusal", vpn)
    ]


async def test_a_hub_whose_profile_does_not_assign_the_segment_is_refused_by_name() -> (
    None
):
    client = await profile_with_a_used_hub()
    hub_b_on_a_profile_without_global(client)
    planned = await plan_configuration_document(
        client, TARGETS["profile"], _adding_hub_b(GLOBAL_NAME, flags=True)
    )
    assert planned.plan.rounds == ()
    assert [(f.rule, f.severity, f.data) for f in planned.plan.findings] == [
        (
            "hub_segment_unassigned",
            "refusal",
            {
                "hub": HUB_B.logical_id,
                "name": HUB_B.name,
                "segment_id": GLOBAL[0],
                "segment": GLOBAL_NAME,
                "hub_profile": HUB_PROFILE,
            },
        )
    ]


HUB_EDGE_TEMPLATE = "edges[$item].profile -> device_settings.segments[$segment]"


async def test_a_profile_plan_whose_hub_stack_read_fails_refuses_that_hub() -> None:
    client = await profile_with_a_used_hub()
    planned = await plan_configuration_document(
        client, TARGETS["profile"], _adding_hub_b(GLOBAL_NAME)
    )
    assert stacks_read(client) == [HUB_B.id]
    vpn_hubs = (FieldStep("vpn"), FieldStep("edgeToEdgeHub"), FieldStep("vpnHubs"))
    refused = [f for f in planned.plan.findings if f.severity == "refusal"]
    assert [(f.rule, f.unit, f.path, f.data) for f in refused] == [
        (
            "requirement_unbound",
            Path((FieldStep("deviceSettings"),)),
            Path(
                (
                    FieldStep("segments"),
                    ItemStep(GLOBAL_NAME),
                    *vpn_hubs,
                    ItemStep(HUB_B.logical_id),
                )
            ),
            {
                "template": HUB_EDGE_TEMPLATE,
                "unbound": "edges[$item].profile",
            },
        )
    ]


async def test_a_profile_plan_reads_its_device_settings_document_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client = await profile_with_a_used_hub()
    added: Any = {
        HUB_B.logical_id: {"_op": "add", "name": HUB_B.name, "type": "edgeHub"}
    }
    vpn: Any = {"hub_edges": {"vpn_hubs": added}}
    documents: Any = {"deviceSettings": {"segments": {GLOBAL_NAME: {"vpn": vpn}}}}
    read: list[object] = []

    def counted(*args: Any, **kwargs: Any) -> Any:
        read.append(args[1])
        return read_document(*args, **kwargs)

    monkeypatch.setattr(contracts, "read_document", counted)
    _ = await plan_configuration_document(client, TARGETS["profile"], documents)
    assert read == [documents["deviceSettings"]]


def _held_edge(client: MockVcoClient, model: str | None) -> MockVcoClient:
    client.store.add_edge(
        EDGE_ID,
        logical_id=str(uuid.UUID(int=EDGE_ID)),
        name="E",
        model_number=model,
    )
    return client


def _holding_port(client: MockVcoClient, port: str) -> MockVcoClient:
    data = {
        "segments": [ds_entry(GLOBAL)],
        "routedInterfaces": [ui_routed(port)],
        "lan": {"interfaces": [], "networks": []},
    }
    client.store.rows[EDGE_DS_ID] = make_module_json(
        "deviceSettings", data, module_id=EDGE_DS_ID, configuration_id=EDGE_CONFIG
    )
    return client


def _ports_flagged(planned: Any) -> list[str]:
    return [
        f.rule
        for f in planned.plan.findings
        if f.rule == "reference_unknown"
        and any(getattr(s, "key", None) == "SFP1" for s in f.path.steps)
    ]


async def test_an_edge_plan_reads_the_edge_once_and_writes_nothing_more() -> None:
    client = _held_edge(world(), "edge510")
    documents: Any = {"QOS": in_global("rules", {"web": {"match": {"dscp": 9}}})}
    _ = await plan_configuration_document(client, TARGETS["edge"], documents)
    methods = [m for m, _ in client.store.requests]
    assert methods.count("edge/getEdge") == 1
    assert not any(is_write(m) for m in methods)


async def test_a_profile_plan_does_not_read_an_edge() -> None:
    client = _held_edge(world(), "edge510")
    documents: Any = {"QOS": in_global("rules", {"web": {"match": {"dscp": 9}}})}
    _ = await plan_configuration_document(client, TARGETS["profile"], documents)
    assert "edge/getEdge" not in [m for m, _ in client.store.requests]


async def test_an_edge_holding_a_port_only_another_family_has_is_flagged() -> None:
    documents: Any = {"deviceSettings": {}}
    flagged = await plan_configuration_document(
        _holding_port(_held_edge(world(), "edge510"), "SFP1"),
        TARGETS["edge"],
        documents,
    )
    assert _ports_flagged(flagged) == ["reference_unknown"]
    held = await plan_configuration_document(
        _holding_port(_held_edge(world(), "edge6X0"), "SFP1"),
        TARGETS["edge"],
        documents,
    )
    assert not _ports_flagged(held)


@pytest.mark.parametrize("held", [False, True], ids=["not_found", "no_model"])
async def test_an_edge_whose_read_has_no_model_is_planned_without_ports(
    *, held: bool
) -> None:
    client = _held_edge(world(), None) if held else world()
    documents: Any = {"deviceSettings": {}}
    planned = await plan_configuration_document(
        _holding_port(client, "SFP1"), TARGETS["edge"], documents
    )
    assert "edge/getEdge" in [m for m, _ in client.store.requests]
    assert not _ports_flagged(planned)


def _static(cidr: str, prefix: int) -> dict[str, Any]:
    return {"type": "STATIC", "cidrIp": cidr, "cidrPrefix": prefix}


def _ge3(row: dict[str, Any], **held: Any) -> dict[str, Any]:
    addressing = {**row["addressing"], **held.pop("addressing", {})}
    return {**row, **held, "addressing": addressing}


def _inheriting_ge3(client: MockVcoClient) -> MockVcoClient:
    (profile,) = [
        row
        for row in client.store.rows.values()
        if row["name"] == "deviceSettings" and row["configurationId"] == CONFIG
    ]
    blocks = ui_module("deviceSettings", models=["edge510"])["models"]
    (held,) = [r for r in blocks["edge510"]["routedInterfaces"] if r["name"] == "GE3"]
    blocks["edge510"]["routedInterfaces"] = [
        _ge3(
            held,
            override=False,
            advertise=False,
            natDirect=True,
            pingResponse=False,
            addressing=_static("1.1.1.1", 30),
        )
    ]
    profile["data"] = {**profile["data"], "models": blocks}
    data = ui_module(
        "deviceSettings",
        [ui_segment_entry("deviceSettings", descriptor(GLOBAL), layer="edge")],
        layer="edge",
    )
    data["routedInterfaces"] = [_stored_ge3()]
    client.store.rows[EDGE_DS_ID] = make_module_json(
        "deviceSettings", data, module_id=EDGE_DS_ID, configuration_id=EDGE_CONFIG
    )
    return client


def _stored_ge3(**held: Any) -> dict[str, Any]:
    base = {
        "override": False,
        "advertise": False,
        "natDirect": False,
        "addressing": _static("10.0.0.1", 24),
    }
    return _ge3(ui_routed("GE3"), **{**base, **held})


async def test_an_edge_save_takes_a_routed_interface_over_from_its_default() -> None:
    client = _inheriting_ge3(_held_edge(world(), "edge510"))
    documents: Any = {
        "deviceSettings": {"routedInterfaces": {"GE3": {"advertise": True}}}
    }
    planned = await plan_configuration_document(client, TARGETS["edge"], documents)
    assert refusals(planned.plan.findings) == ()
    (step,) = [s for each in planned.plan.rounds for s in each]
    assert isinstance(step, ModuleStep)
    data: Any = step.data
    (row,) = data["routedInterfaces"]
    held = (row["override"], row["advertise"], row["natDirect"], row["pingResponse"])
    assert held == (True, True, True, True)
    assert (row["addressing"]["type"], row["addressing"]["cidrIp"]) == ("DHCP", None)
    (warned,) = [
        f for f in planned.plan.findings if f.rule == "default_replaces_profile"
    ]
    assert {"addressing.type", "addressing.cidrIp"} <= set(warned.names)


async def test_an_edge_save_restating_what_its_model_block_runs_takes_it_over() -> None:
    client = _inheriting_ge3(_held_edge(world(), "edge510"))
    documents: Any = {
        "deviceSettings": {"routedInterfaces": {"GE3": {"natDirect": True}}}
    }
    planned = await plan_configuration_document(client, TARGETS["edge"], documents)
    assert refusals(planned.plan.findings) == ()
    (step,) = [s for each in planned.plan.rounds for s in each]
    assert isinstance(step, ModuleStep)
    data: Any = step.data
    (row,) = data["routedInterfaces"]
    assert (row["override"], row["natDirect"]) == (True, True)
    (warned,) = [
        f for f in planned.plan.findings if f.rule == "default_replaces_profile"
    ]
    assert {"pingResponse", "addressing.type", "addressing.cidrIp"} <= set(warned.names)


async def test_a_draft_on_an_edge_sees_its_profile_through_its_model_block() -> None:
    client = _inheriting_ge3(_held_edge(world(), "edge510"))
    async with edit_configuration(client, TARGETS["edge"]) as draft:
        _ = draft.device_settings
        held = draft.draft.profile(
            UnitKey("deviceSettings", "edge"), DeviceSettingsData
        )
        assert held.routed_interfaces is not None
        assert items_of(held.routed_interfaces)["GE3"].nat_direct is True


async def test_a_pipeline_draft_on_an_edge_sees_its_profile_through_its_model_block() -> (  # noqa: E501 (a long test name)
    None
):
    client = _inheriting_ge3(_held_edge(world(), "edge510"))
    pipeline = ConfigPipeline(client)
    state = await pipeline.load(EDGE_ID)
    async with pipeline.edit(state) as draft:
        _ = draft.device_settings
        held = draft.draft.profile(
            UnitKey("deviceSettings", "edge"), DeviceSettingsData
        )
        assert held.routed_interfaces is not None
        assert items_of(held.routed_interfaces)["GE3"].nat_direct is True


async def test_a_module_plan_restating_what_its_model_block_runs_takes_it_over() -> (
    None
):
    client = _inheriting_ge3(_held_edge(world(), "edge510"))
    document: Any = {"routedInterfaces": {"GE3": {"natDirect": True}}}
    planned = await plan_module(client, TARGETS["edge"], "deviceSettings", document)
    (warned,) = [
        f for f in planned.plan.findings if f.rule == "default_replaces_profile"
    ]
    assert {"pingResponse", "addressing.type"} <= set(warned.names)


NETFLOW_COLLECTOR: Final = "cccccccc-cccc-4ccc-8ccc-cccccccccc01"
NETFLOW_FILTER: Final = "cccccccc-cccc-4ccc-8ccc-cccccccccc02"
PREFIX_TAG: Final = "cccccccc-cccc-4ccc-8ccc-cccccccccc03"


async def test_netflow_rows_reach_the_payload_but_the_prefix_tag_row_does_not() -> None:
    client = _held_edge(_holding_port(world(), "GE3"), "edge610")
    serve_segments(client)
    for object_id, logical_id, name, type_ in (
        (801, NETFLOW_COLLECTOR, "Flows", "netflowCollector"),
        (802, NETFLOW_FILTER, "Only web", "netflowFilter"),
        (803, PREFIX_TAG, "Delegated", "prefixTag"),
    ):
        client.add_service(object_id, logical_id=logical_id, name=name, type_=type_)
    flt: dict[str, Any] = {"name": "Only web", "type": "netflowFilter"}
    collector: dict[str, Any] = {
        "name": "Flows",
        "type": "netflowCollector",
        "filter_list": {NETFLOW_FILTER: flt},
    }
    netflow: dict[str, Any] = {
        "enabled": True,
        "collectors": {NETFLOW_COLLECTOR: collector},
    }
    tagged: dict[str, Any] = {
        "addressing": {"type": "DHCP_PD", "tag_logical_id": PREFIX_TAG}
    }
    documents: Any = {
        "deviceSettings": {
            "segments": {GLOBAL_NAME: {"netflow": netflow}},
            "routedInterfaces": {"GE3": {"v6_detail": tagged}},
        }
    }
    planned = await plan_configuration_document(client, TARGETS["edge"], documents)
    assert refusals(planned.plan.findings) == ()
    (step,) = [s for each in planned.plan.rounds for s in each]
    assert isinstance(step, ModuleStep)
    sent: Any = step.refs
    assert {
        ref: [r["enterpriseObjectId"] for r in held] for ref, held in sent.items()
    } == {
        "deviceSettings:segment:netflowCollectors": [801],
        "deviceSettings:segment:netflowFilters": [802],
    }
    assert "deviceSettings:interface:prefixTag" not in sent
    for held in sent.values():
        for row in held:
            assert row["segmentObjectId"] == GLOBAL[3]


UNKNOWN_GROUP: Final = "00000000-0000-4000-8000-0000000000bb"


def _rule_naming(**fields: Any) -> Any:
    rule = {"action": {"allow_or_deny": "deny"}, "match": {"proto": 6}, **fields}
    return {"firewall": in_global("outbound", {"c": rule})}


async def test_a_configuration_document_naming_an_unknown_address_group_is_refused() -> (  # noqa: E501 (a test's name)
    None
):
    documents = _rule_naming(match={"sAddressGroup": UNKNOWN_GROUP})
    planned = await plan_configuration_document(world(), TARGETS["profile"], documents)
    (found,) = refusals(planned.plan.findings)
    assert (found.rule, found.data) == (
        "reference_unknown",
        {"requires": [f"object_groups.address[{UNKNOWN_GROUP}]"]},
    )
    assert planned.plan.rounds == ()


async def test_a_configuration_document_naming_an_unknown_security_service_group_is_refused() -> (  # noqa: E501 (a test's name)
    None
):
    documents = _rule_naming(security_service_group=UNKNOWN_GROUP)
    planned = await plan_configuration_document(world(), TARGETS["profile"], documents)
    (found,) = refusals(planned.plan.findings)
    assert (found.rule, found.data) == (
        "reference_unknown",
        {"requires": [f"security_objects.service_group[{UNKNOWN_GROUP}]"]},
    )
    assert planned.plan.rounds == ()


async def test_a_firewall_document_with_no_group_is_not_refused() -> None:
    planned = await plan_configuration_document(
        world(), TARGETS["profile"], _rule_naming()
    )
    assert refusals(planned.plan.findings) == ()
    assert len(planned.plan.rounds) == 1


async def test_a_device_settings_document_reads_no_object_kinds() -> None:
    client = world()
    _ = await plan_configuration_document(
        client, TARGETS["profile"], {"deviceSettings": {}}
    )
    asked = [(m, p.get("type")) for m, p in client.store.requests]
    assert [m for m, _ in asked if m == OBJECT_GROUPS] == []
    object_types = {"dns", "prefixTag", "netflowCollector", "netflowFilter"}
    assert [t for m, t in asked if m == SERVICES and t in object_types] == []


async def test_a_device_settings_document_naming_a_stored_prefix_tag_is_not_refused() -> (  # noqa: E501 (a test's name)
    None
):
    client = _held_edge(_holding_port(world(), "GE3"), "edge610")
    serve_segments(client)
    client.add_service(803, logical_id=PREFIX_TAG, name="Delegated", type_="prefixTag")
    tagged: dict[str, Any] = {
        "addressing": {"type": "DHCP_PD", "tag_logical_id": PREFIX_TAG}
    }
    documents: Any = {
        "deviceSettings": {"routedInterfaces": {"GE3": {"v6_detail": tagged}}}
    }
    planned = await plan_configuration_document(client, TARGETS["edge"], documents)
    assert refusals(planned.plan.findings) == ()
    assert len(planned.plan.rounds) == 1
