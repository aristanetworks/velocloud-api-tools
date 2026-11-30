import copy
import re
import uuid
from types import SimpleNamespace
from typing import Any, NamedTuple, cast

import pytest
from engine_save_support import (
    EDGE_ID,
    GLOBAL_NAME,
    MODULE_IDS,
    TARGETS,
    firewall_rule,
    global_rules,
    in_global,
    qos_rule,
    stored_data,
    updates,
    world,
)
from hub_helpers import HUB_A, backhaul_entry, backhaul_rule
from pyvelo.client.engine_save import (
    IDENTITIES,
    SlicePlan,
    _identity_named,  # pyright: ignore[reportPrivateUsage]
    plan_module_document,
    save_module_document,
)
from pyvelo.client.exceptions import ConfigConflictError, WriteNotAppliedError
from pyvelo.config.pipeline import ConfigPipeline
from pyvelo.engine.records import DocumentError
from refs_helpers import CONFIG
from segment_helpers import GUEST, descriptor

type Document = dict[str, Any]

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
    await save_module_document(client, target, scenario.module, scenario.document)
    (sent,) = updates(client)
    assert sent["id"] == MODULE_IDS[scenario.layer, scenario.module]
    data = stored_data(client, scenario.layer, scenario.module)
    assert sent["_update"]["data"] == data
    rules = global_rules(data, scenario.key)
    assert [r["name"] for r in rules] == scenario.names
    if scenario.idempotent:
        replay = await plan_module_document(
            client, target, scenario.module, scenario.document
        )
        assert not replay.row.changed


def payload_of(planned: SlicePlan) -> dict[str, Any]:
    return cast("dict[str, Any]", planned.row.payload)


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
    await save_module_document(client, TARGETS["edge"], module, a_change(module))
    data = stored_data(client, "edge", module)
    assert [s["segment"]["name"] for s in data["segments"]] == [GLOBAL_NAME, "Guest"]
    replay = await plan_module_document(
        client, TARGETS["edge"], module, a_change(module)
    )
    assert not replay.row.changed
    assert replay.plan.operation == "none"
    assert not replay.plan.reconciled_segments


@pytest.mark.parametrize("layer", LAYERS)
async def test_a_business_policy_rule_added_after_another_is_saved_once(
    layer: str,
) -> None:
    client = world()
    first = await save_module_document(client, TARGETS[layer], "QOS", ADD_DOCUMENT)
    second = await save_module_document(client, TARGETS[layer], "QOS", ADD_DOCUMENT)
    assert (first.operation, second.operation) == ("update", "none")
    assert len(updates(client)) == 1


@pytest.mark.parametrize("layer", LAYERS)
async def test_a_changed_rule_the_vco_gives_a_new_id_is_a_server_change(
    layer: str,
) -> None:
    client = world(issue_rule_ids=True)
    document = a_change("firewall")
    write = await save_module_document(client, TARGETS[layer], "firewall", document)
    assert any(
        str(change.path).endswith("ruleLogicalId") for change in write.server_changes
    )
    rules = global_rules(stored_data(client, layer, "firewall"), "outbound")
    assert rules[1]["ruleLogicalId"] != firewall_rule("b", "b")["ruleLogicalId"]
    replay = await plan_module_document(client, TARGETS[layer], "firewall", document)
    assert not replay.row.changed


@pytest.mark.parametrize("layer", LAYERS)
@pytest.mark.parametrize("module", MODULE_NAMES)
async def test_a_stale_version_is_a_conflict_with_the_stored_module(
    layer: str, module: str
) -> None:
    client = world(conditional_check=True)
    planned = await plan_module_document(
        client, TARGETS[layer], module, a_change(module)
    )
    client.store.other_writer(MODULE_IDS[layer, module], lambda _row: None)
    with pytest.raises((ConfigConflictError, WriteNotAppliedError)) as raised:
        await client.write_module(planned.module, planned.plan)
    assert raised.value.module is not None
    assert raised.value.module.raw_data == stored_data(client, layer, module)


async def test_a_segment_named_in_a_document_is_found_by_loading_the_names() -> None:
    client = world(edge_firewall=[{"segment": descriptor(GUEST), "outbound": []}])
    document = in_global(
        "outbound", {"c": {"action": {"allow_or_deny": "deny"}, "match": {}}}
    )
    planned = await plan_module_document(client, TARGETS["edge"], "firewall", document)
    names = [
        name for name, _ in client.calls if name == "get_enterprise_network_segments"
    ]
    assert names == ["get_enterprise_network_segments"]
    entry = next(
        s
        for s in payload_of(planned)["segments"]
        if s["segment"]["name"] == GLOBAL_NAME
    )
    assert entry["segment"] == {
        "segmentId": 0,
        "name": GLOBAL_NAME,
        "type": "REGULAR",
        "segmentLogicalId": "00000000-0000-0000-0000-000000000000",
    }


async def test_a_name_that_needs_another_resolver_loads_it_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client = world()
    group = SimpleNamespace(name="printers", id_=7, logical_id=uuid.UUID(int=77))
    asked: list[object] = []

    async def groups(request: object) -> list[SimpleNamespace]:
        asked.append(request)
        return [group]

    monkeypatch.setattr(client, "get_object_groups", groups, raising=False)
    document = in_global(
        "outbound",
        {
            "c": {
                "action": {"allow_or_deny": "deny"},
                "match": {"sAddressGroup": "printers"},
            }
        },
    )
    planned = await plan_module_document(
        client, TARGETS["profile"], "firewall", document
    )
    assert len(asked) == 1
    added = global_rules(payload_of(planned), "outbound")[-1]
    assert added["match"]["sAddressGroup"] == str(group.logical_id)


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
    with pytest.raises(DocumentError) as raised:
        await plan_module_document(client, TARGETS["profile"], "firewall", document)
    assert raised.value.rule == "names"


@pytest.mark.parametrize("identity", IDENTITIES)
def test_a_names_refusal_names_the_identity_the_adapter_loads(identity: type) -> None:
    assert _identity_named(identity.__name__) is identity


SERVICE = "a6a6a6a6-a6a6-4a6a-8a6a-a6a6a6a6a6a6"
ROUTE = "edge2EdgeRouteAction"


def backhaul_world() -> Any:
    return world(qos_rules=(backhaul_rule("hubbed", backhaul_entry(HUB_A, SERVICE)),))


def route(edges: dict[str, Any]) -> Document:
    return {"action": {ROUTE: {"routeCfg": {"backhaulEdges": edges}}}}


def _new_hub_rule() -> dict[str, Any]:
    rule = _new_qos_rule()
    rule["action"][ROUTE]["routeCfg"] = {
        "type": "edge",
        "backhaulEdges": {HUB_A.logical_id: backhaul_entry(HUB_A, SERVICE)},
    }
    return rule


BACKHAUL_REFUSED: dict[str, Document] = {
    "an_entry_deleted": in_global(
        "rules", {"hubbed": route({HUB_A.name: {"_op": "delete"}})}
    ),
    "an_entry_changed": in_global(
        "rules", {"hubbed": route({HUB_A.name: {"edgeId": 99}})}
    ),
    "a_rule_with_entries_deleted": in_global("rules", {"hubbed": {"_op": "delete"}}),
    "a_rule_with_entries_added": in_global("rules", {"more": _new_hub_rule()}),
}


@pytest.mark.parametrize("layer", LAYERS)
@pytest.mark.parametrize("case", list(BACKHAUL_REFUSED))
async def test_a_backhaul_change_is_refused_before_any_write(
    layer: str, case: str
) -> None:
    client = backhaul_world()
    with pytest.raises(DocumentError) as raised:
        await save_module_document(
            client, TARGETS[layer], "QOS", BACKHAUL_REFUSED[case]
        )
    assert raised.value.rule == "ref_row_unowned"
    assert updates(client) == []


async def test_a_default_rules_backhaul_change_is_refused_before_any_write() -> None:
    client = backhaul_world()
    document = in_global(
        "defaults",
        {
            "Default-Internet-UDP": route(
                {HUB_A.logical_id: backhaul_entry(HUB_A, SERVICE)}
            )
        },
    )
    with pytest.raises(DocumentError) as raised:
        await save_module_document(client, TARGETS["profile"], "QOS", document)
    assert raised.value.rule == "ref_row_unowned"
    assert updates(client) == []


@pytest.mark.parametrize("layer", LAYERS)
async def test_a_change_beside_the_backhaul_and_a_plain_rule_are_saved(
    layer: str,
) -> None:
    client = backhaul_world()
    document = in_global(
        "rules",
        {"hubbed": {"match": {"dscp": 7}}, "plain": _new_qos_rule()},
    )
    await save_module_document(client, TARGETS[layer], "QOS", document)
    rules = global_rules(stored_data(client, layer, "QOS"), "rules")
    assert [r["name"] for r in rules] == ["voice", "web", "hubbed", "plain"]


async def _through_the_old_pipeline(
    layer: str, module: str, patch: Document
) -> list[dict[str, Any]]:
    client = world()
    pipeline = ConfigPipeline(client)
    state = await (
        pipeline.load(EDGE_ID) if layer == "edge" else pipeline.load_profile(CONFIG)
    )
    _ = await pipeline.apply(state, module=module, patch=patch)
    _ = await pipeline.save(state)
    return updates(client)


async def _through_the_slice(
    layer: str, module: str, document: Document
) -> list[dict[str, Any]]:
    client = world()
    _ = await save_module_document(client, TARGETS[layer], module, document)
    return updates(client)


EQUIVALENT = [
    ("firewall", "edge", "changed"),
    ("firewall", "profile", "deleted"),
    ("firewall", "edge", "renamed"),
    ("QOS", "edge", "changed"),
    ("QOS", "profile", "deleted"),
    ("QOS", "profile", "renamed"),
]


def _cases(module: str) -> dict[str, Case]:
    return FIREWALL_CASES if module == "firewall" else QOS_CASES


@pytest.mark.parametrize(("module", "layer", "case"), EQUIVALENT)
async def test_the_slice_sends_the_request_the_old_pipeline_sends(
    module: str, layer: str, case: str
) -> None:
    document = _cases(module)[case][0]
    assert await _through_the_slice(layer, module, document) == (
        await _through_the_old_pipeline(layer, module, document)
    )


UI_NEVER_WRITES = re.compile(
    r"\.rules\[\d+\]\.("
    r"match\.vlanType"
    r"|action\.natV?6?\.enabled"
    r"|action\.edge2\w+RouteAction\.routeCfg\.(name|logicalId|bypassGateway"
    r"|backhaulEdgesAutoSelection)"
    r")$"
)


TEMPLATE_VALUES = re.compile(r"\.outbound\[\d+\]\.match\.(ssm|dsm)$")


def _has_keys(whole: Any, part: Any, path: str = "") -> bool:
    if isinstance(part, dict) and isinstance(whole, dict):
        return all(
            (k in whole and _has_keys(whole[k], v, f"{path}.{k}"))
            or UI_NEVER_WRITES.search(f"{path}.{k}")
            for k, v in part.items()
        )
    if isinstance(part, list) and isinstance(whole, list):
        return len(part) == len(whole) and all(
            _has_keys(w, p, f"{path}[{i}]")
            for i, (w, p) in enumerate(zip(whole, part, strict=True))
        )
    if isinstance(part, dict | list) or isinstance(whole, dict | list):
        return False
    return whole == part or bool(TEMPLATE_VALUES.search(path))


@pytest.mark.parametrize("layer", LAYERS)
@pytest.mark.parametrize(
    ("module", "case"),
    [("firewall", "added"), ("QOS", "added_after_voice_and_changed")],
)
async def test_an_added_item_is_sent_with_every_key_the_old_pipeline_sends(
    module: str, layer: str, case: str
) -> None:
    document = _cases(module)[case][0]
    patch = copy.deepcopy(document)
    for items in patch["segments"][GLOBAL_NAME].values():
        for name in ("c", "video"):
            if name in items:
                items[name]["_op"] = "add"
    sent = await _through_the_slice(layer, module, document)
    old = await _through_the_old_pipeline(layer, module, patch)
    assert _has_keys(sent, old)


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
    await save_module_document(client, TARGETS[layer], "QOS", document)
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
    await save_module_document(client, TARGETS[layer], "QOS", document)
    replay = await plan_module_document(client, TARGETS[layer], "QOS", document)
    assert not replay.row.changed
    assert replay.plan.operation == "none"
    assert len(updates(client)) == 1


@pytest.mark.parametrize("layer", LAYERS)
async def test_direct_sets_the_cloud_route_and_keeps_the_outer_tags(
    layer: str,
) -> None:
    client = world()
    first = _choices_document(network_service="multipath", priority="high")
    await save_module_document(client, TARGETS[layer], "QOS", first)
    direct = _later(network_service="direct")
    await save_module_document(client, TARGETS[layer], "QOS", direct)
    assert len(updates(client)) == 2
    action = _fresh_rule(client, layer)["action"]
    assert action[CLOUD]["routePolicy"] == "direct"
    for name in (*ROUTE_ACTIONS, CLOUD):
        assert action[name]["linkOuterDscpTag"] == "CS0"
    for name in ROUTE_ACTIONS:
        assert action[name]["routePolicy"] == "auto"
    assert action["QoS"]["txScheduler"]["priority"] == "high"
    replay = await plan_module_document(client, TARGETS[layer], "QOS", direct)
    assert not replay.row.changed


@pytest.mark.parametrize("layer", LAYERS)
async def test_multipath_after_direct_fills_the_tags_again(layer: str) -> None:
    client = world()
    await save_module_document(
        client,
        TARGETS[layer],
        "QOS",
        _choices_document(network_service="direct"),
    )
    action = _fresh_rule(client, layer)["action"]
    assert action[CLOUD]["routePolicy"] == "direct"
    assert action[CLOUD]["linkOuterDscpTag"] is None
    await save_module_document(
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
    await save_module_document(client, TARGETS[layer], "QOS", document)
    action = _fresh_rule(client, layer)["action"]
    assert action["allowConditionalBh"] is flag
    assert action["userDisableConditionalBh"] is (not flag)
    assert action[CLOUD]["routePolicy"] == "direct"
    replay = await plan_module_document(client, TARGETS[layer], "QOS", document)
    assert not replay.row.changed


@pytest.mark.parametrize("layer", LAYERS)
async def test_a_conditional_backhaul_added_to_a_stored_direct_rule_sets_the_flags(
    layer: str,
) -> None:
    client = world()
    await save_module_document(
        client,
        TARGETS[layer],
        "QOS",
        _choices_document(network_service="direct", priority="low"),
    )
    await save_module_document(
        client, TARGETS[layer], "QOS", _later(conditional_backhaul=True)
    )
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
    with pytest.raises(DocumentError) as raised:
        await save_module_document(
            client,
            TARGETS[layer],
            "QOS",
            _choices_document(conditional_backhaul=True),
        )
    assert raised.value.rule == "choice_unsupported"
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
    with pytest.raises(DocumentError) as raised:
        await save_module_document(client, TARGETS[layer], "QOS", document)
    assert raised.value.rule == "choice_unsupported"
    assert updates(client) == []
