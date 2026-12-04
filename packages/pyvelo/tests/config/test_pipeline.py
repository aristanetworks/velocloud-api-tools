import copy
import uuid
from collections.abc import Sequence
from typing import Any, Final, cast

import pytest
from engine_save_support import (
    EDGE_CONFIG,
    EDGE_ID,
    GLOBAL_NAME,
    MODULE_IDS,
    global_rules,
    in_global,
    qos_rule,
    stored_data,
    world,
)
from hub_helpers import HUB_A, ds_with_vpn
from hub_state import hub_pipeline, hub_profile_state, profile_hub_rows
from pyvelo.client.plan_send import PlanChanged, Sent
from pyvelo.client.schemas import NetworkSegment
from pyvelo.config import ConfigPipeline, ConfigState
from pyvelo.engine.contracts import CallStep, ModuleStep
from pyvelo.engine.diff import diff
from pyvelo.engine.findings import PlanRefused
from pyvelo.engine.json import Json
from pyvelo.engine.paths import FieldStep, ItemStep, Path
from pyvelo.engine.places import Scope
from pyvelo.engine.schema import MODULE_ROOTS, schema_of
from pyvelo.engine.views import items
from pyvelo.engine.writing import document
from pyvelo.testing import MockVcoClient, make_module_json, network_segment_wire
from refs_helpers import CONFIG, segment_row
from segment_helpers import GLOBAL, GUEST, firewall_entry, qos_entry

STACK: Final = "edge/getEdgeConfigurationStack"
CONFIGURATION: Final = "configuration/getConfiguration"
UPDATE: Final = "configuration/updateConfigurationModule"
EDGE_DS_ID: Final = 77
DENY_B: Final = in_global("outbound", {"b": {"action": {"allow_or_deny": "deny"}}})
ROUTE: Final[dict[str, Any]] = {
    "destination": "2001:db8:1::",
    "netmask": "",
    "cidrPrefix": "64",
    "gateway": "",
    "wanInterface": "GE3",
}
GUEST_WITH_HUB: Final[Any] = {
    "segments": {
        GUEST[1]: {
            "vpn": {
                "enabled": True,
                "hub_edges": {
                    "enabled": True,
                    "vpn_hubs": {
                        HUB_A.logical_id: {
                            "name": HUB_A.name,
                            "type": "edgeHub",
                        }
                    },
                },
            },
        }
    }
}


def written(sent: Sequence[Sent]) -> list[str]:
    return [
        each.step.module if isinstance(each.step, ModuleStep) else each.step.method
        for each in sent
    ]


def methods(client: MockVcoClient) -> list[str]:
    return [method for method, _ in client.store.requests]


def steps(state: ConfigState, pipeline: ConfigPipeline) -> list[ModuleStep | CallStep]:
    return [step for each in pipeline.plan(state).plan.rounds for step in each]


def dscp(state: ConfigState, pipeline: ConfigPipeline, rule: str) -> object:
    ((step,),) = pipeline.plan(state).plan.rounds
    assert isinstance(step, ModuleStep)
    data: Any = step.data
    (found,) = [r for r in global_rules(data, "rules") if r["name"] == rule]
    return found["match"]["dscp"]


async def hub_world() -> MockVcoClient:
    state = await hub_profile_state(
        [ds_with_vpn(GLOBAL)],
        [qos_entry(GLOBAL)],
        [firewall_entry(GLOBAL)],
        ds_refs=profile_hub_rows(segment_row(GLOBAL[0], GLOBAL[3], GLOBAL[2])),
    )
    pipeline, store = hub_pipeline(state)
    client = cast("MockVcoClient", pipeline.client)
    store.add_configuration({"id": 70, "name": "Hub A", "modules": []})
    store.add_stack(70, CONFIG, edge_id=HUB_A.id)
    served = [
        NetworkSegment.model_validate(
            network_segment_wire(
                name, number, object_id=object_id, logical_id=uuid.UUID(logical)
            )
        )
        for number, name, logical, object_id in (GLOBAL, GUEST)
    ]

    async def segments(_: object) -> list[NetworkSegment]:
        return served

    client.get_enterprise_network_segments = segments  # pyright: ignore[reportAttributeAccessIssue] (the store serves one segment of its own)
    return client


def with_edge_routes(client: MockVcoClient) -> MockVcoClient:
    entry: dict[str, Any] = {
        "segment": {"segmentId": GLOBAL[0], "name": GLOBAL[1]},
        "routes": {"static": [], "staticV6": []},
    }
    data = {
        "segments": [entry],
        "routedInterfaces": [{"name": "GE3", "segmentId": -1}],
        "lan": {"interfaces": [], "networks": []},
    }
    client.store.rows[EDGE_DS_ID] = make_module_json(
        "deviceSettings", data, module_id=EDGE_DS_ID, configuration_id=EDGE_CONFIG
    )
    return client


def route_document(stored: Json) -> Json:
    root = schema_of(MODULE_ROOTS["deviceSettings"])
    scope = Scope("edge", "deviceSettings")
    after: Any = copy.deepcopy(stored)
    after["segments"][0]["routes"]["staticV6"] = [dict(ROUTE)]
    return document(root, diff(root, stored, after, scope), stored, scope)


def spelled_long(new: dict[str, Any], _old: object) -> None:
    for entry in new.get("data", {}).get("segments", []):
        for route in entry.get("routes", {}).get("staticV6", []):
            route["destination"] = "2001:0db8:0001:0:0:0:0:0"


async def test_load_reads_each_unit_once_and_an_edge_reads_its_profile() -> None:
    client = world()
    pipeline = ConfigPipeline(client)
    edge = await pipeline.load(EDGE_ID)
    assert methods(client).count(STACK) == 1
    assert CONFIGURATION not in methods(client)
    assert edge.profile_units is not None
    assert {"firewall", "QOS"} <= set(edge.units)
    assert {"firewall", "QOS", "deviceSettings"} <= set(edge.profile_units)
    client.store.requests.clear()
    profile = await pipeline.load_profile(CONFIG)
    assert methods(client).count(CONFIGURATION) == 1
    assert STACK not in methods(client)
    assert profile.profile_units is None
    assert profile.units["firewall"].id == MODULE_IDS["profile", "firewall"]


async def test_apply_composes_onto_the_modules_document_and_a_refusal_raises_at_apply() -> (  # noqa: E501 (a long test name)
    None
):
    client = world()
    pipeline = ConfigPipeline(client)
    state = await pipeline.load_profile(CONFIG)
    deny_a = in_global("outbound", {"a": {"action": {"allow_or_deny": "deny"}}})
    both = await pipeline.apply(
        await pipeline.apply(state, DENY_B, at="firewall"), deny_a, at="firewall"
    )
    ((step,),) = pipeline.plan(both).plan.rounds
    assert isinstance(step, ModuleStep)
    data: Any = step.data
    assert [r["action"]["allow_or_deny"] for r in global_rules(data, "outbound")] == [
        "deny",
        "deny",
    ]
    unknown = in_global("outbound", {"a": {"nonsense": 1}})
    with pytest.raises(PlanRefused) as caught:
        _ = await pipeline.apply(both, unknown, at="firewall")
    (found,) = caught.value.findings
    assert (found.unit, found.rule) == (Path((FieldStep("firewall"),)), "unknown_key")
    assert found.path == Path(
        (
            FieldStep("segments"),
            ItemStep(GLOBAL_NAME),
            FieldStep("outbound"),
            ItemStep("a"),
            FieldStep("nonsense"),
        )
    )


@pytest.mark.parametrize("draft_first", [False, True])
async def test_a_draft_and_an_apply_on_one_module_compose_in_order(
    *, draft_first: bool
) -> None:
    client = world()
    pipeline = ConfigPipeline(client)
    state = await pipeline.load(EDGE_ID)
    applied = in_global(
        "rules", {"web": {"match": {"dscp": 9}}, "voice": {"match": {"dscp": 7}}}
    )

    if draft_first:
        async with pipeline.edit(state) as draft:
            items(draft.qos.segment(GLOBAL_NAME).rules)["web"].match.dscp = 5
        assert draft.state is not None
        state = await pipeline.apply(draft.state, applied, at="QOS")
    else:
        state = await pipeline.apply(state, applied, at="QOS")
        async with pipeline.edit(state) as draft:
            items(draft.qos.segment(GLOBAL_NAME).rules)["web"].match.dscp = 5
        assert draft.state is not None
        state = draft.state
    assert dscp(state, pipeline, "web") == (9 if draft_first else 5)
    assert dscp(state, pipeline, "voice") == 7


async def test_a_draft_that_sets_the_stored_value_after_an_apply_wins() -> None:
    client = world()
    pipeline = ConfigPipeline(client)
    state = await pipeline.load(EDGE_ID)
    stored = [
        r["match"]["dscp"]
        for r in global_rules(cast("Any", state.units["QOS"].raw), "rules")
        if r["name"] == "web"
    ]
    state = await pipeline.apply(
        state, in_global("rules", {"web": {"match": {"dscp": 9}}}), at="QOS"
    )
    async with pipeline.edit(state) as draft:
        web = items(draft.qos.segment(GLOBAL_NAME).rules)["web"]
        assert web.match.dscp == 9
        web.match.dscp = stored[0]
    assert draft.state is not None
    assert pipeline.plan(draft.state).plan.rounds == ()


async def test_a_draft_edits_a_rule_an_earlier_apply_added() -> None:
    client = world(issue_rule_ids=True)
    pipeline = ConfigPipeline(client)
    rule = qos_rule("video", "e")
    del rule["ruleLogicalId"], rule["name"]
    added = in_global("rules", {"video": {**rule, "_position": {"after": "voice"}}})
    state = await pipeline.apply(await pipeline.load_profile(CONFIG), added, at="QOS")
    async with pipeline.edit(state) as draft:
        items(draft.qos.segment(GLOBAL_NAME).rules)["video"].match.dscp = 3
    assert draft.state is not None
    assert dscp(draft.state, pipeline, "video") == 3
    result = await pipeline.save(draft.state)
    assert result.ok
    names = global_rules(stored_data(client, "profile", "QOS"), "rules")
    assert [(r["name"], r["match"]["dscp"]) for r in names][1] == ("video", 3)


async def test_a_state_given_a_document_saves_as_one_the_document_was_applied_to() -> (
    None
):
    applied_world = await hub_world()
    applied_pipeline = ConfigPipeline(applied_world)
    applied = await applied_pipeline.apply(
        await applied_pipeline.load_profile(CONFIG),
        GUEST_WITH_HUB,
        at="deviceSettings",
    )
    expected = await applied_pipeline.save(applied)
    given_world = await hub_world()
    given_pipeline = ConfigPipeline(given_world)
    given = (await given_pipeline.load_profile(CONFIG)).with_document(
        "deviceSettings", GUEST_WITH_HUB
    )
    result = await given_pipeline.save(given)
    assert result.ok
    assert written(result.sent) == written(expected.sent)
    assert any(isinstance(sent.step, CallStep) for sent in result.sent)


async def test_plan_reads_nothing() -> None:
    client = world()
    pipeline = ConfigPipeline(client)
    state = await pipeline.apply(
        await pipeline.load_profile(CONFIG), DENY_B, at="firewall"
    )
    client.store.requests.clear()
    assert steps(state, pipeline)
    assert client.store.requests == []


async def test_save_sends_the_plan_and_a_fresh_load_plans_nothing() -> None:
    client = world()
    pipeline = ConfigPipeline(client)
    voice_dscp = in_global("rules", {"voice": {"match": {"dscp": 5}}})
    state = await pipeline.apply(
        await pipeline.load_profile(CONFIG), DENY_B, at="firewall"
    )
    state = await pipeline.apply(state, voice_dscp, at="QOS")
    result = await pipeline.save(state)
    assert result.ok
    rules = global_rules(stored_data(client, "profile", "firewall"), "outbound")
    assert rules[1]["action"]["allow_or_deny"] == "deny"
    again = await pipeline.apply(
        await pipeline.load_profile(CONFIG), DENY_B, at="firewall"
    )
    again = await pipeline.apply(again, voice_dscp, at="QOS")
    assert pipeline.plan(again).plan.rounds == ()

    hubs = await hub_world()
    hub_pipeline_ = ConfigPipeline(hubs)
    added = await hub_pipeline_.apply(
        await hub_pipeline_.load_profile(CONFIG), GUEST_WITH_HUB, at="deviceSettings"
    )
    result = await hub_pipeline_.save(added)
    assert result.ok
    assert any(isinstance(sent.step, CallStep) for sent in result.sent)
    fresh = await hub_pipeline_.apply(
        await hub_pipeline_.load_profile(CONFIG), GUEST_WITH_HUB, at="deviceSettings"
    )
    assert hub_pipeline_.plan(fresh).plan.rounds == ()


async def test_save_with_expect_refuses_a_changed_vco_with_the_fresh_plan() -> None:
    client = world()
    pipeline = ConfigPipeline(client)
    state = await pipeline.apply(
        await pipeline.load_profile(CONFIG), DENY_B, at="firewall"
    )
    planned = pipeline.plan(state)

    def deny_b(row: dict[str, Any]) -> None:
        global_rules(row["data"], "outbound")[1]["action"]["allow_or_deny"] = "deny"

    client.store.other_writer(MODULE_IDS["profile", "firewall"], deny_b)
    client.store.requests.clear()
    with pytest.raises(PlanChanged) as caught:
        _ = await pipeline.save(state, expect=planned)
    assert caught.value.fresh is not None
    assert caught.value.fresh.plan.rounds == ()
    assert UPDATE not in methods(client)


async def test_a_policy_rule_inserted_with_position_twice_plans_nothing_the_second_time() -> (  # noqa: E501 (a long test name)
    None
):
    client = world(issue_rule_ids=True)
    pipeline = ConfigPipeline(client)
    rule = qos_rule("video", "e")
    del rule["ruleLogicalId"], rule["name"]
    added = in_global("rules", {"video": {**rule, "_position": {"after": "voice"}}})
    state = await pipeline.apply(await pipeline.load_profile(CONFIG), added, at="QOS")
    result = await pipeline.save(state)
    assert result.ok
    names = global_rules(stored_data(client, "profile", "QOS"), "rules")
    assert [r["name"] for r in names] == ["voice", "video", "web"]
    again = await pipeline.apply(await pipeline.load_profile(CONFIG), added, at="QOS")
    assert pipeline.plan(again).plan.rounds == ()


async def test_an_ipv6_address_in_another_form_plans_nothing_after_save_and_after_a_fresh_load() -> (  # noqa: E501 (a long test name)
    None
):
    client = with_edge_routes(world())
    pipeline = ConfigPipeline(client)
    state = await pipeline.load(EDGE_ID)
    written = route_document(state.units["deviceSettings"].raw)
    state = await pipeline.apply(state, written, at="deviceSettings")
    client.store.on_store.append(spelled_long)
    result = await pipeline.save(state)
    assert result.ok
    assert result.lost == {}
    assert result.server_changes == {}
    again = await pipeline.apply(
        await pipeline.load(EDGE_ID), written, at="deviceSettings"
    )
    assert pipeline.plan(again).plan.rounds == ()


async def test_revert_drops_the_modules_document() -> None:
    client = world()
    pipeline = ConfigPipeline(client)
    state = await pipeline.apply(
        await pipeline.load_profile(CONFIG), DENY_B, at="firewall"
    )
    reverted = pipeline.revert(state, module="firewall")
    assert "firewall" not in reverted.documents
    assert pipeline.plan(reverted).plan.rounds == ()
    assert "firewall" in state.documents
