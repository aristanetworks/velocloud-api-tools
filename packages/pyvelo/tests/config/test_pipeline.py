import copy
from collections.abc import Sequence
from dataclasses import replace
from typing import Any, Final, cast

import pytest
from engine_save_support import (
    EDGE_CONFIG,
    EDGE_ID,
    GLOBAL_NAME,
    MODULE_IDS,
    global_rules,
    hub_world,
    in_global,
    qos_rule,
    stored_data,
    world,
)
from hub_helpers import HUB_A
from pyvelo.client.engine_save import load_configuration
from pyvelo.client.plan_send import ModuleTarget, PlanChanged, Sent
from pyvelo.config import ConfigPipeline, ConfigState
from pyvelo.config import pipeline as pipeline_module
from pyvelo.engine.compose import compose_held
from pyvelo.engine.contracts import CallStep, ModuleStep
from pyvelo.engine.diff import diff
from pyvelo.engine.document import Context, target
from pyvelo.engine.findings import PlanRefused, refusals
from pyvelo.engine.json import Json
from pyvelo.engine.paths import FieldStep, ItemStep, Path
from pyvelo.engine.places import Scope
from pyvelo.engine.schema import MODULE_ROOTS, schema_of
from pyvelo.engine.views import items, segment_entry
from pyvelo.engine.writing import document
from pyvelo.testing import MockVcoClient, make_module_json
from refs_helpers import CONFIG
from segment_helpers import GLOBAL, GUEST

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
        step.module if isinstance(step, ModuleStep) else step.method
        for each in sent
        if isinstance(step := each.step, ModuleStep | CallStep)
    ]


def methods(client: MockVcoClient) -> list[str]:
    return [method for method, _ in client.store.requests]


async def steps(
    state: ConfigState, pipeline: ConfigPipeline
) -> list[ModuleStep | CallStep]:
    return [step for each in (await pipeline.plan(state)).plan.rounds for step in each]


async def dscp(state: ConfigState, pipeline: ConfigPipeline, rule: str) -> object:
    ((step,),) = (await pipeline.plan(state)).plan.rounds
    assert isinstance(step, ModuleStep)
    data: Any = step.data
    (found,) = [r for r in global_rules(data, "rules") if r["name"] == rule]
    return found["match"]["dscp"]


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
    ((step,),) = (await pipeline.plan(both)).plan.rounds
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


@pytest.mark.parametrize(
    "later",
    [
        {"stateful_firewall_settings": {}},
        {"etm": {"etm_security_profile": "1"}},
        {"services": {"ssh": {"enabled": True}}},
    ],
)
async def test_a_patch_applied_after_a_complete_document_reads_as_both_in_turn(
    later: Json,
) -> None:
    pipeline = ConfigPipeline(world())
    state = await pipeline.load_profile(CONFIG)
    root, scope = schema_of(MODULE_ROOTS["firewall"]), Scope("profile", "firewall")
    ctx = Context(scope)
    stored = state.units["firewall"].raw
    complete: Json = {"_form": "complete", "firewall_enabled": True}
    state = await pipeline.apply(state, complete, at="firewall")
    state = await pipeline.apply(state, later, at="firewall")
    assert state.documents["firewall"] == (complete, later)
    held = compose_held(root, state.documents["firewall"], ctx=ctx, stored=stored)
    in_turn = target(root, later, target(root, complete, stored, ctx=ctx), ctx=ctx)
    assert (
        diff(root, in_turn, target(root, held.document, stored, ctx=ctx), scope) == ()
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
            items(segment_entry(draft.qos, GLOBAL_NAME).rules)["web"].match.dscp = 5
        assert draft.state is not None
        state = await pipeline.apply(draft.state, applied, at="QOS")
    else:
        state = await pipeline.apply(state, applied, at="QOS")
        async with pipeline.edit(state) as draft:
            items(segment_entry(draft.qos, GLOBAL_NAME).rules)["web"].match.dscp = 5
        assert draft.state is not None
        state = draft.state
    assert await dscp(state, pipeline, "web") == (9 if draft_first else 5)
    assert await dscp(state, pipeline, "voice") == 7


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
        web = items(segment_entry(draft.qos, GLOBAL_NAME).rules)["web"]
        assert web.match.dscp == 9
        web.match.dscp = stored[0]
    assert draft.state is not None
    assert (await pipeline.plan(draft.state)).plan.rounds == ()


async def test_a_draft_edits_a_rule_an_earlier_apply_added() -> None:
    client = world(issue_rule_ids=True)
    pipeline = ConfigPipeline(client)
    rule = qos_rule("video", "e")
    del rule["ruleLogicalId"], rule["name"]
    added = in_global("rules", {"video": {**rule, "_position": {"after": "voice"}}})
    state = await pipeline.apply(await pipeline.load_profile(CONFIG), added, at="QOS")
    async with pipeline.edit(state) as draft:
        items(segment_entry(draft.qos, GLOBAL_NAME).rules)["video"].match.dscp = 3
    assert draft.state is not None
    assert await dscp(draft.state, pipeline, "video") == 3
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


async def test_a_state_given_a_document_plans_what_save_sends() -> None:
    client = await hub_world()
    pipeline = ConfigPipeline(client)
    given = (await pipeline.load_profile(CONFIG)).with_document(
        "deviceSettings", GUEST_WITH_HUB
    )
    planned = await pipeline.plan(given)
    assert refusals(planned.plan.findings) == ()
    shown = [
        step.module if isinstance(step, ModuleStep) else step.method
        for each in planned.plan.rounds
        for step in each
    ]
    result = await pipeline.save(given)
    assert result.ok
    assert shown == written(result.sent)


async def test_a_plan_after_an_apply_reads_nothing_more() -> None:
    client = world()
    pipeline = ConfigPipeline(client)
    state = await pipeline.apply(
        await pipeline.load_profile(CONFIG), DENY_B, at="firewall"
    )
    client.store.requests.clear()
    assert await steps(state, pipeline)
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
    assert (await pipeline.plan(again)).plan.rounds == ()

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
    assert (await hub_pipeline_.plan(fresh)).plan.rounds == ()


async def test_save_with_expect_refuses_a_changed_vco_with_the_fresh_plan() -> None:
    client = world()
    pipeline = ConfigPipeline(client)
    state = await pipeline.apply(
        await pipeline.load_profile(CONFIG), DENY_B, at="firewall"
    )
    planned = await pipeline.plan(state)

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
    assert (await pipeline.plan(again)).plan.rounds == ()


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
    assert (await pipeline.plan(again)).plan.rounds == ()


async def test_revert_drops_the_modules_document() -> None:
    client = world()
    pipeline = ConfigPipeline(client)
    state = await pipeline.apply(
        await pipeline.load_profile(CONFIG), DENY_B, at="firewall"
    )
    reverted = pipeline.revert(state, module="firewall")
    assert "firewall" not in reverted.documents
    assert (await pipeline.plan(reverted)).plan.rounds == ()
    assert "firewall" in state.documents


async def test_save_with_expect_refuses_another_profile_with_identical_edits() -> None:
    client = world()
    firewall = copy.deepcopy(client.store.rows[MODULE_IDS["profile", "firewall"]])
    firewall.update(id=910, configurationId=909)
    client.store.add_configuration({"id": 909, "name": "Other", "modules": [firewall]})
    pipeline = ConfigPipeline(client)
    reviewed = await pipeline.apply(
        await pipeline.load_profile(CONFIG), DENY_B, at="firewall"
    )
    other = await pipeline.apply(
        await pipeline.load_profile(909), DENY_B, at="firewall"
    )
    approval = await pipeline.plan(reviewed)
    client.store.requests.clear()

    try:
        with pytest.raises(PlanChanged):
            _ = await pipeline.save(other, expect=approval)
    finally:
        assert UPDATE not in methods(client)
        assert client.store.rows[910]["data"] == firewall["data"]


async def test_save_with_expect_accepts_a_preview_of_the_same_profile() -> None:
    client = world()
    pipeline = ConfigPipeline(client)
    state = await pipeline.apply(
        await pipeline.load_profile(CONFIG, enterprise_id=7), DENY_B, at="firewall"
    )
    approval = await pipeline.plan(state)

    result = await pipeline.save(state, expect=approval)

    assert result.ok
    assert written(result.sent) == ["firewall"]


async def test_a_pipeline_apply_naming_an_unknown_address_group_is_refused() -> None:
    pipeline = ConfigPipeline(world())
    state = await pipeline.load_profile(CONFIG)
    rule = {
        "action": {"allow_or_deny": "deny"},
        "match": {"proto": 6, "sAddressGroup": "00000000-0000-4000-8000-0000000000bb"},
    }
    with pytest.raises(PlanRefused) as caught:
        _ = await pipeline.apply(
            state, in_global("outbound", {"c": rule}), at="firewall"
        )
    (found,) = caught.value.findings
    assert found.rule == "reference_unknown"


_INHERITED: Json = {"lan": {"visibility": {"override": False}}}
_TAKE_OVER: Json = {"lan": {"visibility": {"mode": "MAC"}}}


async def test_an_edge_apply_loads_the_profile_s_units_when_they_are_not_loaded() -> (
    None
):
    pipeline = ConfigPipeline(world())
    state = await pipeline.load(EDGE_ID)
    applied = in_global("rules", {"web": {"match": {"dscp": 9}}})
    found = await pipeline.apply(replace(state, profile_units=None), applied, at="QOS")
    assert found.profile_units == state.profile_units


async def test_an_edge_take_over_starts_from_defaults_when_the_profile_lacks_it() -> (
    None
):
    pipeline = ConfigPipeline(world())
    state = await pipeline.load(EDGE_ID)
    held = {
        k: v for k, v in (state.profile_units or {}).items() if k != "deviceSettings"
    }
    found = await pipeline.apply(
        replace(state, profile_units=held), _INHERITED, at="deviceSettings"
    )
    found = await pipeline.apply(found, _TAKE_OVER, at="deviceSettings")
    assert found.documents["deviceSettings"] == (_INHERITED, _TAKE_OVER)


async def test_an_edge_take_over_plans_with_the_profile_units_apply_loads() -> None:
    pipeline = ConfigPipeline(world())
    state = await pipeline.load(EDGE_ID)
    taken: Json = {"securityFeatures": {}}
    found = await pipeline.apply(
        replace(state, profile_units=None), taken, at="firewall"
    )
    assert found.documents["firewall"] == (taken,)


async def test_an_edit_loads_the_profile_s_units_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pipeline = ConfigPipeline(world())
    state = await pipeline.load(EDGE_ID)
    applied = in_global("rules", {"web": {"match": {"dscp": 9}}})
    state = await pipeline.apply(state, applied, at="QOS")
    targets: list[ModuleTarget] = []

    async def counted(client: Any, target: ModuleTarget) -> Any:
        targets.append(target)
        return await load_configuration(client, target)

    monkeypatch.setattr(pipeline_module, "load_configuration", counted)
    async with pipeline.edit(replace(state, profile_units=None)) as draft:
        items(segment_entry(draft.qos, GLOBAL_NAME).rules)["web"].match.dscp = 5
    assert len([t for t in targets if t.profile_id is not None]) == 1
