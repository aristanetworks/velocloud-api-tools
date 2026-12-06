import asyncio
import json
from typing import Any, Final

import httpx
import pytest
from engine_save_support import (
    EDGE_CONFIG,
    EDGE_FW_ID,
    EDGE_ID,
    GLOBAL_NAME,
    MODULE_IDS,
    firewall_rule,
    firewall_services,
    global_rules,
    in_global,
    qos_rule,
    stored_data,
    world,
)
from enterprise_helpers import (
    P1,
    PRIMARY,
    enterprise_client,
    insert_dns,
    provider_document,
)
from pyvelo.client.exceptions import ConfigConflictError
from pyvelo.client.plan_send import PlanChanged
from pyvelo.config import ConfigPipeline
from pyvelo.engine.contracts import ModuleStep
from pyvelo.engine.diff import Set
from pyvelo.engine.export import named
from pyvelo.engine.paths import FieldStep, ItemStep, Path
from pyvelo.engine.places import Scope
from pyvelo.engine.schema import MODULE_ROOTS, schema_of
from pyvelo.testing import MockVcoClient
from refs_helpers import CONFIG

UPDATE: Final = "configuration/updateConfigurationModule"
INSERT: Final = "configuration/insertConfigurationModule"
DENY_B: Final = in_global("outbound", {"b": {"action": {"allow_or_deny": "deny"}}})
VOICE_5: Final = in_global("rules", {"voice": {"match": {"dscp": 5}}})
ACTION_B: Final = Path(
    (
        FieldStep("segments"),
        ItemStep(GLOBAL_NAME),
        FieldStep("outbound"),
        ItemStep("b"),
        FieldStep("action"),
        FieldStep("allow_or_deny"),
    )
)
NAME_A: Final = Path(
    (
        FieldStep("segments"),
        ItemStep(GLOBAL_NAME),
        FieldStep("outbound"),
        ItemStep("a"),
        FieldStep("name"),
    )
)


def writes(client: MockVcoClient) -> list[tuple[str, int | None]]:
    return [
        (method, params.get("id"))
        for method, params in client.store.requests
        if method in {UPDATE, INSERT}
    ]


def action_b(data: dict[str, Any]) -> str:
    return global_rules(data, "outbound")[1]["action"]["allow_or_deny"]


def rename_a(row: dict[str, Any]) -> None:
    global_rules(row["data"], "outbound")[0]["name"] = "z"


def drop_deny(new: dict[str, Any], _old: object) -> None:
    global_rules(new["data"], "outbound")[1]["action"]["allow_or_deny"] = "allow"


def rename_a_on_store(new: dict[str, Any], _old: object) -> None:
    rename_a(new)


async def test_a_save_writes_only_the_changed_modules_and_a_fresh_load_plans_nothing() -> (  # noqa: E501 (a long test name)
    None
):
    client = world(issue_rule_ids=True)
    pipeline = ConfigPipeline(client)
    added = in_global(
        "outbound",
        {"c": {"action": {"allow_or_deny": "deny"}, "match": {}, "_position": "last"}},
    )
    state = await pipeline.apply(await pipeline.load(EDGE_ID), added, at="firewall")
    client.store.requests.clear()
    result = await pipeline.save(state)
    assert result.ok
    assert (result.lost, result.server_changes) == ({}, {})
    assert writes(client) == [(UPDATE, EDGE_FW_ID)]
    ((_, update),) = [(m, p) for m, p in client.store.requests if m == UPDATE]
    assert update["version"] == state.units["firewall"].version
    assert update["returnData"] is True
    sent_rules = global_rules(update["_update"]["data"], "outbound")
    assert [r["name"] for r in sent_rules] == ["a", "b", "c"]
    assert "ruleLogicalId" not in sent_rules[2]
    stored = global_rules(stored_data(client, "edge", "firewall"), "outbound")
    assert stored[2]["ruleLogicalId"]
    fresh = await pipeline.apply(await pipeline.load(EDGE_ID), added, at="firewall")
    assert fresh.units["firewall"].raw == stored_data(client, "edge", "firewall")
    assert (await pipeline.plan(fresh)).plan.rounds == ()


@pytest.mark.parametrize(
    ("stored_swap", "wrong_id", "lost_data"),
    [
        (True, False, False),
        (False, False, False),
        (True, True, False),
        (False, False, True),
    ],
)
async def test_a_partial_dns_swap_answer_is_checked_against_the_profile(
    stored_swap: bool,  # noqa: FBT001 (a parameter)
    wrong_id: bool,  # noqa: FBT001 (a parameter)
    lost_data: bool,  # noqa: FBT001 (a parameter)
) -> None:
    client = enterprise_client((P1, "P1"))
    _ = await insert_dns(client, "Corp")
    branch = await insert_dns(client, "Branch")
    protected = "protected-content-in-reference-data"
    pipeline = ConfigPipeline(client)
    old = await pipeline.apply(
        await pipeline.load_profile(P1),
        provider_document("Corp")["deviceSettings"],
        at="deviceSettings",
    )
    assert (await pipeline.save(old)).ok
    document: Any = provider_document("Branch")["deviceSettings"]
    if lost_data:
        (segment,) = document["segments"].values()
        segment["syslog"] = {"facility_code": "local1"}
    state = await pipeline.apply(
        await pipeline.load_profile(P1), document, at="deviceSettings"
    )

    def store_dns(row: dict[str, Any], old: dict[str, Any] | None) -> None:
        assert old is not None
        if not stored_swap:
            row["refs"][PRIMARY] = old["refs"][PRIMARY]
        if lost_data:
            row["data"] = old["data"]
        row["refs"][PRIMARY]["data"]["community"] = protected

    client.store.on_store.append(store_dns)
    update = client.update_configuration_module

    async def without_dns_ref(request: Any, **kwargs: Any) -> Any:
        answer = await update(request, **kwargs)
        assert answer is not None
        row = dict(client.store.rows[P1 + 10])
        if wrong_id:
            row["id"] = P1 + 11
        else:
            row["refs"] = {
                name: rows for name, rows in row["refs"].items() if name != PRIMARY
            }
        return type(answer).model_validate_json(json.dumps(row))

    client.update_configuration_module = without_dns_ref  # pyright: ignore[reportAttributeAccessIssue] (a partial VCO answer)
    client.store.requests.clear()
    result = await pipeline.save(state)

    assert result.ok is stored_swap
    assert result.server_changes == {}
    assert protected not in repr(result)
    assert protected not in repr(result.reference_losses)
    if not stored_swap:
        assert result.failed is None
        assert bool(result.lost) is lost_data
        assert PRIMARY in repr(result.reference_losses["deviceSettings"])
        assert bool(result.redo) is lost_data
    [(method, params), *later] = client.store.requests[
        next(
            i for i, (method, _) in enumerate(client.store.requests) if method == UPDATE
        ) :
    ]
    assert method == UPDATE
    assert params["id"] == P1 + 10
    assert [
        (m, p.get("id")) for m, p in later if m == "configuration/getConfiguration"
    ] == [("configuration/getConfiguration", P1)]
    if stored_swap:
        assert (
            client.store.rows[P1 + 10]["refs"][PRIMARY]["enterpriseObjectId"] == branch
        )


async def test_a_failed_write_is_the_failed_step_and_the_later_modules_are_not_sent() -> (  # noqa: E501 (a long test name)
    None
):
    client = world()
    pipeline = ConfigPipeline(client)
    state = await pipeline.apply(
        await pipeline.load_profile(CONFIG), DENY_B, at="firewall"
    )
    state = await pipeline.apply(state, VOICE_5, at="QOS")
    steps = [s for r in (await pipeline.plan(state)).plan.rounds for s in r]
    assert len(steps) == 2
    client.store.fail_writes = {1}
    client.store.requests.clear()
    result = await pipeline.save(state)
    assert not result.ok
    assert result.failed is not None
    assert result.failed[0] == steps[0]
    assert result.sent == ()
    assert result.not_sent == (steps[1],)
    assert len(writes(client)) == 1
    assert action_b(stored_data(client, "profile", "firewall")) == "allow"


async def test_an_edit_the_vco_did_not_store_is_lost_and_its_redo_saves_it() -> None:
    client = world()
    pipeline = ConfigPipeline(client)
    both = in_global(
        "outbound",
        {
            "a": {"action": {"allow_or_deny": "deny"}},
            "b": {"action": {"allow_or_deny": "deny"}},
        },
    )
    state = await pipeline.apply(
        await pipeline.load_profile(CONFIG), both, at="firewall"
    )
    client.store.on_store.append(drop_deny)
    result = await pipeline.save(state)
    assert not result.ok
    assert result.failed is None
    assert result.lost == {"firewall": (Set(ACTION_B, "allow", "deny"),)}
    assert result.server_changes == {}
    redo = result.redo["firewall"]
    client.store.on_store.clear()
    again = await pipeline.apply(
        await pipeline.load_profile(CONFIG), redo, at="firewall"
    )
    assert (await pipeline.save(again)).ok
    stored = global_rules(stored_data(client, "profile", "firewall"), "outbound")
    assert [r["action"]["allow_or_deny"] for r in stored] == ["deny", "deny"]


async def test_a_change_the_vco_stored_beside_the_edit_is_a_server_change() -> None:
    client = world()
    pipeline = ConfigPipeline(client)
    state = await pipeline.apply(
        await pipeline.load_profile(CONFIG), DENY_B, at="firewall"
    )
    client.store.on_store.append(rename_a_on_store)
    result = await pipeline.save(state)
    assert result.lost == {}
    assert result.server_changes == {"firewall": (Set(NAME_A, "a", "z"),)}


async def test_an_unrelated_change_by_another_writer_is_kept_and_the_edit_sent() -> (
    None
):
    client = world()
    pipeline = ConfigPipeline(client)
    state = await pipeline.apply(
        await pipeline.load_profile(CONFIG), DENY_B, at="firewall"
    )
    client.store.other_writer(MODULE_IDS["profile", "firewall"], rename_a)
    result = await pipeline.save(state)
    assert result.ok
    rules = global_rules(stored_data(client, "profile", "firewall"), "outbound")
    assert [(r["name"], r["action"]["allow_or_deny"]) for r in rules] == [
        ("z", "allow"),
        ("b", "deny"),
    ]


async def test_another_writer_between_the_guard_and_the_write_is_a_conflict() -> None:
    client = world(conditional_check=True)
    pipeline = ConfigPipeline(client)
    state = await pipeline.apply(
        await pipeline.load_profile(CONFIG), DENY_B, at="firewall"
    )
    state = await pipeline.apply(state, VOICE_5, at="QOS")
    ((first, second),) = (await pipeline.plan(state)).plan.rounds
    assert isinstance(first, ModuleStep)
    update = client.update_configuration_module
    changed: list[bool] = []

    def rename_voice(row: dict[str, Any]) -> None:
        global_rules(row["data"], "rules")[0]["name"] = "z"

    async def after_another_writer(request: Any, **kwargs: Any) -> Any:
        if not changed:
            changed.append(True)
            client.store.other_writer(MODULE_IDS["profile", "QOS"], rename_voice)
        return await update(request, **kwargs)

    client.update_configuration_module = after_another_writer  # pyright: ignore[reportAttributeAccessIssue] (another writer between the guard and the first write)
    client.store.requests.clear()
    result = await pipeline.save(state)
    assert result.failed is not None
    assert result.failed[0] == first
    assert first.module == "QOS"
    assert isinstance(result.failed[1], ConfigConflictError)
    assert (result.sent, result.not_sent) == ((), (second,))
    assert writes(client) == [(UPDATE, MODULE_IDS["profile", "QOS"])]
    stored = global_rules(stored_data(client, "profile", "QOS"), "rules")
    assert (stored[0]["name"], stored[0]["match"]["dscp"]) == ("z", -1)
    assert action_b(stored_data(client, "profile", "firewall")) == "allow"


async def test_a_state_saved_twice_writes_once() -> None:
    client = world()
    pipeline = ConfigPipeline(client)
    state = await pipeline.apply(
        await pipeline.load_profile(CONFIG), DENY_B, at="firewall"
    )
    assert (await pipeline.save(state)).ok
    with pytest.raises(PlanChanged) as caught:
        _ = await pipeline.save(state)
    assert caught.value.fresh is not None
    assert caught.value.fresh.plan.rounds == ()
    assert writes(client) == [(UPDATE, MODULE_IDS["profile", "firewall"])]


async def test_two_saves_of_one_state_at_once_write_the_module_once() -> None:
    client = world()
    pipeline = ConfigPipeline(client)
    state = await pipeline.apply(
        await pipeline.load_profile(CONFIG), DENY_B, at="firewall"
    )
    results = await asyncio.gather(
        pipeline.save(state), pipeline.save(state), return_exceptions=True
    )
    assert any(not isinstance(r, BaseException) and r.ok for r in results)
    assert writes(client) == [(UPDATE, MODULE_IDS["profile", "firewall"])]


async def test_a_module_the_edge_lacks_is_inserted_and_then_updated() -> None:
    client = world()
    del client.store.rows[EDGE_FW_ID]
    pipeline = ConfigPipeline(client)
    state = await pipeline.apply(await pipeline.load(EDGE_ID), DENY_B, at="firewall")
    client.store.requests.clear()
    result = await pipeline.save(state)
    assert result.ok
    ((method, params),) = [
        (m, p) for m, p in client.store.requests if m in {UPDATE, INSERT}
    ]
    assert method == INSERT
    assert params["configurationId"] == EDGE_CONFIG
    assert params["name"] == "firewall"
    rules = global_rules(params["data"], "outbound")
    assert [(r["name"], r["action"]["allow_or_deny"]) for r in rules] == [("b", "deny")]
    allow_b = in_global("outbound", {"b": {"action": {"allow_or_deny": "allow"}}})
    later = await pipeline.apply(await pipeline.load(EDGE_ID), allow_b, at="firewall")
    client.store.requests.clear()
    assert (await pipeline.save(later)).ok
    assert [m for m, _ in writes(client)] == [UPDATE]


@pytest.mark.parametrize("icmp_enabled", [True, False])
async def test_an_edge_firewall_inserted_again_holds_its_services_and_then_plans_nothing(  # noqa: E501 (a long test name)
    icmp_enabled: bool,  # noqa: FBT001 (a parameter)
) -> None:
    client = world(issue_rule_ids=True)
    profile = client.store.rows[MODULE_IDS["profile", "firewall"]]["data"]
    profile["services"] = firewall_services("profile", ssh=False)
    profile["services"]["icmp"]["enabled"] = icmp_enabled
    client.store.rows[EDGE_FW_ID]["data"]["services"] = firewall_services(
        "edge", ssh=True
    )
    pipeline = ConfigPipeline(client)
    unit = (await pipeline.load(EDGE_ID)).units["firewall"]
    root = schema_of(MODULE_ROOTS["firewall"])
    exported = named(root, unit.raw, Scope("edge", "firewall"))
    del client.store.rows[EDGE_FW_ID]
    state = await pipeline.apply(await pipeline.load(EDGE_ID), exported, at="firewall")
    client.store.requests.clear()
    result = await pipeline.save(state)
    assert result.ok
    assert (result.lost, result.server_changes) == ({}, {})
    assert [m for m, _ in client.store.requests if m in {UPDATE, INSERT}] == [INSERT]
    (row,) = [
        r
        for r in client.store.rows.values()
        if (r["configurationId"], r["name"]) == (EDGE_CONFIG, "firewall")
    ]
    stored = row["data"]["services"]
    assert {k: v for k, v in stored["icmp"].items() if k != "ruleLogicalId"} == {
        "enabled": icmp_enabled,
        "allowSelectedIp": [],
    }
    assert stored["icmp"]["ruleLogicalId"] not in {"edge-icmp", "profile-icmp"}
    assert stored["ssh"]["enabled"] is True
    assert stored["ssh"]["ruleLogicalId"] not in {"edge-ssh", "profile-ssh"}
    again = await pipeline.apply(await pipeline.load(EDGE_ID), exported, at="firewall")
    assert (await pipeline.plan(again)).plan.rounds == ()


async def test_an_insert_whose_answer_was_lost_is_found_by_the_next_save() -> None:
    client = world()
    del client.store.rows[EDGE_FW_ID]
    pipeline = ConfigPipeline(client)
    state = await pipeline.apply(await pipeline.load(EDGE_ID), DENY_B, at="firewall")
    client.store.lose_answers = {1}
    result = await pipeline.save(state)
    assert result.failed is not None
    assert isinstance(result.failed[1], httpx.TimeoutException)
    client.store.requests.clear()
    again = await pipeline.apply(await pipeline.load(EDGE_ID), DENY_B, at="firewall")
    assert (await pipeline.plan(again)).plan.rounds == ()
    assert (await pipeline.save(again)).ok
    assert writes(client) == []


async def test_a_rule_added_gets_the_vcos_id_and_is_sent_without_one() -> None:
    client = world(issue_rule_ids=True)
    pipeline = ConfigPipeline(client)
    rule = qos_rule("video", "e")
    del rule["ruleLogicalId"], rule["name"]
    added = in_global("rules", {"video": {**rule, "_position": "last"}})
    state = await pipeline.apply(await pipeline.load_profile(CONFIG), added, at="QOS")
    client.store.requests.clear()
    assert (await pipeline.save(state)).ok
    ((_, update),) = [(m, p) for m, p in client.store.requests if m == UPDATE]
    sent = global_rules(update["_update"]["data"], "rules")
    assert [r["name"] for r in sent] == ["voice", "web", "video"]
    assert "ruleLogicalId" not in sent[2]
    stored = global_rules(stored_data(client, "profile", "QOS"), "rules")
    assert stored[2]["ruleLogicalId"]
    assert stored[0]["ruleLogicalId"] == sent[0]["ruleLogicalId"]


async def test_a_value_given_back_equal_to_what_is_stored_plans_nothing() -> None:
    client = world()
    pipeline = ConfigPipeline(client)
    same = in_global("outbound", {"b": {"action": {"allow_or_deny": "allow"}}})
    state = await pipeline.apply(
        await pipeline.load_profile(CONFIG), same, at="firewall"
    )
    client.store.requests.clear()
    result = await pipeline.save(state)
    assert result.ok
    assert result.sent == ()
    assert writes(client) == []


@pytest.mark.parametrize("change", ["add", "move"])
async def test_a_lost_rule_placement_makes_the_save_fail(change: str) -> None:
    client = world()
    pipeline = ConfigPipeline(client)
    if change == "add":
        edit = {
            "c": {
                "action": {"allow_or_deny": "deny"},
                "match": {},
                "_position": {"after": "a"},
            }
        }
        order = ["a", "c", "b"]
    else:
        edit = {
            "b": {"_position": "first", "match": {"dscp": 5}},
            "a": {"action": {"allow_or_deny": "deny"}},
        }
        order = ["b", "a"]

    def lose_placement(row: dict[str, Any], _old: object) -> None:
        rules = global_rules(row["data"], "outbound")
        assert [rule["name"] for rule in rules] == order
        if change == "add":
            rules.append(rules.pop(1))
        else:
            del rules[0]

    state = await pipeline.apply(
        await pipeline.load_profile(CONFIG),
        in_global("outbound", edit),
        at="firewall",
    )
    client.store.on_store.append(lose_placement)
    result = await pipeline.save(state)
    assert not result.ok
    assert result.failed is None
    assert len(result.lost["firewall"]) == (1 if change == "add" else 2)
    client.store.on_store.clear()
    retry = await pipeline.apply(
        await pipeline.load_profile(CONFIG), result.redo["firewall"], at="firewall"
    )
    assert (await pipeline.save(retry)).ok
    rules = global_rules(stored_data(client, "profile", "firewall"), "outbound")
    assert [rule["name"] for rule in rules] == order
    if change == "move":
        assert rules[0]["match"]["dscp"] == 5
        assert rules[1]["action"]["allow_or_deny"] == "deny"


async def test_an_unchanged_update_answer_still_reports_a_conflict() -> None:
    client = world()
    pipeline = ConfigPipeline(client)
    state = await pipeline.apply(
        await pipeline.load_profile(CONFIG), DENY_B, at="firewall"
    )
    client.store.on_store.append(drop_deny)
    result = await pipeline.save(state)
    assert not result.ok
    assert result.failed is not None
    assert isinstance(result.failed[1], ConfigConflictError)
    assert result.redo == {}


@pytest.mark.parametrize("concurrent_change", ["delete", "rename"])
async def test_a_missing_move_in_a_stale_answer_is_a_conflict(
    concurrent_change: str,
) -> None:
    client = world()
    pipeline = ConfigPipeline(client)
    state = await pipeline.apply(
        await pipeline.load_profile(CONFIG),
        in_global("outbound", {"b": {"_position": "first"}}),
        at="firewall",
    )
    update = client.update_configuration_module

    def change_b(row: dict[str, Any]) -> None:
        rules = global_rules(row["data"], "outbound")
        if concurrent_change == "delete":
            del rules[1]
        else:
            rules[1]["name"] = "renamed"

    async def after_another_writer(request: Any, **kwargs: Any) -> Any:
        client.store.other_writer(MODULE_IDS["profile", "firewall"], change_b)
        return await update(request, **kwargs)

    client.update_configuration_module = after_another_writer  # pyright: ignore[reportAttributeAccessIssue] (another writer just before the update)
    result = await pipeline.save(state)
    assert not result.ok
    assert result.failed is not None
    assert isinstance(result.failed[1], ConfigConflictError)
    assert result.redo == {}
    rules = global_rules(stored_data(client, "profile", "firewall"), "outbound")
    assert [rule["name"] for rule in rules] == (
        ["a"] if concurrent_change == "delete" else ["a", "renamed"]
    )


@pytest.mark.parametrize("reply", ["missing_list", "different_order"])
async def test_a_direct_answer_with_no_evidence_of_the_move_is_a_conflict(
    reply: str,
) -> None:
    client = world()
    profile = client.store.rows[MODULE_IDS["profile", "firewall"]]["data"]
    global_rules(profile, "outbound").append(firewall_rule("c", "e"))
    pipeline = ConfigPipeline(client)
    state = await pipeline.apply(
        await pipeline.load_profile(CONFIG),
        in_global("outbound", {"b": {"_position": "first"}}),
        at="firewall",
    )

    def lose_move(row: dict[str, Any], _old: object) -> None:
        rules = global_rules(row["data"], "outbound")
        assert [rule["name"] for rule in rules] == ["b", "a", "c"]
        if reply == "missing_list":
            del row["data"]["segments"][0]["outbound"]
        else:
            rules.append(rules.pop(0))

    client.store.on_store.append(lose_move)
    result = await pipeline.save(state)
    assert not result.ok
    assert result.failed is not None
    assert isinstance(result.failed[1], ConfigConflictError)
    assert result.redo == {}
