from typing import Any, cast

import pytest
from engine_save_support import (
    firewall_global,
    global_rules,
    in_global,
    qos_global,
    qos_rule,
)
from hub_helpers import HUB_A, backhaul_entry, backhaul_rule
from pyvelo.engine.contracts import MODULES, RowPlan, plan_row, ref_row_patterns
from pyvelo.engine.diff import Add, Set
from pyvelo.engine.json import Json, copy_json, same_json
from pyvelo.engine.owned import AnyItem
from pyvelo.engine.paths import FieldStep
from pyvelo.engine.places import Layer, Scope
from pyvelo.engine.records import Context, DocumentError

ROUTE = "edge2EdgeRouteAction"
SERVICE = "a6a6a6a6-a6a6-4a6a-8a6a-a6a6a6a6a6a6"
FIREWALL: Json = {"segments": [firewall_global()]}
QOS: Json = {
    "segments": [qos_global(backhaul_rule("hubbed", backhaul_entry(HUB_A, SERVICE)))]
}
RAW = {"firewall": FIREWALL, "QOS": QOS}


def ctx(module: str, layer: Layer = "profile") -> Context:
    return Context(scope=Scope(layer, module))


def plain_rule() -> dict[str, Any]:
    rule = qos_rule("plain", "e")
    del rule["ruleLogicalId"], rule["name"]
    return rule


def hub_rule() -> dict[str, Any]:
    rule = plain_rule()
    rule["action"][ROUTE]["routeCfg"] = {
        "type": "edge",
        "backhaulEdges": {HUB_A.logical_id: backhaul_entry(HUB_A, SERVICE)},
    }
    return rule


def route(edges: dict[str, Any]) -> dict[str, Any]:
    return {"action": {ROUTE: {"routeCfg": {"backhaulEdges": edges}}}}


def test_a_firewall_document_gives_its_reading_edits_and_payload() -> None:
    document = in_global(
        "outbound", {"c": {"action": {"allow_or_deny": "deny"}, "match": {}}}
    )
    plan = plan_row("firewall", FIREWALL, document, ctx("firewall"))
    assert isinstance(plan, RowPlan)
    assert plan.changed
    assert [type(edit) for edit in plan.edits] == [Add]
    rules = global_rules(cast("dict[str, Any]", plan.payload), "outbound")
    assert [r["name"] for r in rules] == ["a", "b", "c"]
    assert plan.reading.value == plan.payload


def test_a_document_the_module_already_holds_changes_nothing() -> None:
    document = in_global("outbound", {"b": {"action": {"allow_or_deny": "allow"}}})
    plan = plan_row("firewall", FIREWALL, document, ctx("firewall"))
    assert not plan.changed
    assert plan.edits == ()
    assert same_json(plan.payload, FIREWALL)


def test_a_rename_is_a_set_of_the_name() -> None:
    document = in_global("outbound", {"a": {"name": "z"}})
    plan = plan_row("firewall", FIREWALL, document, ctx("firewall"))
    assert [type(edit) for edit in plan.edits] == [Set]


@pytest.mark.parametrize("module", MODULES)
def test_the_stored_data_is_not_changed(module: str) -> None:
    before = copy_json(RAW[module])
    key = "outbound" if module == "firewall" else "rules"
    _ = plan_row(
        module, RAW[module], in_global(key, {"a": {"_op": "delete"}}), ctx(module)
    )
    assert same_json(RAW[module], before)


def test_a_module_with_no_contract_is_refused() -> None:
    with pytest.raises(ValueError, match="deviceSettings"):
        _ = plan_row("deviceSettings", {}, {}, ctx("deviceSettings"))


REFUSED: dict[str, dict[str, Any]] = {
    "an_entry_deleted": {"hubbed": route({HUB_A.name: {"_op": "delete"}})},
    "an_entry_changed": {"hubbed": route({HUB_A.name: {"edgeId": 99}})},
    "a_rule_with_entries_deleted": {"hubbed": {"_op": "delete"}},
    "a_rule_with_entries_added": {"more": hub_rule()},
}

ALLOWED: dict[str, dict[str, Any]] = {
    "another_field_of_the_rule": {"hubbed": {"match": {"dscp": 7}}},
    "a_rule_without_entries_added": {"plain": plain_rule()},
    "a_rule_without_entries_deleted": {"web": {"_op": "delete"}},
}


@pytest.mark.parametrize("case", list(REFUSED))
@pytest.mark.parametrize("layer", ["edge", "profile"])
def test_an_edit_of_a_backhaul_list_is_refused_as_an_unowned_ref_row(
    case: str, layer: Layer
) -> None:
    document = in_global("rules", REFUSED[case])
    with pytest.raises(DocumentError) as raised:
        _ = plan_row("QOS", QOS, document, ctx("QOS", layer))
    assert raised.value.rule == "ref_row_unowned"


@pytest.mark.parametrize("case", list(ALLOWED))
def test_an_edit_that_leaves_every_backhaul_list_alone_is_planned(case: str) -> None:
    plan = plan_row("QOS", QOS, in_global("rules", ALLOWED[case]), ctx("QOS"))
    assert plan.changed


def test_the_refusal_names_the_edit_it_is_about() -> None:
    document = in_global("rules", REFUSED["an_entry_deleted"])
    with pytest.raises(DocumentError) as raised:
        _ = plan_row("QOS", QOS, document, ctx("QOS"))
    assert raised.value.path.steps[-2] == FieldStep("backhaulEdges")


DEFAULT = "Default-Internet-UDP"

DEFAULTS_REFUSED: dict[str, dict[str, Any]] = {
    "an_entry_added": {
        DEFAULT: route({HUB_A.logical_id: backhaul_entry(HUB_A, SERVICE)})
    },
    "the_whole_route_config_set": {
        DEFAULT: {
            "action": {
                ROUTE: {
                    "routeCfg": {
                        "type": "edge",
                        "backhaulEdges": {
                            HUB_A.logical_id: backhaul_entry(HUB_A, SERVICE)
                        },
                    }
                }
            }
        }
    },
}


@pytest.mark.parametrize("case", list(DEFAULTS_REFUSED))
def test_an_edit_of_a_default_rules_backhaul_list_is_refused(case: str) -> None:
    document = in_global("defaults", DEFAULTS_REFUSED[case])
    with pytest.raises(DocumentError) as raised:
        _ = plan_row("QOS", QOS, document, ctx("QOS"))
    assert raised.value.rule == "ref_row_unowned"


def test_an_edit_of_a_default_rule_beside_the_backhaul_list_is_planned() -> None:
    document = in_global("defaults", {DEFAULT: {"action": {ROUTE: {"vlanId": 5}}}})
    assert plan_row("QOS", QOS, document, ctx("QOS")).changed


def test_the_refused_lists_are_found_from_the_models() -> None:
    found = {
        "/".join(
            "*" if isinstance(step, AnyItem) else cast("FieldStep", step).wire
            for step in pattern.steps
        )
        for pattern in ref_row_patterns("QOS")
    }
    assert {
        f"segments/*/{list_}/*/action/{action}/routeCfg/backhaulEdges"
        for list_ in ("rules", "defaults")
        for action in (
            "edge2EdgeRouteAction",
            "edge2DataCenterRouteAction",
            "edge2CloudRouteAction",
        )
    } == found
    assert ref_row_patterns("firewall") == ()
