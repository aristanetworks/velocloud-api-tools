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
from pyvelo.engine.contracts import MODULES, RowPlan, RowRead, plan_row
from pyvelo.engine.derive import RowKey, RowsPlanned, client_refs
from pyvelo.engine.diff import Add, Set
from pyvelo.engine.json import Json, copy_json, same_json
from pyvelo.engine.paths import Path
from pyvelo.engine.places import Layer, Scope
from pyvelo.engine.records import Context, DocumentError, Note
from pyvelo.engine.schema import MODULE_ROOTS, schema_of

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


def outcome(document: Json, before: Json | None, read: RowRead | None = None) -> object:
    try:
        plan = plan_row(
            "firewall", FIREWALL, document, ctx("firewall"), before=before, read=read
        )
    except DocumentError as error:
        return error.rule
    return plan.payload, plan.edits


@pytest.mark.parametrize("stale", ["raw", "document", "before"])
def test_a_read_made_against_other_inputs_is_read_again(stale: str) -> None:
    deny = in_global(
        "outbound", {"c": {"action": {"allow_or_deny": "deny"}, "match": {}}}
    )
    allow = in_global(
        "outbound", {"c": {"action": {"allow_or_deny": "allow"}, "match": {}}}
    )
    other: Json = {"segments": []}
    raw, document = FIREWALL, deny
    if stale == "raw":
        raw = other
    elif stale == "document":
        document = allow
    read = plan_row("firewall", raw, document, ctx("firewall")).read
    wanted = other if stale == "before" else None

    assert outcome(deny, wanted, read) == outcome(deny, wanted)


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
    with pytest.raises(ValueError, match="analytics"):
        _ = plan_row("analytics", {}, {}, ctx("analytics"))


OTHER_SERVICE = "b7b7b7b7-b7b7-4b7b-8b7b-b7b7b7b7b7b7"
HUB_KEY = RowKey("deviceSettings:backHaulEdge", SERVICE, 0)
OTHER_KEY = RowKey("deviceSettings:backHaulEdge", OTHER_SERVICE, 0)
HUB_ROW: Json = {"ref": HUB_KEY.ref, "logicalId": SERVICE, "segmentObjectId": 501}
REFS: Json = {HUB_KEY.ref: [HUB_ROW]}


def key_of(name: str, row: Json) -> RowKey | None:
    assert isinstance(row, dict)
    return RowKey(name, str(row["logicalId"]), 0)


def rows(document: Json, layer: Layer = "profile") -> RowsPlanned:
    plan = plan_row("QOS", QOS, document, ctx("QOS", layer), refs=REFS, key_of=key_of)
    return plan.rows


CHANGES: dict[str, tuple[dict[str, Any], set[RowKey], set[RowKey]]] = {
    "an_entry_deleted": (
        {"hubbed": route({HUB_A.name: {"_op": "delete"}})},
        set(),
        {HUB_KEY},
    ),
    "a_rule_with_entries_deleted": ({"hubbed": {"_op": "delete"}}, set(), {HUB_KEY}),
    "an_entry_changed_to_another_service": (
        {
            "hubbed": route(
                {HUB_A.name: {"logicalId": OTHER_SERVICE}},
            )
        },
        {OTHER_KEY},
        {HUB_KEY},
    ),
    "a_rule_with_entries_added": ({"more": hub_rule()}, set(), set()),
    "an_entry_of_another_field": (
        {"hubbed": route({HUB_A.name: {"edgeId": 99}})},
        set(),
        set(),
    ),
    "another_field_of_the_rule": ({"hubbed": {"match": {"dscp": 7}}}, set(), set()),
    "a_rule_without_entries_added": ({"plain": plain_rule()}, set(), set()),
    "a_rule_without_entries_deleted": ({"web": {"_op": "delete"}}, set(), set()),
}


@pytest.mark.parametrize("case", list(CHANGES))
@pytest.mark.parametrize("layer", ["edge", "profile"])
def test_an_edit_plans_the_rows_the_data_difference_gives(
    case: str, layer: Layer
) -> None:
    document, added, removed = CHANGES[case]
    planned = rows(in_global("rules", document), layer)
    assert (set(planned.added), set(planned.removed)) == (added, removed)


@pytest.mark.parametrize("case", list(CHANGES))
def test_an_edit_that_touches_a_backhaul_list_is_planned(case: str) -> None:
    document = in_global("rules", CHANGES[case][0])
    assert plan_row("QOS", QOS, document, ctx("QOS"), refs=REFS, key_of=key_of).changed


DEFAULT = "Default-Internet-UDP"


def test_an_entry_added_to_a_default_rule_is_an_added_key() -> None:
    entry = backhaul_entry(HUB_A, OTHER_SERVICE)
    planned = rows(in_global("defaults", {DEFAULT: route({HUB_A.logical_id: entry})}))
    assert (planned.added, planned.removed) == (frozenset({OTHER_KEY}), frozenset())


def test_the_route_config_of_a_default_rule_set_whole_adds_its_keys() -> None:
    config = {
        "type": "edge",
        "backhaulEdges": {
            HUB_A.logical_id: backhaul_entry(HUB_A, OTHER_SERVICE),
        },
    }
    document = in_global(
        "defaults", {DEFAULT: {"action": {ROUTE: {"routeCfg": config}}}}
    )
    assert rows(document).added == frozenset({OTHER_KEY})


def test_an_edit_of_a_default_rule_beside_the_backhaul_list_is_planned() -> None:
    document = in_global("defaults", {DEFAULT: {"action": {ROUTE: {"vlanId": 5}}}})
    plan = plan_row("QOS", QOS, document, ctx("QOS"))
    assert plan.changed
    assert plan.rows.added == plan.rows.removed == frozenset()


def test_a_plan_with_no_rows_read_plans_the_rows_against_an_empty_set() -> None:
    plan = plan_row(
        "QOS", QOS, in_global("rules", {"web": {"match": {"dscp": 7}}}), ctx("QOS")
    )
    assert plan.rows.findings == (
        Note(Path(()), "ref_row_disagrees", (HUB_KEY.ref, SERVICE)),
    )


def test_a_firewall_module_has_no_client_refs() -> None:
    assert client_refs(schema_of(MODULE_ROOTS["firewall"])) == frozenset()
