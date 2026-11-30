import ast
import itertools

import pytest
from hypothesis import event, given, reject
from hypothesis import strategies as st
from pyvelo.engine import choices
from pyvelo.engine.diff import Edit, diff
from pyvelo.engine.document import (
    Context,
    DocumentError,
    compose,
    conflicts,
    document,
    named,
    nest,
    plan_edits,
    read_document,
    target,
)
from pyvelo.engine.grammar import parse, unparse
from pyvelo.engine.json import ABSENT, Absent, Json, copy_json, is_dict, same_json
from pyvelo.engine.paths import FieldStep
from pyvelo.engine.places import Scope
from pyvelo.engine.templates import held_at

from .document_support import (
    EDGE_QOS,
    PROFILE_QOS,
    QOS,
    QOS_RULE,
    RULES,
    over,
    qos,
    qos_rule_place,
    rules_of,
)
from .rows import leaf_steps, with_value
from .rows import without as without_steps
from .strategies import (
    PROPERTY_SETTINGS,
    choice_cases,
    choice_documents,
    documents,
    strip_secrets,
)
from .test_owners import engine_sources
from .test_templates import added_qos, at, template_of

ROUTES = ("edge2EdgeRouteAction", "edge2DataCenterRouteAction", "edge2CloudRouteAction")
SCOPES = [PROFILE_QOS, EDGE_QOS]
MULTIPATH: dict[str, Json] = {"network_service": "multipath"}
DIRECT: dict[str, Json] = {"network_service": "direct"}


def policies(rule: Json) -> tuple[Json | Absent, ...]:
    return tuple(at(rule, f"action.{route}.routePolicy") for route in ROUTES)


def tags(rule: Json) -> tuple[Json | Absent, ...]:
    return tuple(at(rule, f"action.{route}.linkOuterDscpTag") for route in ROUTES)


def layout(
    rule: dict[str, Json], edge: str, center: str, cloud: str
) -> dict[str, Json]:
    held = copy_json(rule)
    for route, policy in zip(ROUTES, (edge, center, cloud), strict=True):
        found = at(held, f"action.{route}")
        assert is_dict(found)
        found["routePolicy"] = policy
    return held


def stored(scope: Scope, **choice: Json) -> dict[str, Json]:
    added = added_qos(scope, {"match": {"appid": 5}, **choice})
    added["name"] = "Web"
    return added


def read_rule(
    scope: Scope, held: dict[str, Json] | None, body: dict[str, Json]
) -> dict[str, Json]:
    operation = {} if held is not None else {"_op": "add"}
    document = nest(RULES, {"Web": {**operation, **body}})
    value = read_document(
        QOS, document, qos(*([] if held is None else [held])), ctx=Context(scope)
    ).value
    (found,) = rules_of(value)
    assert is_dict(found)
    return found


def refusal(
    scope: Scope, held: dict[str, Json] | None, body: dict[str, Json]
) -> DocumentError:
    with pytest.raises(DocumentError) as caught:
        _ = read_rule(scope, held, body)
    return caught.value


@pytest.mark.parametrize("scope", SCOPES)
def test_a_new_multipath_rule_is_the_template_with_a_gateway_and_three_tags(
    scope: Scope,
) -> None:
    added = added_qos(scope, MULTIPATH)
    expected = over(
        template_of(qos_rule_place(), scope),
        {
            "name": "Voice",
            "action": {route: {"linkOuterDscpTag": "CS0"} for route in ROUTES},
        },
    )
    assert added == expected
    assert policies(added) == ("auto", "auto", "gateway")
    assert at(added, "action.routeType") == "edge2Any"


@pytest.mark.parametrize("scope", SCOPES)
def test_a_new_direct_rule_gets_no_tag(scope: Scope) -> None:
    added = added_qos(scope, DIRECT)
    assert policies(added) == ("auto", "auto", "direct")
    assert tags(added) == (None, None, None)


@pytest.mark.parametrize("scope", SCOPES)
def test_switching_a_rule_from_direct_to_multipath_sets_and_clears_completely(
    scope: Scope,
) -> None:
    held = stored(scope, **DIRECT)
    cloud = at(held, "action.edge2CloudRouteAction")
    assert is_dict(cloud)
    cloud["routeCfg"] = {"type": "edge", "backhaulEdgesAutoSelection": False}
    after = read_rule(scope, held, MULTIPATH)
    assert at(after, "action.edge2CloudRouteAction.routeCfg") == {}
    assert policies(after) == ("auto", "auto", "gateway")
    assert tags(after) == ("CS0", "CS0", "CS0")


@pytest.mark.parametrize("scope", SCOPES)
def test_direct_clears_the_outer_tags(scope: Scope) -> None:
    held = with_tags(stored(scope, **MULTIPATH), "CS1")
    after = read_rule(scope, held, DIRECT)
    assert tags(after) == (None, None, None)
    assert policies(after) == ("auto", "auto", "direct")


@pytest.mark.parametrize("scope", SCOPES)
def test_direct_beside_an_outer_tag_is_refused(scope: Scope) -> None:
    body: dict[str, Json] = {
        **DIRECT,
        "action": {"edge2EdgeRouteAction": {"linkOuterDscpTag": "CS1"}},
    }
    error = refusal(scope, None, body)
    assert error.rule == "choice_and_field"
    assert error.data == {
        "choice": "network_service",
        "field": "action.edge2EdgeRouteAction.linkOuterDscpTag",
    }


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize("held", [None, "multipath"])
def test_an_inner_tag_beside_direct_is_written(scope: Scope, held: str | None) -> None:
    body: dict[str, Json] = {
        **DIRECT,
        "action": {"edge2CloudRouteAction": {"linkInnerDscpTag": "CS5"}},
    }
    rule = None if held is None else with_tags(stored(scope, **MULTIPATH), "CS1")
    after = read_rule(scope, rule, body)
    assert at(after, "action.edge2CloudRouteAction.linkInnerDscpTag") == "CS5"
    assert policies(after) == ("auto", "auto", "direct")
    assert tags(after) == (None, None, None)


@pytest.mark.parametrize("scope", SCOPES)
def test_a_stated_tag_wins_over_the_fill(scope: Scope) -> None:
    body: dict[str, Json] = {
        **MULTIPATH,
        "action": {"edge2CloudRouteAction": {"linkOuterDscpTag": "CS1"}},
    }
    added = added_qos(scope, body)
    assert tags(added) == ("CS0", "CS0", "CS1")


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize("null", [None, {"_pin": None}])
def test_a_stated_null_tag_beside_multipath_wins_over_the_fill(
    scope: Scope, null: Json
) -> None:
    body: dict[str, Json] = {
        **MULTIPATH,
        "action": {"edge2CloudRouteAction": {"linkOuterDscpTag": null}},
    }
    assert tags(added_qos(scope, body)) == ("CS0", "CS0", None)


@pytest.mark.parametrize("null", [None, {"_pin": None}])
def test_a_later_multipath_drops_an_earlier_null_tag(null: Json) -> None:
    first = web({"action": {"edge2EdgeRouteAction": {"linkOuterDscpTag": null}}})
    assert compose(QOS, first, web(MULTIPATH)) == web(MULTIPATH)
    kept = web({"action": {"edge2EdgeRouteAction": {"linkOuterDscpTag": "CS1"}}})
    assert compose(QOS, kept, web(MULTIPATH)) == web(
        {**MULTIPATH, "action": {"edge2EdgeRouteAction": {"linkOuterDscpTag": "CS1"}}}
    )


@pytest.mark.parametrize("scope", SCOPES)
def test_priority_sets_both_schedulers(scope: Scope) -> None:
    added = added_qos(scope, {"priority": "high"})
    assert at(added, "action.QoS.txScheduler.priority") == "high"
    assert at(added, "action.QoS.rxScheduler.priority") == "high"


@pytest.mark.parametrize("scope", SCOPES)
def test_service_class_sets_the_type(scope: Scope) -> None:
    added = added_qos(scope, {"service_class": "realtime"})
    assert at(added, "action.QoS.type") == "realtime"


@pytest.mark.parametrize("scope", SCOPES)
def test_a_choice_beside_a_field_it_sets_is_refused(scope: Scope) -> None:
    body: dict[str, Json] = {
        **DIRECT,
        "action": {"edge2CloudRouteAction": {"routePolicy": "gateway"}},
    }
    error = refusal(scope, None, body)
    assert error.rule == "choice_and_field"
    assert error.data == {
        "choice": "network_service",
        "field": "action.edge2CloudRouteAction.routePolicy",
    }
    assert error.path.steps[-1].wire == "network_service"  # pyright: ignore[reportAttributeAccessIssue]


@pytest.mark.parametrize("scope", SCOPES)
def test_a_choice_beside_a_field_it_sets_is_refused_by_either_spelling(
    scope: Scope,
) -> None:
    body: dict[str, Json] = {
        "priority": "high",
        "action": {"QoS": {"tx_scheduler": {"priority": "low"}}},
    }
    assert refusal(scope, None, body).rule == "choice_and_field"


@pytest.mark.parametrize("scope", SCOPES)
def test_backhaul_is_refused_as_unsupported(scope: Scope) -> None:
    error = refusal(scope, None, {"network_service": "backhaul"})
    assert error.rule == "choice_unsupported"
    assert error.data == {"choice": "network_service", "value": "backhaul"}


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize("held_layout", ["direct", "multipath"])
@pytest.mark.parametrize("edge_center", [("auto", "auto"), ("gateway", "gateway")])
def test_a_choice_the_stored_rule_holds_plans_nothing(
    scope: Scope, held_layout: str, edge_center: tuple[str, str]
) -> None:
    cloud = "direct" if held_layout == "direct" else "gateway"
    held = layout(stored(scope), *edge_center, cloud)
    if held_layout == "multipath":
        held = with_tags(held, "CS1")
    value = read_document(
        QOS,
        nest(RULES, {"Web": {"network_service": held_layout}}),
        qos(held),
        ctx=Context(scope),
    ).value
    assert same_json(rules_of(value)[0], held)
    assert diff(QOS, qos(held), value, scope) == ()


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize(
    ("value", "layout_of"),
    [
        ("direct", ("direct", "auto", "direct")),
        ("multipath", ("gateway", "auto", "gateway")),
    ],
)
def test_a_choice_the_stored_rule_holds_in_an_older_layout_plans_nothing(
    scope: Scope, value: str, layout_of: tuple[str, str, str]
) -> None:
    held = layout(stored(scope), *layout_of)
    if value == "multipath":
        held = with_tags(held, "CS3")
    read = read_document(
        QOS,
        nest(RULES, {"Web": {"network_service": value, "priority": "low"}}),
        qos(held),
        ctx=Context(scope),
    ).value
    assert same_json(rules_of(read)[0], held)


@pytest.mark.parametrize("scope", SCOPES)
def test_multipath_on_a_rule_that_holds_a_tag_keeps_it(scope: Scope) -> None:
    held = stored(scope, **DIRECT)
    for route in ROUTES:
        found = at(held, f"action.{route}")
        assert is_dict(found)
        found["linkOuterDscpTag"] = "CS1"
    after = read_rule(scope, held, MULTIPATH)
    assert tags(after) == ("CS1", "CS1", "CS1")
    assert policies(after) == ("auto", "auto", "gateway")


@pytest.mark.parametrize("scope", SCOPES)
def test_multipath_on_a_rule_with_no_tag_fills_cs0(scope: Scope) -> None:
    after = read_rule(scope, stored(scope, **DIRECT), MULTIPATH)
    assert tags(after) == ("CS0", "CS0", "CS0")


@pytest.mark.parametrize("scope", SCOPES)
def test_conditional_backhaul_sets_both_flags(scope: Scope) -> None:
    on = added_qos(scope, {**MULTIPATH, "conditional_backhaul": True})
    off = added_qos(scope, {**DIRECT, "conditional_backhaul": False})
    assert at(on, "action.allowConditionalBh") is True
    assert at(on, "action.userDisableConditionalBh") is False
    assert at(off, "action.allowConditionalBh") is False
    assert at(off, "action.userDisableConditionalBh") is True


@pytest.mark.parametrize("scope", SCOPES)
def test_conditional_backhaul_alone_works_on_a_stored_rule_that_holds_a_row(
    scope: Scope,
) -> None:
    after = read_rule(scope, stored(scope, **MULTIPATH), {"conditional_backhaul": True})
    assert at(after, "action.allowConditionalBh") is True
    assert policies(after) == ("auto", "auto", "gateway")


@pytest.mark.parametrize("scope", SCOPES)
def test_conditional_backhaul_with_no_direct_or_multipath_rule_is_refused(
    scope: Scope,
) -> None:
    error = refusal(scope, None, {"conditional_backhaul": True})
    assert (error.rule, error.data["choice"]) == (
        "choice_unsupported",
        "conditional_backhaul",
    )
    held = layout(stored(scope), "auto", "auto", "backhaul")
    assert (
        refusal(scope, held, {"conditional_backhaul": False}).rule
        == "choice_unsupported"
    )


@pytest.mark.parametrize("scope", SCOPES)
def test_a_choice_on_a_rule_to_a_non_sd_wan_destination_is_refused(
    scope: Scope,
) -> None:
    body: dict[str, Json] = {"match": {"dip": "dc:5"}, **DIRECT}
    assert refusal(scope, None, body).rule == "choice_unsupported"
    held = stored(scope)
    match = at(held, "match")
    assert is_dict(match)
    match["dip"] = "dc:5"
    assert refusal(scope, held, {"priority": "high"}).rule == "choice_unsupported"


@pytest.mark.parametrize("scope", SCOPES)
def test_a_cap_stated_beside_priority_is_accepted(scope: Scope) -> None:
    body: dict[str, Json] = {
        "priority": "high",
        "action": {"QoS": {"txScheduler": {"bandwidthCapPct": 50}}},
    }
    added = added_qos(scope, body)
    assert at(added, "action.QoS.txScheduler.bandwidthCapPct") == 50
    assert at(added, "action.QoS.txScheduler.priority") == "high"
    assert at(added, "action.QoS.rxScheduler.priority") == "high"


def test_an_edge_rule_never_gets_the_action_level_route_policy() -> None:
    body: dict[str, Json] = {**MULTIPATH, "priority": "high", "service_class": "bulk"}
    added = added_qos(EDGE_QOS, body)
    assert at(added, "action.routePolicy") is ABSENT
    switched = read_rule(EDGE_QOS, stored(EDGE_QOS, **DIRECT), MULTIPATH)
    assert at(switched, "action.routePolicy") is ABSENT


@pytest.mark.parametrize("scope", SCOPES)
def test_both_spellings_read_alike(scope: Scope) -> None:
    snake: dict[str, Json] = {
        **MULTIPATH,
        "service_class": "bulk",
        "conditional_backhaul": True,
    }
    camel: dict[str, Json] = {
        "networkService": "multipath",
        "serviceClass": "bulk",
        "conditionalBackhaul": True,
    }
    assert added_qos(scope, snake) == added_qos(scope, camel)


@pytest.mark.parametrize("scope", SCOPES)
def test_two_spellings_of_one_choice_are_a_duplicate(scope: Scope) -> None:
    body: dict[str, Json] = {"network_service": "direct", "networkService": "direct"}
    assert refusal(scope, None, body).rule == "duplicate"


@pytest.mark.parametrize("value", [None, 3, ["direct"], {}, {"hubs": ["Hub"]}])
def test_a_choice_that_is_not_a_text_is_invalid(value: Json) -> None:
    assert refusal(EDGE_QOS, None, {"network_service": value}).rule == "invalid"


@pytest.mark.parametrize("name", ["priority", "service_class", "conditional_backhaul"])
def test_a_backhaul_mapping_for_another_choice_is_invalid(name: str) -> None:
    body: dict[str, Json] = {**DIRECT, name: {"backhaul": {"hubs": []}}}
    assert refusal(EDGE_QOS, None, body).rule == "invalid"


def test_a_choice_given_as_a_mapping_is_unsupported_naming_the_choice_and_value() -> (
    None
):
    error = refusal(EDGE_QOS, None, {"network_service": {"backhaul": {"hubs": []}}})
    assert error.rule == "choice_unsupported"
    assert error.data == {"choice": "network_service", "value": "backhaul"}


def test_a_choice_name_is_unknown_where_none_is_declared() -> None:
    inside = refusal(EDGE_QOS, None, {"match": {"network_service": "direct"}})
    assert inside.rule == "unknown_key"
    document = nest(RULES, {"Web": {"network_service": "direct"}})
    with pytest.raises(DocumentError) as caught:
        _ = read_document(QOS, document, qos(), ctx=Context())
    assert caught.value.rule == "unknown_key"


def test_a_choice_prints_as_it_was_stated() -> None:
    document: Json = nest(
        RULES,
        {
            "Web": {
                "_op": "add",
                "networkService": "multipath",
                "conditional_backhaul": False,
            }
        },
    )
    assert unparse(parse(QOS, document, EDGE_QOS)) == document


def test_the_table_is_declared_for_a_rule_in_both_spellings() -> None:
    declared = choices.declared(qos_rule_place(), EDGE_QOS)
    assert declared["network_service"] is declared["networkService"]
    assert set(declared["priority"]) == {"high", "normal", "low"}
    assert choices.declared(qos_rule_place(), Scope()) == {}


def test_only_the_choices_owner_opens_the_table() -> None:
    found = [
        module
        for module, source in engine_sources().items()
        if module != "pyvelo.engine.choices"
        for node in ast.walk(ast.parse(source))
        if isinstance(node, ast.Constant)
        and isinstance(node.value, str)
        and "choices.json" in node.value
    ]
    assert found == []


@PROPERTY_SETTINGS
@given(choice_cases())
def test_k1_a_choice_reads_as_its_row(
    case: tuple[Scope, Json, Json, Json, Json],
) -> None:
    scope, held, document, expanded, cleared = case
    ctx = Context(scope)
    first = attempt(document, held, ctx)
    second = attempt(expanded, cleared, ctx)
    assert (first is None) == (second is None)
    assert first is None or same_json(first, second)


def attempt(document: Json, held: Json, ctx: Context) -> Json | None:
    try:
        return read_document(QOS, document, held, ctx=ctx).value
    except DocumentError:
        return None


def exported_rule(scope: Scope, rule: dict[str, Json]) -> dict[str, Json]:
    (shown,) = rules_of(named(QOS, qos(rule), scope))
    assert is_dict(shown)
    return shown


def shown_at(rule: Json, dotted: str) -> Json | Absent:
    return at(rule, dotted)


CLOUD_TAG = "action.edge_to_cloud_route_action.link_outer_dscp_tag"
EDGE_TAG = "action.edge_to_edge_route_action.link_outer_dscp_tag"
CLOUD_POLICY = "action.edge_to_cloud_route_action.route_policy"


def with_tags(rule: dict[str, Json], tag: Json | Absent) -> dict[str, Json]:
    held = copy_json(rule)
    for route in ROUTES:
        found = at(held, f"action.{route}")
        assert is_dict(found)
        _ = found.pop("linkOuterDscpTag", None)
        if not isinstance(tag, Absent):
            found["linkOuterDscpTag"] = tag
    return held


def with_flags(rule: dict[str, Json], *, allow: bool, disable: bool) -> dict[str, Json]:
    held = copy_json(rule)
    action = at(held, "action")
    assert is_dict(action)
    action["allowConditionalBh"] = allow
    action["userDisableConditionalBh"] = disable
    return held


@pytest.mark.parametrize("scope", SCOPES)
def test_the_export_of_a_multipath_rule_with_cs0_is_the_choice_and_no_tag(
    scope: Scope,
) -> None:
    shown = exported_rule(scope, stored(scope, **MULTIPATH))
    assert shown["network_service"] == "multipath"
    assert shown_at(shown, CLOUD_TAG) is ABSENT
    assert shown_at(shown, EDGE_TAG) is ABSENT
    assert shown_at(shown, CLOUD_POLICY) is ABSENT
    assert "networkService" not in shown


@pytest.mark.parametrize("scope", SCOPES)
def test_the_export_of_a_multipath_rule_with_another_tag_states_the_tag(
    scope: Scope,
) -> None:
    held = with_tags(stored(scope, **MULTIPATH), "CS1")
    shown = exported_rule(scope, held)
    assert shown["network_service"] == "multipath"
    assert shown_at(shown, CLOUD_TAG) == "CS1"
    assert shown_at(shown, EDGE_TAG) == "CS1"


@pytest.mark.parametrize("scope", SCOPES)
def test_the_export_writes_a_tag_only_where_it_differs_from_cs0(scope: Scope) -> None:
    held = stored(scope, **MULTIPATH)
    cloud = at(held, "action.edge2CloudRouteAction")
    assert is_dict(cloud)
    cloud["linkOuterDscpTag"] = "CS3"
    shown = exported_rule(scope, held)
    assert shown_at(shown, CLOUD_TAG) == "CS3"
    assert shown_at(shown, EDGE_TAG) is ABSENT


@pytest.mark.parametrize("scope", SCOPES)
def test_the_export_of_a_direct_rule_with_an_outer_tag_is_its_fields(
    scope: Scope,
) -> None:
    held = with_tags(stored(scope, **DIRECT), "CS0")
    shown = exported_rule(scope, held)
    assert "network_service" not in shown
    assert shown_at(shown, CLOUD_TAG) == "CS0"
    assert shown_at(shown, CLOUD_POLICY) == "direct"


@pytest.mark.parametrize("scope", SCOPES)
def test_the_export_of_a_direct_rule_leaves_out_its_null_tags(scope: Scope) -> None:
    shown = exported_rule(scope, stored(scope, **DIRECT))
    assert shown["network_service"] == "direct"
    assert shown_at(shown, CLOUD_TAG) is ABSENT
    assert shown_at(shown, EDGE_TAG) is ABSENT


@pytest.mark.parametrize("scope", SCOPES)
def test_the_export_of_a_gateway_rule_with_no_outer_tag_is_its_fields(
    scope: Scope,
) -> None:
    held = layout(stored(scope, **DIRECT), "auto", "auto", "gateway")
    shown = exported_rule(scope, held)
    assert "network_service" not in shown
    assert shown_at(shown, CLOUD_POLICY) == "gateway"
    template = exported_rule(scope, stored(scope))
    assert "network_service" not in template


OLDER_MULTIPATH = [("gateway", "gateway", "gateway"), ("gateway", "auto", "gateway")]


def older_untagged(
    scope: Scope, layout_of: tuple[str, str, str], tag: Json | Absent
) -> dict[str, Json]:
    return with_tags(layout(stored(scope), *layout_of), tag)


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize("layout_of", OLDER_MULTIPATH)
@pytest.mark.parametrize("tag", [ABSENT, None])
def test_an_older_multipath_rule_with_no_outer_tag_exports_multipath(
    scope: Scope, layout_of: tuple[str, str, str], tag: Json | Absent
) -> None:
    held = older_untagged(scope, layout_of, tag)
    shown = exported_rule(scope, held)
    assert shown["network_service"] == "multipath"
    assert at(shown, CLOUD_POLICY) is ABSENT
    assert at(shown, EDGE_TAG) == tag
    reading = read_document(
        QOS, named(QOS, qos(held), scope), qos(held), ctx=Context(scope)
    )
    assert plan_edits(QOS, qos(held), reading, scope) == ()


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize("layout_of", OLDER_MULTIPATH)
@pytest.mark.parametrize("tag", [ABSENT, None])
def test_multipath_on_an_older_rule_with_no_outer_tag_is_no_change(
    scope: Scope, layout_of: tuple[str, str, str], tag: Json | Absent
) -> None:
    held = older_untagged(scope, layout_of, tag)
    value = read_document(QOS, web(MULTIPATH), qos(held), ctx=Context(scope)).value
    assert diff(QOS, qos(held), value, scope) == ()


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize("layout_of", OLDER_MULTIPATH)
@pytest.mark.parametrize("tag", [ABSENT, None])
def test_conditional_backhaul_alone_on_an_older_rule_with_no_outer_tag_is_accepted(
    scope: Scope, layout_of: tuple[str, str, str], tag: Json | Absent
) -> None:
    held = older_untagged(scope, layout_of, tag)
    after = read_rule(scope, held, {"conditional_backhaul": False})
    assert at(after, "action.allowConditionalBh") is False
    assert at(after, "action.userDisableConditionalBh") is True
    assert (policies(after), tags(after)) == (policies(held), tags(held))


@pytest.mark.parametrize("scope", SCOPES)
def test_a_rule_with_different_priorities_exports_the_fields(scope: Scope) -> None:
    held = stored(scope, priority="high")
    tx = at(held, "action.QoS.txScheduler")
    assert is_dict(tx)
    tx["priority"] = "low"
    shown = exported_rule(scope, held)
    assert "priority" not in shown
    assert shown_at(shown, "action.qos.tx_scheduler.priority") == "low"
    assert shown_at(shown, "action.qos.rx_scheduler.priority") == "high"


@pytest.mark.parametrize("scope", SCOPES)
def test_priority_and_service_class_export_as_choices(scope: Scope) -> None:
    held = stored(scope, priority="normal", service_class="bulk")
    shown = exported_rule(scope, held)
    assert (shown["priority"], shown["service_class"]) == ("normal", "bulk")
    assert shown_at(shown, "action.qos.type_") is ABSENT
    assert shown_at(shown, "action.qos.tx_scheduler.priority") is ABSENT


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize(
    ("held_layout", "layouts"),
    [
        ("direct", [("auto", "auto"), ("gateway", "gateway")]),
        ("multipath", [("auto", "auto"), ("gateway", "gateway")]),
    ],
)
def test_a_rule_in_an_older_layout_exports_its_choice(
    scope: Scope, held_layout: str, layouts: list[tuple[str, str]]
) -> None:
    cloud = "direct" if held_layout == "direct" else "gateway"
    for edge, center in layouts:
        held = layout(stored(scope, **DIRECT), edge, center, cloud)
        if held_layout == "multipath":
            held = with_tags(held, "CS0")
        shown = exported_rule(scope, held)
        assert shown["network_service"] == held_layout
        assert shown_at(shown, CLOUD_POLICY) is ABSENT


@pytest.mark.parametrize("scope", SCOPES)
def test_the_older_layout_with_a_direct_edge_exports_direct(scope: Scope) -> None:
    held = layout(stored(scope, **DIRECT), "direct", "auto", "direct")
    assert exported_rule(scope, held)["network_service"] == "direct"
    mixed = layout(stored(scope, **DIRECT), "direct", "auto", "gateway")
    assert "network_service" not in exported_rule(scope, with_tags(mixed, "CS0"))


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize(
    "layout_of",
    [("gateway", "gateway", "direct"), ("direct", "auto", "direct")],
)
def test_an_older_direct_layout_with_an_outer_tag_holds_no_choice(
    scope: Scope, layout_of: tuple[str, str, str]
) -> None:
    held = with_tags(layout(stored(scope), *layout_of), "CS1")
    assert "network_service" not in exported_rule(scope, held)
    after = read_rule(scope, held, DIRECT)
    assert policies(after) == ("auto", "auto", "direct")
    assert tags(after) == (None, None, None)


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize(
    ("flags", "expected"),
    [((1, 0), True), ((0, 1), False), ((0, 0), None), ((1, 1), None)],
)
def test_conditional_backhaul_exports_only_where_the_flags_match_a_row(
    scope: Scope, flags: tuple[int, int], expected: Json
) -> None:
    held = with_flags(
        stored(scope, **MULTIPATH), allow=bool(flags[0]), disable=bool(flags[1])
    )
    shown = exported_rule(scope, held)
    assert shown.get("conditional_backhaul") == expected
    assert (expected is None) == ("conditional_backhaul" not in shown)


@pytest.mark.parametrize("scope", SCOPES)
def test_conditional_backhaul_needs_a_held_direct_or_multipath_choice(
    scope: Scope,
) -> None:
    held = with_flags(stored(scope, **MULTIPATH), allow=True, disable=False)
    cloud = at(held, "action.edge2CloudRouteAction")
    assert is_dict(cloud)
    cloud["routePolicy"] = "backhaul"
    shown = exported_rule(scope, held)
    assert "network_service" not in shown
    assert "conditional_backhaul" not in shown
    assert shown_at(shown, "action.allow_conditional_bh") is True


@pytest.mark.parametrize("scope", SCOPES)
def test_a_rule_to_a_network_service_exports_no_choice(scope: Scope) -> None:
    held = stored(scope, **MULTIPATH, priority="high")
    match = at(held, "match")
    assert is_dict(match)
    match["dip"] = "dc:1"
    shown = exported_rule(scope, held)
    assert not {"network_service", "priority"} & set(shown)
    assert shown_at(shown, CLOUD_POLICY) == "gateway"


@pytest.mark.parametrize("scope", SCOPES)
def test_an_exported_choice_reads_as_no_change(scope: Scope) -> None:
    held = stored(scope, **MULTIPATH, priority="low", service_class="bulk")
    exported = named(QOS, qos(held), scope)
    reading = read_document(QOS, exported, qos(held), ctx=Context(scope))
    assert plan_edits(QOS, qos(held), reading, scope) == ()


@PROPERTY_SETTINGS
@given(choice_cases())
def test_c3_the_export_of_rules_with_choices_plans_nothing(
    case: tuple[Scope, Json, Json, Json, Json],
) -> None:
    scope, held, _, _, _ = case
    exported = named(QOS, held, scope)
    reading = read_document(QOS, exported, held, ctx=Context(scope))
    assert plan_edits(QOS, held, reading, scope) == ()


def listed(value: Json, key: str) -> list[Json]:
    found = value.get(key) if is_dict(value) else None
    return found if isinstance(found, list) else []


def rule_pairs(held: Json, exported: Json) -> list[tuple[Json, Json]]:
    return [
        pair
        for old, new in zip(
            listed(held, "segments"), listed(exported, "segments"), strict=False
        )
        for pair in zip(listed(old, "rules"), listed(new, "rules"), strict=False)
    ]


def bodies_of(doc: Json) -> dict[str, Json]:
    found: dict[str, Json] = {}
    segments = doc.get("segments") if is_dict(doc) else None
    for segment in segments.values() if is_dict(segments) else []:
        rules = segment.get("rules") if is_dict(segment) else None
        found.update(rules if is_dict(rules) else {})
    return found


@st.composite
def scoped_documents(draw: st.DrawFn) -> tuple[Scope, Json]:
    scope = draw(st.sampled_from(SCOPES))
    return scope, strip_secrets(QOS, draw(documents(QOS)))


def assert_choices_held(scope: Scope, held: Json) -> None:
    exported = named(QOS, held, scope)
    place = qos_rule_place()
    for rule, shown in rule_pairs(held, exported):
        assert is_dict(shown)
        now = choices.held(place, scope, rule)
        picked = {k: v for k, v in shown.items() if k in CHOICE_KEYS}
        for name, value in picked.items():
            assert isinstance(value, str | bool)
            assert now.get(name) == choices.value_text(value)
        event(f"choices exported: {len(picked)}")
    reading = read_document(QOS, exported, held, ctx=Context(scope))
    assert plan_edits(QOS, held, reading, scope) == ()


@PROPERTY_SETTINGS
@given(scoped_documents())
def test_k2_the_export_holds_a_choice_only_where_the_stored_rule_holds_its_row(
    case: tuple[Scope, Json],
) -> None:
    assert_choices_held(*case)


@PROPERTY_SETTINGS
@given(choice_cases())
def test_k2_the_export_of_rules_with_choices_holds_only_the_rows_they_hold(
    case: tuple[Scope, Json, Json, Json, Json],
) -> None:
    scope, held, _, _, _ = case
    assert_choices_held(scope, held)


CHOICE_KEYS = ("network_service", "conditional_backhaul", "priority", "service_class")


def numbered(scope: Scope) -> Context:
    ids = itertools.count()
    return Context(scope, new_id=lambda: f"00000000-0000-4000-9000-{next(ids):012d}")


@PROPERTY_SETTINGS
@given(choice_cases())
def test_a_document_of_edits_between_rules_with_choices_reads_back(
    case: tuple[Scope, Json, Json, Json, Json],
) -> None:
    scope, held, stated, _, _ = case
    try:
        after = target(QOS, stated, held, ctx=numbered(scope))
        written = document(QOS, diff(QOS, held, after, scope), held, scope)
    except DocumentError as error:
        event(f"refused: {error.rule}")
        reject()
    again = target(QOS, written, held, ctx=numbered(scope))
    assert diff(QOS, after, again, scope) == ()
    event("choices written" if "network_service" in repr(written) else "fields only")


def written_rule(scope: Scope, before: dict[str, Json], after: dict[str, Json]) -> Json:
    edits = diff(QOS, qos(before), qos(after), scope)
    (body,) = bodies_of(document(QOS, edits, qos(before), scope)).values()
    return body


@pytest.mark.parametrize("scope", SCOPES)
def test_the_document_of_a_direct_to_multipath_edit_is_the_choice(
    scope: Scope,
) -> None:
    before = stored(scope, **DIRECT)
    after = stored(scope, **MULTIPATH)
    assert written_rule(scope, before, after) == MULTIPATH


@pytest.mark.parametrize("scope", SCOPES)
def test_the_document_states_a_tag_that_is_not_the_fill(scope: Scope) -> None:
    before = stored(scope, **DIRECT)
    after = with_tags(stored(scope, **MULTIPATH), "CS1")
    body = written_rule(scope, before, after)
    assert is_dict(body)
    assert body["network_service"] == "multipath"
    assert at(body, "action.edge2CloudRouteAction.linkOuterDscpTag") == "CS1"
    assert at(body, "action.edge2CloudRouteAction.routePolicy") is ABSENT


@pytest.mark.parametrize("scope", SCOPES)
def test_the_document_writes_fields_where_the_before_value_held_the_row(
    scope: Scope,
) -> None:
    before = stored(scope, **MULTIPATH)
    after = copy_json(before)
    edge = at(after, "action.edge2EdgeRouteAction")
    assert is_dict(edge)
    edge["routePolicy"] = "gateway"
    body = written_rule(scope, before, after)
    assert body == {"action": {"edge2EdgeRouteAction": {"routePolicy": "gateway"}}}


@pytest.mark.parametrize("scope", SCOPES)
def test_the_document_writes_fields_where_the_after_value_holds_no_row(
    scope: Scope,
) -> None:
    before = stored(scope, **DIRECT)
    after = stored(scope, **DIRECT)
    cloud = at(after, "action.edge2CloudRouteAction")
    assert is_dict(cloud)
    cloud["routePolicy"] = "backhaul"
    body = written_rule(scope, before, after)
    assert body == {"action": {"edge2CloudRouteAction": {"routePolicy": "backhaul"}}}


@pytest.mark.parametrize("scope", SCOPES)
def test_the_document_writes_conditional_backhaul_beside_the_choice(
    scope: Scope,
) -> None:
    before = with_flags(stored(scope, **DIRECT), allow=False, disable=False)
    after = with_flags(stored(scope, **MULTIPATH), allow=True, disable=False)
    assert written_rule(scope, before, after) == {
        **MULTIPATH,
        "conditional_backhaul": True,
    }


@pytest.mark.parametrize("scope", SCOPES)
def test_the_document_of_a_new_rule_states_the_choices_it_holds(scope: Scope) -> None:
    after = stored(scope, **MULTIPATH, priority="high")
    edits = diff(QOS, qos(), qos(after), scope)
    (body,) = bodies_of(document(QOS, edits, qos(), scope)).values()
    assert is_dict(body)
    assert body["network_service"] == "multipath"
    assert body["priority"] == "high"
    assert at(body, "action.edge2CloudRouteAction.routePolicy") is ABSENT


def web(body: Json) -> Json:
    return nest(RULES, {"Web": body})


def test_composition_keys_a_choice_by_its_canonical_name() -> None:
    first = web({"network_service": "direct"})
    second = web({"networkService": "multipath"})
    composed = compose(QOS, first, second)
    assert composed == web({"network_service": "multipath"})
    _ = read_document(QOS, composed, qos(stored(EDGE_QOS)), ctx=Context(EDGE_QOS))


def test_composition_replaces_a_choice_by_a_later_one_of_the_same_name() -> None:
    composed = compose(
        QOS,
        web({"priority": "high", "service_class": "bulk"}),
        web({"priority": "low"}),
    )
    assert composed == web({"priority": "low", "service_class": "bulk"})


@pytest.mark.parametrize(
    "later",
    [
        {"action": {"edge2EdgeRouteAction": {"routePolicy": "gateway"}}},
        {
            "action": {
                "edge2EdgeRouteAction": {"routePolicy": "gateway"},
                "edge2CloudRouteAction": {"linkOuterDscpTag": "CS1"},
            }
        },
    ],
)
def test_composition_refuses_a_later_field_of_multipath_with_its_fill_unstated(
    later: dict[str, Json],
) -> None:
    with pytest.raises(DocumentError) as raised:
        _ = compose(QOS, web(MULTIPATH), web(later))
    assert raised.value.rule == "compose"


@pytest.mark.parametrize("scope", SCOPES)
def test_a_later_field_of_multipath_with_every_fill_stated_composes(
    scope: Scope,
) -> None:
    first = web(
        {**MULTIPATH, "action": {r: {"linkOuterDscpTag": "CS3"} for r in ROUTES}}
    )
    second = web({"action": {"edge2EdgeRouteAction": {"routePolicy": "gateway"}}})
    composed = compose(QOS, first, second)
    assert is_dict(composed)
    assert "network_service" not in repr(composed)
    for held in (stored(scope, **DIRECT), stored(scope)):
        want = sequential(scope, qos(held), first, second)
        assert diff(QOS, want, sequential(scope, qos(held), composed), scope) == ()


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize("tag", ["CS1", "CS5"])
def test_direct_then_an_outer_tag_composes_to_its_fields_and_the_tag(
    scope: Scope, tag: str
) -> None:
    later = web({"action": {"edge2CloudRouteAction": {"linkOuterDscpTag": tag}}})
    composed = compose(QOS, web(DIRECT), later)
    assert composed == web(
        {
            "action": {
                "routeType": "edge2Any",
                "edge2EdgeRouteAction": {
                    "routePolicy": "auto",
                    "linkOuterDscpTag": None,
                },
                "edge2DataCenterRouteAction": {
                    "routePolicy": "auto",
                    "linkOuterDscpTag": None,
                },
                "edge2CloudRouteAction": {
                    "routePolicy": "direct",
                    "routeCfg": {},
                    "linkOuterDscpTag": tag,
                },
            }
        }
    )
    for held in (stored(scope, **MULTIPATH), stored(scope)):
        want = sequential(scope, qos(held), web(DIRECT), later)
        assert diff(QOS, want, sequential(scope, qos(held), composed), scope) == ()


@pytest.mark.parametrize("scope", SCOPES)
def test_a_field_between_two_choices_of_its_row_composes_associatively(
    scope: Scope,
) -> None:
    p, r = web(DIRECT), web(DIRECT)
    q = web({"action": {"edge2CloudRouteAction": {"linkOuterDscpTag": "CS1"}}})
    left = compose(QOS, compose(QOS, p, q), r)
    right = compose(QOS, p, compose(QOS, q, r))
    for held in (stored(scope, **MULTIPATH), stored(scope)):
        want = sequential(scope, qos(held), p, q, r)
        for found in (left, right):
            assert diff(QOS, want, sequential(scope, qos(held), found), scope) == ()


def test_conditional_backhaul_is_spelled_out_with_the_choice_it_needs() -> None:
    first = web({**DIRECT, "conditional_backhaul": True, "priority": "high"})
    second = web({"action": {"edge2EdgeRouteAction": {"routePolicy": "gateway"}}})
    composed = compose(QOS, first, second)
    (body,) = bodies_of(composed).values()
    assert is_dict(body)
    assert body["priority"] == "high"
    assert "conditional_backhaul" not in body
    assert at(body, "action.allowConditionalBh") is True


def test_composition_lets_a_later_choice_drop_the_earlier_fields_of_its_row() -> None:
    first = web(
        {
            "action": {
                "edge2CloudRouteAction": {
                    "routePolicy": "gateway",
                    "linkOuterDscpTag": "CS1",
                    "linkInnerDscpTag": "CS2",
                }
            }
        }
    )
    second = web({"network_service": "direct"})
    composed = compose(QOS, first, second)
    assert composed == web(
        {
            "action": {"edge2CloudRouteAction": {"linkInnerDscpTag": "CS2"}},
            "network_service": "direct",
        }
    )
    held = qos(stored(EDGE_QOS, **MULTIPATH))
    ctx = Context(EDGE_QOS)
    one = target(QOS, composed, held, ctx=ctx)
    other = target(QOS, second, target(QOS, first, held, ctx=ctx), ctx=ctx)
    assert diff(QOS, one, other, EDGE_QOS) == ()


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize("tag", [None, "CS1"])
@pytest.mark.parametrize(
    "beside",
    [{}, {"action": {"edge2CloudRouteAction": {"linkOuterDscpTag": "CS5"}}}],
)
def test_multipath_then_direct_composes_to_direct_exactly(
    scope: Scope, tag: Json, beside: dict[str, Json]
) -> None:
    first = web({**MULTIPATH, **beside})
    composed = compose(QOS, first, web(DIRECT))
    assert composed == web(DIRECT)
    for held in (stored(scope, **DIRECT), with_tags(stored(scope), tag)):
        want = sequential(scope, qos(held), first, web(DIRECT))
        assert diff(QOS, want, sequential(scope, qos(held), composed), scope) == ()


@pytest.mark.parametrize("scope", SCOPES)
def test_switching_away_and_back_over_a_gateway_rule_with_no_tag_composes_exactly(
    scope: Scope,
) -> None:
    held = qos(layout(stored(scope), "auto", "auto", "gateway"))
    want = sequential(scope, held, web(DIRECT), web(MULTIPATH))
    found = sequential(scope, held, compose(QOS, web(DIRECT), web(MULTIPATH)))
    assert diff(QOS, want, found, scope) == ()
    assert tags(rules_of(found)[0]) == ("CS0", "CS0", "CS0")


@pytest.mark.parametrize("scope", SCOPES)
def test_a_rule_added_then_stated_multipath_composes_exactly(scope: Scope) -> None:
    added = web({"_op": "add", "match": {"appid": 5}})
    found = sequential(scope, qos(), compose(QOS, added, web(MULTIPATH)))
    want = sequential(scope, qos(), added, web(MULTIPATH))
    assert diff(QOS, want, found, scope) == ()
    assert tags(rules_of(found)[0]) == ("CS0", "CS0", "CS0")


@pytest.mark.parametrize("scope", SCOPES)
def test_a_rule_that_holds_the_final_choice_keeps_its_layout_and_tags(
    scope: Scope,
) -> None:
    rule = with_tags(layout(stored(scope), "gateway", "auto", "gateway"), "CS1")
    held = qos(rule)
    want = sequential(scope, held, web(DIRECT), web(MULTIPATH))
    found = sequential(scope, held, compose(QOS, web(DIRECT), web(MULTIPATH)))
    assert same_json(rules_of(found)[0], rule)
    assert diff(QOS, want, found, scope) != ()
    assert diff(QOS, want, held_alike(scope, want, found), scope) == ()


def test_composition_keeps_an_earlier_fill_the_later_choice_also_makes() -> None:
    assert compose(QOS, web(MULTIPATH), web(MULTIPATH)) == web(MULTIPATH)


def test_two_documents_that_choose_and_set_the_same_place_conflict() -> None:
    choose = web({"network_service": "direct"})
    field = web({"action": {"edge2CloudRouteAction": {"routePolicy": "gateway"}}})
    assert conflicts(QOS, choose, field)
    assert conflicts(QOS, field, choose)
    assert conflicts(QOS, choose, web({"network_service": "multipath"}))
    assert not conflicts(QOS, choose, web({"priority": "low"}))
    null = web({"action": {"edge2CloudRouteAction": {"linkOuterDscpTag": None}}})
    tagged = web({"action": {"edge2CloudRouteAction": {"linkOuterDscpTag": "CS1"}}})
    assert conflicts(QOS, web(MULTIPATH), null)
    assert conflicts(QOS, null, web(MULTIPATH))
    assert not conflicts(QOS, web(MULTIPATH), tagged)


def sequential(scope: Scope, held: Json, *docs: Json) -> Json:
    here = held
    ctx = numbered(scope)
    for doc in docs:
        here = target(QOS, doc, here, ctx=ctx)
    return here


def choice_steps(scope: Scope, name: str) -> list[tuple[str, ...]]:
    rows = choices.declared(qos_rule_place(), scope)[name].values()
    found = {
        steps
        for row in rows
        for patch in (row.sets, row.fills)
        for steps, _ in leaf_steps(patch)
    }
    return sorted(found)


def alike(scope: Scope, want: dict[str, Json], got: dict[str, Json]) -> dict[str, Json]:
    place = qos_rule_place()
    mine, theirs = choices.held(place, scope, want), choices.held(place, scope, got)
    result = got
    for name in CHOICE_KEYS:
        if name not in mine or mine[name] != theirs.get(name):
            continue
        for steps in choice_steps(scope, name):
            value = held_at(QOS_RULE, want, steps)
            result = (
                without_steps(QOS_RULE, result, steps)
                if isinstance(value, Absent)
                else with_value(QOS_RULE, result, steps, value)
            )
    return result


def held_alike(scope: Scope, want: Json, got: Json) -> Json:
    shown = copy_json(got)
    for old_segment, segment in zip(
        listed(want, "segments"), listed(shown, "segments"), strict=False
    ):
        rules = listed(segment, "rules")
        for index, (old, new) in enumerate(
            zip(listed(old_segment, "rules"), rules, strict=False)
        ):
            if is_dict(old) and is_dict(new) and old.get("name") == new.get("name"):
                rules[index] = alike(scope, old, new)
    return shown


def routed(held: Json) -> bool:
    return any(
        is_dict(rule)
        and at(rule, "action.edge2CloudRouteAction.routeCfg") not in ({}, ABSENT)
        for rule in rules_of(held)
    )


def in_older_layout(scope: Scope, held: Json) -> bool:
    place = qos_rule_place()
    return any(
        choices.held(place, scope, rule).get("network_service")
        != choices.held(place, scope, rule, older=False).get("network_service")
        for rule in rules_of(held)
    )


def ends_with(edit: Edit, *wires: str) -> bool:
    steps = edit.path.steps
    tail = tuple(FieldStep(wire) for wire in wires)
    return any(steps[i : i + len(tail)] == tail for i in range(len(steps)))


def kept_from_stored(scope: Scope, held: Json, edits: tuple[Edit, ...]) -> str | None:
    if routed(held) and all(
        ends_with(edit, "edge2CloudRouteAction", "routeCfg") for edit in edits
    ):
        return "a stored route configuration only the choice clears"
    if in_older_layout(scope, held) and all(
        any(ends_with(edit, route, "routePolicy") for route in ROUTES[:2])
        for edit in edits
    ):
        return "a stored older layout only the spelled-out choice rewrites"
    return None


def assert_alike(scope: Scope, want: Json, got: Json, held: Json = None) -> None:
    if diff(QOS, want, got, scope) == ():
        return
    event("held choices compared")
    left = diff(QOS, want, held_alike(scope, want, got), scope)
    reason = kept_from_stored(scope, held, left) if left else None
    if reason is not None:
        event(reason)
        return
    assert left == ()


def stated_choices(scope: Scope, body: Json) -> dict[str, str]:
    place = qos_rule_place()
    found: dict[str, str] = {}
    for key, value in body.items() if is_dict(body) else ():
        name = choices.canonical(place, scope, key)
        if name is not None and isinstance(value, str | bool):
            found[name] = choices.value_text(value)
    return found


def unstated(body: Json, steps: tuple[str, ...]) -> bool:
    return not is_dict(body) or isinstance(held_at(QOS_RULE, body, steps), Absent)


def a_field_between_choices_over_an_unstated_fill(
    scope: Scope, p: Json, q: Json, r: Json
) -> bool:
    rows = choices.declared(qos_rule_place(), scope)
    found = False
    for name, first in bodies_of(p).items():
        middle, last = bodies_of(q).get(name), bodies_of(r).get(name)
        if not (is_dict(first) and is_dict(middle)):
            continue
        for choice, value in stated_choices(scope, first).items():
            row = rows[choice].get(value)
            if row is None or choice in stated_choices(scope, middle):
                continue
            if all(unstated(middle, steps) for steps, _ in leaf_steps(row.sets)):
                continue
            if not any(
                unstated(first, steps) and unstated(middle, steps)
                for steps, _ in leaf_steps(row.fills)
            ):
                continue
            if choice not in stated_choices(scope, last):
                return False
            found = True
    return found


def composed_or_refused(*docs: Json) -> Json | None:
    try:
        return compose(QOS, *docs)
    except DocumentError as error:
        if error.rule != "compose":
            raise
        return None


@PROPERTY_SETTINGS
@given(choice_documents(2))
def test_c5_composition_of_choices_is_one_then_the_other(
    case: tuple[Scope, Json, tuple[Json, ...]],
) -> None:
    scope, held, docs = case
    try:
        want = sequential(scope, held, *docs)
    except DocumentError as error:
        event(f"sequential refused: {error.rule}")
        reject()
    composed = composed_or_refused(*docs)
    if composed is None:
        event("compose refused")
        return
    event("compose answered")
    assert_alike(scope, want, sequential(scope, held, composed), held)


@PROPERTY_SETTINGS
@given(choice_documents(3))
def test_c5_composition_of_choices_is_associative(
    case: tuple[Scope, Json, tuple[Json, ...]],
) -> None:
    scope, held, (p, q, r) = case
    try:
        _ = sequential(scope, held, p, q, r)
    except DocumentError:
        reject()
    inner = composed_or_refused(p, q)
    left = None if inner is None else composed_or_refused(inner, r)
    outer = composed_or_refused(q, r)
    right = None if outer is None else composed_or_refused(p, outer)
    if (
        inner is None
        and right is not None
        and a_field_between_choices_over_an_unstated_fill(scope, p, q, r)
    ):
        event("only the left refuses: a field of a row with an unstated fill")
        return
    assert (left is None) == (right is None)
    if left is None or right is None:
        event("compose refused")
        return
    event("compose answered")
    assert_alike(
        scope, sequential(scope, held, left), sequential(scope, held, right), held
    )


@PROPERTY_SETTINGS
@given(choice_documents(2))
def test_c5_side_by_side_choices_commute_or_conflict(
    case: tuple[Scope, Json, tuple[Json, ...]],
) -> None:
    scope, held, (p, q) = case
    if conflicts(QOS, p, q):
        event("conflict")
        return
    try:
        one, other = compose(QOS, p, q), compose(QOS, q, p)
        a, b = sequential(scope, held, one), sequential(scope, held, other)
    except DocumentError:
        reject()
    event("no conflict")
    assert_alike(scope, a, b)


@pytest.mark.parametrize("scope", SCOPES)
def test_the_fills_a_choice_reaches_are_only_those_it_wrote(scope: Scope) -> None:
    held = stored(scope, **DIRECT)
    dc = at(held, "action.edge2DataCenterRouteAction")
    assert is_dict(dc)
    dc["linkOuterDscpTag"] = "CS1"
    document_ = web(MULTIPATH)
    reading = read_document(QOS, document_, qos(held), ctx=Context(scope))
    tagged = {
        step.wire
        for path in reading.reached
        if path.steps[-1] == FieldStep("linkOuterDscpTag")
        for step in path.steps[-2:-1]
        if isinstance(step, FieldStep)
    }
    assert tagged == {"edge2EdgeRouteAction", "edge2CloudRouteAction"}
