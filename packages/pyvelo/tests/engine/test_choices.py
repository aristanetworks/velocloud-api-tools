from collections.abc import Iterator
from typing import cast

import pytest
from hypothesis import event, given, reject
from hypothesis import strategies as st
from pyvelo.engine import choices, templates
from pyvelo.engine.diff import diff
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
from pyvelo.engine.normalize import is_owned
from pyvelo.engine.paths import FieldStep
from pyvelo.engine.places import Place, Scope, field_place
from pyvelo.engine.schema import Object, node_objects
from pyvelo.engine.templates import held_at

from .chooser import Chooser, chance
from .document_support import (
    EDGE_FW,
    EDGE_QOS,
    FIREWALL,
    PROFILE_FW,
    PROFILE_QOS,
    QOS,
    QOS_RULE,
    ROUTES,
    RULES,
    layout,
    numbered,
    over,
    qos,
    qos_rule_place,
    rules_of,
    sequential,
    stored,
)
from .generate import generate
from .rows import (
    CHOICE_NAMES,
    choice_in,
    overlay,
    rule_bodies,
    spelled_canonically,
    stating,
)
from .strategies import (
    PROPERTY_SETTINGS,
    choice_cases,
    choice_documents,
    documents,
    strip_secrets,
)
from .test_target_lists import rule as bare_rule
from .test_templates import (
    OUTBOUND,
    STORED_FIREWALL,
    added_qos,
    at,
    firewall_place,
    outbound_of,
    qos_place,
    template_of,
)

SCOPES = [PROFILE_QOS, EDGE_QOS]
MULTIPATH: dict[str, Json] = {"network_service": "multipath"}
DIRECT: dict[str, Json] = {"network_service": "direct"}


def policies(rule: Json) -> tuple[Json | Absent, ...]:
    return tuple(at(rule, f"action.{route}.routePolicy") for route in ROUTES)


def tags(rule: Json) -> tuple[Json | Absent, ...]:
    return tuple(at(rule, f"action.{route}.linkOuterDscpTag") for route in ROUTES)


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
def test_direct_leaves_the_outer_tags_as_held(scope: Scope) -> None:
    held = with_tags(stored(scope, **MULTIPATH), "CS1")
    after = read_rule(scope, held, DIRECT)
    assert tags(after) == ("CS1", "CS1", "CS1")
    assert policies(after) == ("auto", "auto", "direct")


@pytest.mark.parametrize("scope", SCOPES)
def test_direct_beside_an_outer_tag_writes_both(scope: Scope) -> None:
    body: dict[str, Json] = {
        **DIRECT,
        "action": {"edge2EdgeRouteAction": {"linkOuterDscpTag": "CS1"}},
    }
    added = added_qos(scope, body)
    assert tags(added) == ("CS1", None, None)
    assert policies(added) == ("auto", "auto", "direct")


@pytest.mark.parametrize("scope", SCOPES)
def test_direct_with_backhaul_off_beside_an_outer_tag_reads_twice_alike(
    scope: Scope,
) -> None:
    body: dict[str, Json] = {
        "conditional_backhaul": False,
        "action": {"edge2CloudRouteAction": {"linkOuterDscpTag": "CS1"}},
    }
    once = read_rule(scope, stored(scope, **DIRECT), body)
    assert at(once, "action.allowConditionalBh") is False
    assert tags(once)[2] == "CS1"
    assert same_json(read_rule(scope, once, body), once)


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
    assert tags(after) == ((None,) * 3 if held is None else ("CS1",) * 3)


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


@pytest.mark.parametrize("tag", [None, {"_pin": None}, "CS1"])
def test_an_earlier_outer_tag_survives_a_later_multipath(tag: Json) -> None:
    stated_tag: dict[str, Json] = {
        "action": {"edge2EdgeRouteAction": {"linkOuterDscpTag": tag}}
    }
    first = web(stated_tag)
    assert compose(QOS, first, web(MULTIPATH)) == web({**stated_tag, **MULTIPATH})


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
def test_backhaul_without_its_target_is_invalid(scope: Scope) -> None:
    assert refusal(scope, None, {"network_service": "backhaul"}).rule == "invalid"


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize(
    ("value", "layout_of"),
    [
        ("direct", ("auto", "auto", "direct")),
        ("direct", ("gateway", "gateway", "direct")),
        ("direct", ("direct", "auto", "direct")),
        ("multipath", ("auto", "auto", "gateway")),
        ("multipath", ("gateway", "gateway", "gateway")),
        ("multipath", ("gateway", "auto", "gateway")),
    ],
)
def test_a_choice_the_stored_rule_holds_in_any_of_its_layouts_plans_nothing(
    scope: Scope, value: str, layout_of: tuple[str, str, str]
) -> None:
    held = layout(stored(scope), *layout_of)
    if value == "multipath":
        held = with_tags(held, "CS3")
    body = web({"network_service": value, "priority": "low"})
    read = read_document(QOS, body, qos(held), ctx=Context(scope)).value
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
@pytest.mark.parametrize("policy", ["direct", {"_pin": "direct"}], ids=str)
def test_conditional_backhaul_takes_a_stated_cloud_route_policy(
    scope: Scope, policy: Json
) -> None:
    held = layout(stored(scope), "auto", "auto", "backhaul")
    cloud: dict[str, Json] = {"edge2CloudRouteAction": {"routePolicy": policy}}
    after = read_rule(scope, held, {"conditional_backhaul": True, "action": cloud})
    assert at(after, "action.allowConditionalBh") is True
    assert at(after, "action.edge2CloudRouteAction.routePolicy") == "direct"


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
def test_a_path_choice_on_a_rule_to_a_non_sd_wan_destination_is_refused(
    scope: Scope,
) -> None:
    body: dict[str, Json] = {"match": {"dip": "dc:5"}, **DIRECT}
    assert refusal(scope, None, body).rule == "choice_unsupported"
    held = stored(scope)
    match = at(held, "match")
    assert is_dict(match)
    match["dip"] = "dc:5"
    paths: list[dict[str, Json]] = [
        {"network_service": "multipath"},
        {"conditional_backhaul": True},
    ]
    for path in paths:
        assert refusal(scope, held, path).rule == "choice_unsupported"
    found = read_rule(scope, held, {"priority": "high"})
    assert at(found, "action.QoS.txScheduler.priority") == "high"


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


@pytest.mark.parametrize(
    "value",
    [
        {"backhaul": {"hubs": []}},
        {"backhaul": {"hubs": "Hub"}},
        {"backhaul": {"hubs": [3]}},
        {"backhaul": {"cloud_security_service": ["zs"]}},
        {"backhaul": {"hubs": ["Hub"], "web_security": "wss"}},
        {"backhaul": {"nowhere": "x"}},
        {"backhaul": "hubs"},
        {"direct": {"hubs": ["Hub"]}},
    ],
)
def test_a_backhaul_value_that_is_not_one_target_with_its_argument_is_invalid(
    value: Json,
) -> None:
    assert refusal(EDGE_QOS, None, {"network_service": value}).rule == "invalid"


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
    assert at(shown, CLOUD_TAG) is ABSENT
    assert at(shown, EDGE_TAG) is ABSENT
    assert at(shown, CLOUD_POLICY) is ABSENT
    assert "networkService" not in shown


@pytest.mark.parametrize("scope", SCOPES)
def test_the_export_of_a_multipath_rule_with_another_tag_states_the_tag(
    scope: Scope,
) -> None:
    held = with_tags(stored(scope, **MULTIPATH), "CS1")
    shown = exported_rule(scope, held)
    assert shown["network_service"] == "multipath"
    assert at(shown, CLOUD_TAG) == "CS1"
    assert at(shown, EDGE_TAG) == "CS1"


@pytest.mark.parametrize("scope", SCOPES)
def test_the_export_writes_a_tag_only_where_it_differs_from_cs0(scope: Scope) -> None:
    held = stored(scope, **MULTIPATH)
    cloud = at(held, "action.edge2CloudRouteAction")
    assert is_dict(cloud)
    cloud["linkOuterDscpTag"] = "CS3"
    shown = exported_rule(scope, held)
    assert at(shown, CLOUD_TAG) == "CS3"
    assert at(shown, EDGE_TAG) is ABSENT


@pytest.mark.parametrize("scope", SCOPES)
def test_the_export_of_a_direct_rule_with_an_outer_tag_is_the_choice_and_the_tag(
    scope: Scope,
) -> None:
    held = with_tags(stored(scope, **DIRECT), "CS0")
    shown = exported_rule(scope, held)
    assert shown["network_service"] == "direct"
    assert at(shown, CLOUD_TAG) == "CS0"
    assert at(shown, CLOUD_POLICY) is ABSENT


@pytest.mark.parametrize("scope", SCOPES)
def test_the_export_of_a_direct_rule_states_its_tags_as_held(scope: Scope) -> None:
    shown = exported_rule(scope, stored(scope, **DIRECT))
    assert shown["network_service"] == "direct"
    assert at(shown, CLOUD_TAG) is None
    assert at(shown, EDGE_TAG) is None


@pytest.mark.parametrize("scope", SCOPES)
def test_the_export_of_a_gateway_rule_with_no_outer_tag_is_its_fields(
    scope: Scope,
) -> None:
    held = layout(stored(scope, **DIRECT), "auto", "auto", "gateway")
    shown = exported_rule(scope, held)
    assert "network_service" not in shown
    assert at(shown, CLOUD_POLICY) == "gateway"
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
    assert at(shown, "action.qos.tx_scheduler.priority") == "low"
    assert at(shown, "action.qos.rx_scheduler.priority") == "high"


@pytest.mark.parametrize("scope", SCOPES)
def test_priority_and_service_class_export_as_choices(scope: Scope) -> None:
    held = stored(scope, priority="normal", service_class="bulk")
    shown = exported_rule(scope, held)
    assert (shown["priority"], shown["service_class"]) == ("normal", "bulk")
    assert at(shown, "action.qos.type_") is ABSENT
    assert at(shown, "action.qos.tx_scheduler.priority") is ABSENT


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
        assert at(shown, CLOUD_POLICY) is ABSENT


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
def test_an_older_direct_layout_with_an_outer_tag_holds_direct(
    scope: Scope, layout_of: tuple[str, str, str]
) -> None:
    held = with_tags(layout(stored(scope), *layout_of), "CS1")
    assert exported_rule(scope, held)["network_service"] == "direct"
    assert same_json(read_rule(scope, held, DIRECT), held)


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
    assert at(shown, "action.allow_conditional_bh") is True


@pytest.mark.parametrize("scope", SCOPES)
def test_a_rule_to_a_network_service_exports_no_path_choice(scope: Scope) -> None:
    held = stored(scope, **MULTIPATH, priority="high")
    match = at(held, "match")
    assert is_dict(match)
    match["dip"] = "dc:1"
    shown = exported_rule(scope, held)
    assert "network_service" not in shown
    assert shown["priority"] == "high"
    assert at(shown, CLOUD_POLICY) == "gateway"


@pytest.mark.parametrize("scope", SCOPES)
def test_an_exported_choice_reads_as_no_change(scope: Scope) -> None:
    held = stored(scope, **MULTIPATH, priority="low", service_class="bulk")
    exported = named(QOS, qos(held), scope)
    reading = read_document(QOS, exported, qos(held), ctx=Context(scope))
    assert plan_edits(QOS, qos(held), reading, scope) == ()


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


@st.composite
def scoped_documents(draw: st.DrawFn) -> tuple[Scope, Json]:
    scope = draw(st.sampled_from(SCOPES))
    return scope, strip_secrets(QOS, draw(documents(QOS)))


def assert_choices_held(scope: Scope, held: Json) -> int:
    exported = named(QOS, held, scope)
    place = qos_rule_place()
    count = 0
    for rule, shown in rule_pairs(held, exported):
        assert is_dict(shown)
        now = choices.held(place, scope, rule)
        picked = {
            name: value
            for name in CHOICE_NAMES
            if (value := choice_in(shown, name)) is not None
        }
        for name, value in picked.items():
            assert isinstance(value, str | bool | dict)
            assert now.get(name) == (
                value if is_dict(value) else choices.value_text(value)
            )
        count += len(picked)
    reading = read_document(QOS, exported, held, ctx=Context(scope))
    assert plan_edits(QOS, held, reading, scope) == ()
    return count


@PROPERTY_SETTINGS
@given(scoped_documents())
def test_the_export_holds_a_choice_only_where_the_stored_rule_holds_its_row(
    case: tuple[Scope, Json],
) -> None:
    event(f"choices exported: {assert_choices_held(*case)}")


@PROPERTY_SETTINGS
@given(choice_cases())
def test_the_export_of_rules_with_choices_holds_only_the_rows_they_hold(
    case: tuple[Scope, Json, Json, Json, Json],
) -> None:
    scope, held, _, _, _ = case
    event(f"choices exported: {assert_choices_held(scope, held)}")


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
    (body,) = rule_bodies(document(QOS, edits, qos(before), scope)).values()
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
    (body,) = rule_bodies(document(QOS, edits, qos(), scope)).values()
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
def test_direct_then_an_outer_tag_composes_to_direct_and_the_tag(
    scope: Scope, tag: str
) -> None:
    field: dict[str, Json] = {
        "action": {"edge2CloudRouteAction": {"linkOuterDscpTag": tag}}
    }
    later = web(field)
    composed = compose(QOS, web(DIRECT), later)
    assert composed == web({**DIRECT, **field})
    for held in (stored(scope, **MULTIPATH), stored(scope)):
        want = sequential(scope, qos(held), web(DIRECT), later)
        assert diff(QOS, want, sequential(scope, qos(held), composed), scope) == ()


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize("level", ["earlier", "later"])
def test_a_choice_needing_a_written_out_choice_is_written_out_with_it(
    scope: Scope, level: str
) -> None:
    later_needs = level == "later"
    needing: dict[str, Json] = {"conditional_backhaul": True}
    field: dict[str, Json] = {
        "action": {"edge2EdgeRouteAction": {"routePolicy": "gateway"}}
    }
    first = web({**DIRECT, "priority": "high", **({} if later_needs else needing)})
    second = web({**field, **(needing if later_needs else {})})
    composed = compose(QOS, first, second)
    (body,) = rule_bodies(composed).values()
    assert is_dict(body)
    assert body["priority"] == "high"
    assert not {"network_service", "conditional_backhaul"} & set(body)
    assert at(body, "action.allowConditionalBh") is True
    (rule,) = rules_of(sequential(scope, qos(stored(scope)), composed))
    assert at(rule, "action.allowConditionalBh") is True


@pytest.mark.parametrize("scope", SCOPES)
def test_a_written_out_choice_clears_a_stored_route_configuration(
    scope: Scope,
) -> None:
    rule = stored(scope, **MULTIPATH)
    cloud = at(rule, "action.edge2CloudRouteAction")
    assert is_dict(cloud)
    cloud["routeCfg"] = {"type": "edge", "name": "hub", "bypassGateway": False}
    p = web(DIRECT)
    q = web({"action": {"routeType": "edge2Any"}})
    (found,) = rules_of(sequential(scope, qos(rule), compose(QOS, p, q)))
    assert at(found, "action.edge2CloudRouteAction") == {
        **cloud,
        "routePolicy": "direct",
        "routeCfg": {},
    }


def test_a_later_choice_drops_only_the_earlier_fields_its_row_sets() -> None:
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
            "action": {
                "edge2CloudRouteAction": {
                    "linkOuterDscpTag": "CS1",
                    "linkInnerDscpTag": "CS2",
                }
            },
            "network_service": "direct",
        }
    )
    held = with_tags(stored(EDGE_QOS, **MULTIPATH), "CS3")
    (found,) = rules_of(target(QOS, composed, qos(held), ctx=Context(EDGE_QOS)))
    assert tags(found) == ("CS3", "CS3", "CS1")
    assert at(found, "action.edge2CloudRouteAction.linkInnerDscpTag") == "CS2"
    assert policies(found) == ("auto", "auto", "direct")


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize("tag", [None, "CS1"])
@pytest.mark.parametrize("beside", [None, "CS5"])
def test_multipath_then_direct_composes_to_direct_and_keeps_a_stated_tag(
    scope: Scope, tag: Json, beside: str | None
) -> None:
    stated_tag: dict[str, Json] = (
        {}
        if beside is None
        else {"action": {"edge2CloudRouteAction": {"linkOuterDscpTag": beside}}}
    )
    first = web({**MULTIPATH, **stated_tag})
    composed = compose(QOS, first, web(DIRECT))
    assert composed == web({**stated_tag, **DIRECT})
    held = with_tags(stored(scope), tag)
    (found,) = rules_of(sequential(scope, qos(held), composed))
    assert tags(found) == (tag, tag, tag if beside is None else beside)
    assert policies(found) == ("auto", "auto", "direct")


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
@pytest.mark.parametrize("tag", ["CS1", None, ABSENT])
def test_a_tree_is_read_once_so_a_rule_holding_its_last_choice_keeps_its_layout(
    scope: Scope, tag: Json | Absent
) -> None:
    rule = with_tags(layout(stored(scope), "gateway", "auto", "gateway"), tag)
    held = qos(rule)
    composed = compose(QOS, web(DIRECT), web(MULTIPATH))
    assert composed == web(MULTIPATH)
    found = sequential(scope, held, composed)
    assert same_json(rules_of(found)[0], rule)
    in_turn = sequential(scope, held, web(DIRECT), web(MULTIPATH))
    assert diff(QOS, in_turn, found, scope) != ()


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
    assert not conflicts(QOS, web(MULTIPATH), null)
    assert not conflicts(QOS, tagged, web(MULTIPATH))
    assert not conflicts(QOS, tagged, choose)
    inner = web({"action": {"edge2CloudRouteAction": {"linkInnerDscpTag": "CS1"}}})
    assert not conflicts(QOS, web(MULTIPATH), inner)


def test_a_tag_then_direct_then_a_field_of_its_row_bracket_alike() -> None:
    scope = EDGE_QOS
    held = qos(stored(scope, network_service="direct"))
    p = web({"action": {"edge2CloudRouteAction": {"linkOuterDscpTag": "CS1"}}})
    q = web(DIRECT)
    r = web({"action": {"routeType": "edge2Any"}})
    ctx = Context(scope)
    left = target(QOS, compose(QOS, compose(QOS, p, q), r), held, ctx=ctx)
    right = target(QOS, compose(QOS, p, compose(QOS, q, r)), held, ctx=ctx)
    assert diff(QOS, left, right, scope) == ()


def composed_or_refused(*docs: Json) -> Json | None:
    try:
        return compose(QOS, *docs)
    except DocumentError as error:
        if error.rule != "compose":
            raise
        return None


def read_or_refused(scope: Scope, held: Json, *docs: Json) -> Json | None:
    try:
        return sequential(scope, held, *docs)
    except DocumentError:
        return None


@PROPERTY_SETTINGS
@given(choice_documents(2))
def test_composition_of_choices_is_the_overlay_of_their_rows(
    case: tuple[Scope, Json, tuple[Json, ...]],
) -> None:
    scope, _, (p, q) = case
    composed = composed_or_refused(p, q)
    want = overlay(scope, p, q)
    assert (composed is None) == (want is None)
    if composed is None:
        event("compose refused")
        return
    found = {k: spelled_canonically(scope, v) for k, v in rule_bodies(composed).items()}
    assert same_json(found, want)


@PROPERTY_SETTINGS
@given(choice_documents(2))
def test_c5_side_by_side_choices_commute_or_conflict(
    case: tuple[Scope, Json, tuple[Json, ...]],
) -> None:
    scope, held, (p, q) = case
    if conflicts(QOS, p, q):
        event("conflict")
        return
    pq, qp = composed_or_refused(p, q), composed_or_refused(q, p)
    assert (pq is None) == (qp is None)
    one = None if pq is None else read_or_refused(scope, held, pq)
    other = None if qp is None else read_or_refused(scope, held, qp)
    if one is None or other is None:
        event("refused")
        return
    event("no conflict")
    assert diff(QOS, one, other, scope) == ()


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


def stated_choice(text: str) -> str | bool:
    return text == "true" if text in {"true", "false"} else text


def rules_held(held: Json) -> list[dict[str, Json]]:
    return [
        rule
        for segment in listed(held, "segments")
        for rule in listed(segment, "rules")
        if is_dict(rule)
    ]


def says_and_changes(
    scope: Scope, rule: dict[str, Json]
) -> list[tuple[str, str, bool, bool]]:
    held = qos({**rule, "name": "Web"})
    (shown,) = rules_of(named(QOS, held, scope))
    assert is_dict(shown)
    rows = choices.declared(qos_rule_place(), scope)
    found: list[tuple[str, str, bool, bool]] = []
    for name in CHOICE_NAMES:
        for text in rows[name]:
            if rows[name][text].targets:
                continue
            picked = choice_in(shown, name)
            said = isinstance(picked, str | bool) and choices.value_text(picked) == text
            document = nest(RULES, {"Web": stating(name, stated_choice(text))})
            try:
                after = target(QOS, document, held, ctx=Context(scope))
                plans_nothing = diff(QOS, held, after, scope) == ()
            except DocumentError:
                plans_nothing = False
            found.append((name, text, said, plans_nothing))
    return found


def k2_rows(scope: Scope, held: Json) -> list[tuple[str, str, bool, bool]]:
    return [row for rule in rules_held(held) for row in says_and_changes(scope, rule)]


def k2_disagreements(scope: Scope, held: Json) -> list[tuple[str, str, bool, bool]]:
    return [row for row in k2_rows(scope, held) if row[2] != row[3]]


def k2_judged(scope: Scope, held: Json) -> None:
    rows = k2_rows(scope, held)
    event(f"rows judged: {min(len(rows), 10)}")
    for _, _, said, plans_nothing in rows:
        event(f"states it: {said}, changes nothing: {plans_nothing}")
    assert [row for row in rows if row[2] != row[3]] == []


@PROPERTY_SETTINGS
@given(scoped_documents())
def test_k2_the_export_states_a_choice_exactly_when_stating_it_changes_nothing(
    case: tuple[Scope, Json],
) -> None:
    k2_judged(*case)


@PROPERTY_SETTINGS
@given(choice_cases())
def test_k2_the_export_of_rules_with_choices_is_two_sided(
    case: tuple[Scope, Json, Json, Json, Json],
) -> None:
    scope, held, _, _, _ = case
    k2_judged(scope, held)


def without_backhaul(giving: choices.Giving) -> choices.Giving:
    flags = {"allowConditionalBh", "userDisableConditionalBh"}
    return choices.Giving(
        {k: v for k, v in giving.picks.items() if k != "conditional_backhaul"},
        tuple(steps for steps in giving.omit if steps[-1] not in flags),
        giving.under,
    )


@pytest.mark.parametrize("scope", SCOPES)
def test_k2_fails_for_an_export_that_never_states_conditional_backhaul(
    scope: Scope, monkeypatch: pytest.MonkeyPatch
) -> None:
    held = qos(with_flags(stored(scope, **MULTIPATH), allow=True, disable=False))
    assert k2_disagreements(scope, held) == []
    original = choices.exported
    monkeypatch.setattr(
        choices,
        "exported",
        lambda place, scope, value: without_backhaul(original(place, scope, value)),
    )
    assert k2_disagreements(scope, held) == [
        ("conditional_backhaul", "true", False, True)
    ]
    _ = assert_choices_held(scope, held)


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize(
    ("name", "text"), [("priority", "normal"), ("service_class", "transactional")]
)
def test_k2_a_row_that_equals_the_default_of_an_absent_place_is_stated(
    scope: Scope, name: str, text: str
) -> None:
    shown = exported_rule(scope, bare_rule("Web"))
    assert shown.get(name) == text


def _missing(key: str, **action: Json) -> dict[str, Json]:
    rule = bare_rule("Web")
    held = rule["action"]
    assert is_dict(held)
    del held[key]
    held.update(action)
    return rule


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize(
    "rule",
    [
        _missing("QoS"),
        _missing(
            "edge2EdgeRouteAction",
            edge2CloudRouteAction={"routePolicy": "direct", "routeCfg": {}},
        ),
    ],
    ids=["no QoS", "no edge route action"],
)
def test_the_export_of_a_rule_missing_an_object_reads_back_as_no_change(
    scope: Scope, rule: dict[str, Json]
) -> None:
    held = qos(rule)
    after = target(QOS, named(QOS, held, scope), held, ctx=Context(scope))
    assert diff(QOS, held, after, scope) == ()


type Steps = tuple[str, ...]
type Added = tuple[Scope, Place, dict[str, Json]]


def template_leaves(value: Json, steps: Steps = ()) -> Iterator[tuple[Steps, Json]]:
    if is_dict(value) and value:
        for key, below in value.items():
            yield from template_leaves(below, (*steps, key))
    else:
        yield steps, value


def owned_below(place: Place, steps: Steps, scope: Scope) -> bool:
    here = place
    for step in steps:
        found = cast("Object", here.node).by_key(step)
        if found is None:
            return False
        there = field_place(here, found)
        if is_owned(there, scope):
            return True
        inner = node_objects(found.node)
        if len(inner) != 1:
            return False
        here = Place(there.path, inner[0], found)
    return False


def kept_by_template(
    place: Place, scope: Scope, stated: dict[str, Json]
) -> list[tuple[Steps, Json]]:
    obj = cast("Object", place.node)
    row = templates.declaration(templates.TABLE, place, scope)
    assert row is not None
    template = templates.loaded(row.file)
    switched = held_at(obj, stated, template.switch)
    if isinstance(switched, Absent):
        switched = held_at(obj, template.rule, template.switch)
    dropped = template.drops.get(switched, ()) if isinstance(switched, str) else ()
    return [
        (steps, value)
        for steps, value in template_leaves(template.rule)
        if not owned_below(place, steps, scope)
        and not any(steps[: len(d)] == d for d in dropped)
        and isinstance(held_at(obj, stated, steps), Absent)
        and steps != ("name",)
    ]


def thinned(value: Json, rng: Chooser) -> Json:
    if not is_dict(value) or not value:
        return value
    keys = [key for key in value if chance(rng, 0.5)]
    return {key: thinned(value[key], rng) for key in keys}


@st.composite
def added_items(draw: st.DrawFn) -> Added:
    rng = draw(st.randoms(use_true_random=False))
    scope, place = rng.choice(
        [
            (PROFILE_QOS, qos_place()),
            (EDGE_QOS, qos_place()),
            (PROFILE_FW, firewall_place()),
            (EDGE_FW, firewall_place()),
        ]
    )
    stated = thinned(generate(place.node, rng, max_depth=4), rng)
    assert is_dict(stated)
    return scope, place, stated


def added_by_reading(
    scope: Scope, place: Place, stated: dict[str, Json]
) -> Json | None:
    stated = {k: v for k, v in stated.items() if k != "name"}
    qos_rule = place.node is QOS_RULE
    path = RULES if qos_rule else OUTBOUND
    stored_value = qos() if qos_rule else STORED_FIREWALL
    root = QOS if qos_rule else FIREWALL
    document = nest(path, {"Added": {"_op": "add", **stated}})
    try:
        read = read_document(root, document, stored_value, ctx=Context(scope)).value
    except DocumentError:
        return None
    (found,) = rules_of(read) if qos_rule else outbound_of(read)
    return found


@PROPERTY_SETTINGS
@given(added_items())
def test_k4_an_added_item_holds_every_template_key_the_document_does_not_state(
    case: Added,
) -> None:
    scope, place, stated = case
    expected = kept_by_template(place, scope, stated)
    found = added_by_reading(scope, place, stated)
    if found is None:
        event("added item refused")
        reject()
    event(f"list: {scope.module} {scope.layer}")
    event(f"template keys held: {min(len(expected), 20)}")
    assert k4_missing(place, expected, found) == []


def k4_missing(
    place: Place, expected: list[tuple[Steps, Json]], found: Json
) -> list[tuple[Steps, Json]]:
    obj = cast("Object", place.node)
    return [
        (steps, value)
        for steps, value in expected
        if not same_json(held_at(obj, found, steps), value)
    ]


def test_k4_finds_a_reading_that_drops_a_template_key() -> None:
    place = qos_place()
    stated: dict[str, Json] = {"match": {"dscp": 5}}
    expected = kept_by_template(place, PROFILE_QOS, stated)
    found = added_by_reading(PROFILE_QOS, place, stated)
    assert is_dict(found)
    assert k4_missing(place, expected, found) == []
    action = found["action"]
    assert is_dict(action)
    del action["routeType"]
    assert k4_missing(place, expected, found) == [(("action", "routeType"), "edge2Any")]


@pytest.mark.parametrize("scope", SCOPES)
def test_k2_a_flag_row_half_held_and_half_absent_is_not_stated(scope: Scope) -> None:
    held = bare_rule("Web")
    action = held["action"]
    assert is_dict(action)
    action["userDisableConditionalBh"] = True
    action["edge2CloudRouteAction"] = {"routePolicy": "direct", "routeCfg": {}}
    assert "conditional_backhaul" not in exported_rule(scope, held)
    document = nest(RULES, {"Web": {"conditional_backhaul": False}})
    after = target(QOS, document, qos(held), ctx=Context(scope))
    (found,) = rules_of(after)
    assert held_at(QOS_RULE, found, ("action", "allowConditionalBh")) is False
