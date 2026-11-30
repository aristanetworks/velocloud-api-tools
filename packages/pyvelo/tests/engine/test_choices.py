import ast

import pytest
from hypothesis import given
from pyvelo.engine import choices
from pyvelo.engine.diff import diff
from pyvelo.engine.document import Context, DocumentError, nest, read_document
from pyvelo.engine.grammar import parse, unparse
from pyvelo.engine.json import ABSENT, Absent, Json, copy_json, is_dict, same_json
from pyvelo.engine.places import Scope

from .document_support import (
    EDGE_QOS,
    PROFILE_QOS,
    QOS,
    RULES,
    over,
    qos,
    qos_rule_place,
    rules_of,
)
from .strategies import PROPERTY_SETTINGS, choice_cases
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
def test_a_stated_tag_wins_over_the_fill(scope: Scope) -> None:
    body: dict[str, Json] = {
        **MULTIPATH,
        "action": {"edge2CloudRouteAction": {"linkOuterDscpTag": "CS1"}},
    }
    added = added_qos(scope, body)
    assert tags(added) == ("CS0", "CS0", "CS1")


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


@pytest.mark.parametrize("value", [None, 3, ["direct"], {"direct": {}}])
def test_a_choice_that_is_not_a_text_is_invalid(value: Json) -> None:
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
def test_k1_a_choice_reads_as_its_row(case: tuple[Scope, Json, Json, Json]) -> None:
    scope, held, document, expanded = case
    ctx = Context(scope)
    first = attempt(document, held, ctx)
    second = attempt(expanded, held, ctx)
    assert (first is None) == (second is None)
    assert first is None or same_json(first, second)


def attempt(document: Json, held: Json, ctx: Context) -> Json | None:
    try:
        return read_document(QOS, document, held, ctx=ctx).value
    except DocumentError:
        return None
