import uuid
from typing import Any, cast

import pytest
from hypothesis import event, given
from hypothesis import strategies as st
from pyvelo.core.identity import NetworkServiceIdentity, SegmentIdentity
from pyvelo.engine import choices, pairing, repairs
from pyvelo.engine.configuration import Unit, plan_configuration
from pyvelo.engine.contracts import ModuleStep, plan_row
from pyvelo.engine.diff import diff
from pyvelo.engine.document import (
    Context,
    DocumentError,
    Reading,
    compose,
    document,
    named,
    nest,
    plan_edits,
    read_document,
    target,
)
from pyvelo.engine.facts import Facts, HubServiceFact, SegmentFact
from pyvelo.engine.findings import refusals
from pyvelo.engine.grammar import parse, unparse
from pyvelo.engine.json import Absent, Json, copy_json, is_dict, same_json
from pyvelo.engine.paths import FieldStep, ItemStep
from pyvelo.engine.places import Scope
from pyvelo.engine.roles import RoleKey
from pyvelo.engine.schedule import Plan
from pyvelo.engine.templates import held_at

from .backhaul_support import (
    CSS,
    GLOBAL,
    H1,
    H2,
    H3,
    NAMES,
    NSD_NAMES,
    SERVED,
    SERVICES,
    VE,
    WSS,
    Names,
    Services,
    context,
    route_config,
)
from .document_support import (
    EDGE_QOS,
    PROFILE_QOS,
    QOS,
    QOS_RULE,
    ROUTES,
    RULES,
    over,
    profile_for,
    qos,
    qos_rule_place,
    rules_of,
)
from .laws import judged
from .rows import leaf_steps, with_value
from .strategies import PROPERTY_SETTINGS
from .test_choices import with_tags
from .test_templates import template_of

SCOPES = [PROFILE_QOS, EDGE_QOS]
HUBS: Json = {"backhaul": {"hubs": ["h1", "h2"]}}
CLOUD_SS: Json = {"backhaul": {"cloud_security_service": "zs"}}
WEB_SS: Json = {"backhaul": {"web_security": "wss"}}
TARGETS = [HUBS, CLOUD_SS, WEB_SS]
CLOUD = "action.edge2CloudRouteAction"
AUTO = f"{CLOUD}.routeCfg.backhaulEdgesAutoSelection"


def at(value: Json, dotted: str) -> Json:
    found: Json = value
    for step in dotted.split("."):
        found = found.get(step) if is_dict(found) else None
    return found


def web(body: Json) -> Json:
    return nest(RULES, {"Web": body})


def reading_of(
    scope: Scope,
    held: dict[str, Json] | None,
    body: dict[str, Json],
    ctx: Context | None = None,
) -> Reading:
    operation = {} if held is not None else {"_op": "add"}
    found = qos(*([] if held is None else [held]))
    return read_document(
        QOS, web({**operation, **body}), found, ctx=ctx or context(scope)
    )


def read_rule(
    scope: Scope, held: dict[str, Json] | None, body: dict[str, Json]
) -> dict[str, Json]:
    (found,) = rules_of(reading_of(scope, held, body).value)
    assert is_dict(found)
    return found


def refusal(
    scope: Scope,
    held: dict[str, Json] | None,
    body: dict[str, Json],
    ctx: Context | None = None,
) -> DocumentError:
    with pytest.raises(DocumentError) as caught:
        _ = reading_of(scope, held, body, ctx)
    return caught.value


def backhauled(scope: Scope, value: Json, **more: Json) -> dict[str, Json]:
    body: dict[str, Json] = {"match": {"appid": 5}, "network_service": value, **more}
    return read_rule(scope, None, body)


def direct(scope: Scope) -> dict[str, Json]:
    return read_rule(scope, None, {"match": {"appid": 5}, "network_service": "direct"})


def routes(rule: Json) -> tuple[Json, ...]:
    return tuple(at(rule, f"action.{route}.routePolicy") for route in ROUTES)


def tags(rule: Json) -> tuple[Json, ...]:
    return tuple(at(rule, f"action.{route}.linkOuterDscpTag") for route in ROUTES)


@pytest.mark.parametrize("scope", SCOPES)
def test_k4_a_new_hub_backhaul_rule_holds_the_template_and_its_row(
    scope: Scope,
) -> None:
    document_ = web({"_op": "add", "network_service": HUBS})
    value = read_document(QOS, document_, qos(), ctx=context(scope)).value
    (added,) = rules_of(value)
    expected = over(
        template_of(qos_rule_place(), scope),
        {
            "name": "Web",
            "action": {
                "routeType": "edge2Cloud",
                "edge2EdgeRouteAction": {"routePolicy": "auto", "routeCfg": {}},
                "edge2DataCenterRouteAction": {"routePolicy": "auto", "routeCfg": {}},
                "edge2CloudRouteAction": {
                    "routePolicy": "backhaul",
                    "routeCfg": route_config(HUBS),
                },
            },
        },
    )
    for route in ROUTES:
        found = at(expected, f"action.{route}")
        assert is_dict(found)
        found["linkOuterDscpTag"] = "CS0"
    assert added == expected
    assert at(added, f"{CLOUD}.routeCfg") == {
        "type": "edge",
        "bypassGateway": False,
        "backhaulEdgesAutoSelection": False,
        "backhaulEdges": [
            {
                "type": "edgeHub",
                "logicalId": str(SERVED[hub.logical_id]),
                "edgeLogicalId": str(hub.logical_id),
                "edgeId": hub.edge_id,
                "name": hub.name,
            }
            for hub in (H1, H2)
        ],
    }


@pytest.mark.parametrize("scope", SCOPES)
def test_a_cloud_security_service_target_writes_its_id_and_name(scope: Scope) -> None:
    added = backhauled(scope, CLOUD_SS)
    assert at(added, f"{CLOUD}.routeCfg") == {
        "type": "cloudSecurityService",
        "logicalId": str(CSS.logical_id),
        "name": "zs",
        "bypassGateway": False,
    }
    assert routes(added) == ("auto", "auto", "backhaul")
    assert tags(added) == ("CS0", "CS0", "CS0")


@pytest.mark.parametrize("scope", SCOPES)
def test_a_web_security_target_writes_its_type(scope: Scope) -> None:
    added = backhauled(scope, WEB_SS)
    assert at(added, f"{CLOUD}.routeCfg") == {
        "type": "wssIntegration",
        "logicalId": str(WSS.logical_id),
        "name": "wss",
        "bypassGateway": False,
    }


@pytest.mark.parametrize("scope", SCOPES)
def test_the_alias_of_a_target_is_the_target(scope: Scope) -> None:
    alias: Json = {"backhaul": {"cloudSecurityService": "zs"}}
    assert backhauled(scope, alias) == backhauled(scope, CLOUD_SS)


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize("first", TARGETS)
@pytest.mark.parametrize("then", ["direct", "multipath", *TARGETS])
def test_a_switch_leaves_nothing_of_the_old_target(
    scope: Scope, first: Json, then: Json
) -> None:
    held = backhauled(scope, first)
    body: dict[str, Json] = {"network_service": then}
    if then in (CLOUD_SS, WEB_SS):
        body["match"] = {"ipVersion": "IPv4"}
    after = read_rule(scope, held, body)
    fresh = {} if isinstance(then, str) else route_config(then)
    assert at(after, f"{CLOUD}.routeCfg") == fresh
    assert at(after, "action.edge2EdgeRouteAction.routeCfg") == {}
    assert at(after, "action.edge2DataCenterRouteAction.routeCfg") == {}
    assert routes(after) == (
        "auto",
        "auto",
        {"direct": "direct", "multipath": "gateway"}.get(str(then), "backhaul"),
    )


@pytest.mark.parametrize("scope", SCOPES)
def test_a_hub_backhaul_rule_switched_to_direct_has_an_empty_route_config(
    scope: Scope,
) -> None:
    held = backhauled(scope, HUBS)
    after = read_rule(scope, held, {"network_service": "direct"})
    assert at(after, f"{CLOUD}.routeCfg") == {}
    assert tags(after) == tags(held)


@pytest.mark.parametrize("scope", SCOPES)
def test_direct_keeps_a_stored_tag(scope: Scope) -> None:
    held = with_tags(backhauled(scope, HUBS), "CS1")
    after = read_rule(scope, held, {"network_service": "direct"})
    assert tags(after) == ("CS1", "CS1", "CS1")


@pytest.mark.parametrize("scope", SCOPES)
def test_a_switch_from_direct_to_a_target_fills_the_tags(scope: Scope) -> None:
    body: dict[str, Json] = {
        "match": {"destination": "internet"},
        "network_service": HUBS,
    }
    after = read_rule(scope, direct(scope), body)
    assert tags(after) == ("CS0", "CS0", "CS0")
    assert at(after, "action.routeType") == "edge2Cloud"


@pytest.mark.parametrize("scope", SCOPES)
def test_a_stated_tag_beside_a_target_wins_over_the_fill(scope: Scope) -> None:
    body: dict[str, Json] = {
        "network_service": CLOUD_SS,
        "action": {"edge2CloudRouteAction": {"linkOuterDscpTag": "CS1"}},
    }
    assert tags(read_rule(scope, None, body)) == ("CS0", "CS0", "CS1")


@pytest.mark.parametrize("scope", SCOPES)
def test_conditional_backhaul_beside_a_cloud_security_service_sets_both_flags(
    scope: Scope,
) -> None:
    body: dict[str, Json] = {
        "network_service": CLOUD_SS,
        "conditional_backhaul": True,
    }
    added = read_rule(scope, None, body)
    assert at(added, "action.allowConditionalBh") is True
    assert at(added, "action.userDisableConditionalBh") is False


@pytest.mark.parametrize("scope", SCOPES)
def test_conditional_backhaul_alone_over_a_stored_cloud_security_rule_is_accepted(
    scope: Scope,
) -> None:
    held = backhauled(scope, CLOUD_SS)
    after = read_rule(scope, held, {"conditional_backhaul": False})
    assert at(after, "action.allowConditionalBh") is False


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize("value", [HUBS, WEB_SS])
def test_conditional_backhaul_beside_hubs_or_web_security_is_unsupported(
    scope: Scope, value: Json
) -> None:
    body: dict[str, Json] = {"network_service": value, "conditional_backhaul": True}
    error = refusal(scope, None, body)
    assert error.rule == "choice_unsupported"
    assert error.data["choice"] == "conditional_backhaul"
    held = backhauled(scope, value)
    assert (
        refusal(scope, held, {"conditional_backhaul": True}).rule
        == "choice_unsupported"
    )


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize(
    ("field", "value"),
    [
        ({"edge2CloudRouteAction": {"routePolicy": "direct"}}, f"{CLOUD}.routePolicy"),
        ({"edge2CloudRouteAction": {"routeCfg": {"name": "x"}}}, f"{CLOUD}.routeCfg"),
        (
            {"edge2EdgeRouteAction": {"routeCfg": {"name": "x"}}},
            "action.edge2EdgeRouteAction.routeCfg",
        ),
    ],
)
def test_a_target_beside_a_field_its_row_sets_is_refused(
    scope: Scope, field: Json, value: str
) -> None:
    body: dict[str, Json] = {"network_service": HUBS, "action": field}
    error = refusal(scope, None, body)
    assert error.rule == "choice_and_field"
    assert error.data == {"choice": "network_service", "field": value}


@pytest.mark.parametrize("scope", SCOPES)
def test_hubs_auto_is_deprecated(scope: Scope) -> None:
    error = refusal(scope, None, {"network_service": {"backhaul": {"hubs": "auto"}}})
    assert error.rule == "deprecated"
    assert error.data == {"form": "hubs: auto", "instead": "hubs: [names]"}


def with_auto(rule: dict[str, Json], *, value: bool) -> dict[str, Json]:
    held = copy_json(rule)
    cfg = at(held, f"{CLOUD}.routeCfg")
    assert is_dict(cfg)
    cfg["backhaulEdgesAutoSelection"] = value
    return held


AUTO_FIELD: dict[str, Json] = {
    "action": {
        "edge2CloudRouteAction": {"routeCfg": {"backhaulEdgesAutoSelection": True}}
    }
}


@pytest.mark.parametrize("scope", SCOPES)
def test_stating_auto_selection_over_a_stored_false_is_deprecated(scope: Scope) -> None:
    held = backhauled(scope, HUBS)
    error = refusal(scope, held, AUTO_FIELD)
    assert error.rule == "deprecated"
    assert error.data == {"form": "hubs: auto", "instead": "hubs: [names]"}
    assert refusal(scope, None, AUTO_FIELD).rule == "deprecated"


@pytest.mark.parametrize("scope", SCOPES)
def test_stating_auto_selection_over_a_stored_true_is_no_change(scope: Scope) -> None:
    held = with_auto(backhauled(scope, HUBS), value=True)
    reading = reading_of(scope, held, AUTO_FIELD)
    assert plan_edits(QOS, qos(held), reading, scope) == ()


@pytest.mark.parametrize("scope", SCOPES)
def test_a_stored_rule_with_auto_selection_is_reported_for_repair(
    scope: Scope,
) -> None:
    held = with_auto(backhauled(scope, HUBS), value=True)
    plan = plan_row("QOS", qos(held), web({"priority": "high"}), context(scope))
    (repair,) = plan.repairs
    assert repair.kind == "hubs_auto"
    assert repair.reason == {"hubs": ["h1", "h2"]}
    fix: dict[str, Json] = {"network_service": HUBS}
    assert repair.fix == web(fix)
    fixed = reading_of(scope, held, fix)
    edits = plan_edits(QOS, qos(held), fixed, scope)
    assert [e.path.steps[-1] for e in edits] == [
        FieldStep("backhaulEdgesAutoSelection")
    ]
    (after,) = rules_of(fixed.value)
    assert at(after, AUTO) is False
    assert at(after, f"{CLOUD}.routeCfg.backhaulEdges") == at(
        held, f"{CLOUD}.routeCfg.backhaulEdges"
    )


@pytest.mark.parametrize("scope", SCOPES)
def test_a_rule_with_auto_selection_is_not_held_as_the_choice(scope: Scope) -> None:
    held = with_auto(backhauled(scope, HUBS), value=True)
    place = qos_rule_place()
    assert "network_service" not in choices.held(place, scope, held)
    (shown,) = rules_of(named(QOS, qos(held), scope, profile=profile_for(scope)))
    assert "network_service" not in cast("dict[str, Json]", shown)


@pytest.mark.parametrize("scope", SCOPES)
def test_a_hub_with_no_service_in_the_segment_is_refused(scope: Scope) -> None:
    ctx = Context(scope, names=NAMES, route_services=Services({}))
    error = refusal(scope, None, {"network_service": HUBS}, ctx)
    assert error.rule == "names"
    assert error.data == {"identity": "HubService", "name": "h1"}
    elsewhere = Context(scope, names=NAMES, route_services=Services(SERVED, 7))
    assert refusal(scope, None, {"network_service": HUBS}, elsewhere).rule == "names"


@pytest.mark.parametrize("scope", SCOPES)
def test_an_unknown_hub_is_refused_naming_the_identity(scope: Scope) -> None:
    body: dict[str, Json] = {"network_service": {"backhaul": {"hubs": ["h1", "nope"]}}}
    error = refusal(scope, None, body)
    assert error.rule == "names"
    assert error.data["identity"] == "HubIdentity"
    assert error.data["text"] == "nope"


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize(
    "value",
    [
        {"backhaul": {"cloud_security_service": "wss"}},
        {"backhaul": {"web_security": "zs"}},
        {"backhaul": {"cloud_security_service": "missing"}},
    ],
)
def test_a_name_held_only_by_another_type_is_refused(scope: Scope, value: Json) -> None:
    error = refusal(scope, None, {"network_service": value})
    assert error.rule == "names"
    assert error.data["identity"] == "NetworkServiceIdentity"
    wanted = next(iter(cast("dict[str, dict[str, str]]", value)["backhaul"]))
    assert error.data["types"] == (
        ["cloudSecurityService", "nvsViaEdgeService"]
        if wanted == "cloud_security_service"
        else ["wssIntegration"]
    )


@pytest.mark.parametrize("scope", SCOPES)
def test_a_name_is_matched_exactly_then_folded_and_an_id_is_accepted(
    scope: Scope,
) -> None:
    for text in ("ZS", "zs", str(CSS.logical_id)):
        found = backhauled(scope, {"backhaul": {"cloud_security_service": text}})
        assert at(found, f"{CLOUD}.routeCfg.name") == "zs"


@pytest.mark.parametrize("scope", SCOPES)
def test_with_no_names_a_target_is_refused_as_names(scope: Scope) -> None:
    for value in TARGETS:
        error = refusal(scope, None, {"network_service": value}, Context(scope))
        assert error.rule == "names"


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize("value", TARGETS)
def test_stating_the_held_target_offline_changes_nothing(
    scope: Scope, value: Json
) -> None:
    held = backhauled(scope, value)
    reading = read_document(
        QOS, web({"network_service": value}), qos(held), ctx=Context(scope)
    )
    assert plan_edits(QOS, qos(held), reading, scope) == ()


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize("value", TARGETS)
def test_the_export_of_a_stored_target_rule_is_the_choice_by_stored_names(
    scope: Scope, value: Json
) -> None:
    held = backhauled(scope, value)
    (shown,) = rules_of(named(QOS, qos(held), scope, profile=profile_for(scope)))
    assert is_dict(shown)
    assert shown["network_service"] == value
    assert "action" not in shown or CLOUD.rpartition(".")[2] not in cast(
        "dict[str, Json]", shown["action"]
    )
    ctx = Context(scope, profile=profile_for(scope))
    reading = read_document(
        QOS,
        named(QOS, qos(held), scope, profile=ctx.profile),
        qos(held),
        ctx=ctx,
    )
    assert plan_edits(QOS, qos(held), reading, scope) == ()


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize("value", TARGETS)
def test_a_rule_in_another_layout_is_exported_as_fields(
    scope: Scope, value: Json
) -> None:
    held = backhauled(scope, value)
    cloud = at(held, CLOUD)
    assert is_dict(cloud)
    cloud["routePolicy"] = "gateway"
    held["action"] = {
        **cast("dict[str, Json]", held["action"]),
        "routeType": "edge2Any",
    }
    (shown,) = rules_of(named(QOS, qos(held), scope, profile=profile_for(scope)))
    assert is_dict(shown)
    assert "network_service" not in shown
    assert at(shown, f"{CLOUD}.routeCfg") != {}


@pytest.mark.parametrize("scope", SCOPES)
def test_a_rule_without_a_tag_is_not_held_as_a_target(scope: Scope) -> None:
    held = with_tags(backhauled(scope, HUBS), None)
    (shown,) = rules_of(named(QOS, qos(held), scope, profile=profile_for(scope)))
    assert is_dict(shown)
    assert "network_service" not in shown


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize("value", TARGETS)
def test_the_document_of_a_direct_to_target_edit_is_the_choice(
    scope: Scope, value: Json
) -> None:
    before, after = direct(scope), backhauled(scope, value)
    edits = diff(QOS, qos(before), qos(after), scope)
    (body,) = nested_rules(document(QOS, edits, qos(before), scope)).values()
    match: dict[str, Json] = {"destination": "internet"}
    if value in (CLOUD_SS, WEB_SS):
        match["ipVersion"] = "IPv4"
    assert body == {"match": match, "network_service": value}


def nested_rules(doc: Json) -> dict[str, Json]:
    segments = cast("dict[str, Json]", cast("dict[str, Json]", doc)["segments"])
    (segment,) = segments.values()
    return cast("dict[str, Json]", cast("dict[str, Json]", segment)["rules"])


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize("value", TARGETS)
def test_a_written_target_choice_reads_back_to_the_same_rule(
    scope: Scope, value: Json
) -> None:
    before, after = direct(scope), backhauled(scope, value)
    edits = diff(QOS, qos(before), qos(after), scope)
    written = document(QOS, edits, qos(before), scope)
    again = target(QOS, written, qos(before), ctx=context(scope))
    assert diff(QOS, qos(after), again, scope) == ()


def test_a_later_target_over_an_earlier_direct_is_the_later_choice() -> None:
    composed = compose(
        QOS, web({"network_service": "direct"}), web({"network_service": HUBS})
    )
    assert composed == web({"network_service": HUBS})


def test_a_later_target_over_earlier_fields_of_its_row_clears_them() -> None:
    first = web({"action": {"edge2CloudRouteAction": {"routeCfg": {}}}})
    composed = compose(QOS, first, web({"network_service": HUBS}))
    assert composed == web({"network_service": HUBS})


def test_a_later_route_type_beside_an_earlier_target_composes_to_both() -> None:
    later: Json = {"action": {"routeType": "edge2Cloud"}}
    composed = compose(QOS, web({"network_service": HUBS}), web(later))
    assert composed == web({"network_service": HUBS, **cast("dict[str, Json]", later)})


@pytest.mark.parametrize(
    "later",
    [
        {"action": {"edge2CloudRouteAction": {"routePolicy": "direct"}}},
        {"action": {"edge2CloudRouteAction": {"routeCfg": {"name": "x"}}}},
    ],
)
def test_a_later_field_of_an_earlier_target_row_is_refused(later: Json) -> None:
    with pytest.raises(DocumentError) as caught:
        _ = compose(QOS, web({"network_service": HUBS}), web(later))
    assert caught.value.rule == "compose"


def test_a_later_field_beside_an_earlier_held_choice_is_not_refused() -> None:
    later: Json = {"action": {"edge2CloudRouteAction": {"linkInnerDscpTag": "CS1"}}}
    composed = compose(QOS, web({"network_service": HUBS}), web(later))
    assert is_dict(composed)


LAYOUTS = ("direct", "multipath", "hubs", "css", "web", "fields")


@st.composite
def stored_rules(draw: st.DrawFn, scope: Scope) -> dict[str, Json]:
    kind = draw(st.sampled_from(LAYOUTS))
    base = direct(scope)
    if kind == "hubs":
        listed = draw(
            st.lists(st.sampled_from(("h1", "h2")), min_size=1, max_size=2, unique=True)
        )
        held = backhauled(scope, {"backhaul": {"hubs": cast("list[Json]", listed)}})
    elif kind == "css":
        held = backhauled(scope, CLOUD_SS)
    elif kind == "web":
        held = backhauled(scope, WEB_SS)
    elif kind == "multipath":
        held = read_rule(
            scope, None, {"match": {"appid": 5}, "network_service": "multipath"}
        )
    else:
        held = base
    if kind == "fields":
        cloud = at(held, CLOUD)
        assert is_dict(cloud)
        cloud["routePolicy"] = draw(st.sampled_from(("gateway", "backhaul")))
    if draw(st.booleans()):
        held = with_tags(held, draw(st.sampled_from((None, "CS0", "CS1"))))
    return held


@st.composite
def stated_targets(draw: st.DrawFn) -> Json:
    return draw(
        st.sampled_from(
            (
                HUBS,
                {"backhaul": {"hubs": ["h2"]}},
                {"backhaul": {"hubs": ["h2", "h1"]}},
                CLOUD_SS,
                WEB_SS,
                "direct",
                "multipath",
            )
        )
    )


def attempt(doc: Json, held: Json, ctx: Context) -> Json | None:
    try:
        return read_document(QOS, doc, held, ctx=ctx).value
    except DocumentError:
        return None


def expanded_row(scope: Scope, held: dict[str, Json], value: Json) -> dict[str, Json]:
    row = choices.declared(qos_rule_place(), scope)["network_service"][
        choices.value_text(value)
    ]
    expanded: dict[str, Json] = {}
    for steps, found in leaf_steps(row.sets):
        expanded = with_value(QOS_RULE, expanded, steps, found)
    if not isinstance(value, str):
        expanded = with_value(QOS_RULE, expanded, row.target_at, route_config(value))
    for steps, found in leaf_steps(row.fills):
        was = held_at(QOS_RULE, held, steps)
        if was is None or isinstance(was, Absent):
            expanded = with_value(QOS_RULE, expanded, steps, found)
    return expanded


@PROPERTY_SETTINGS
@given(st.sampled_from(SCOPES), st.data())
def test_k1_a_target_choice_reads_as_its_row(scope: Scope, data: st.DataObject) -> None:
    held = data.draw(stored_rules(scope))
    value = data.draw(stated_targets())
    cleared = copy_json(held)
    cloud = at(cleared, CLOUD)
    assert is_dict(cloud)
    cloud["routeCfg"] = (
        {} if isinstance(value, str) else with_flags_only(route_config(value))
    )
    first = attempt(web({"network_service": value}), qos(held), context(scope))
    event(f"stated: {choices.value_text(value)}, refused: {first is None}")
    judged()
    if outside(held, value):
        assert first is None
        return
    second = attempt(
        web(expanded_row(scope, held, value)), qos(cleared), Context(scope)
    )
    assert (first is None) == (second is None)
    assert first is None or same_json(first, second)


def outside(held: dict[str, Json], value: Json) -> bool:
    if isinstance(value, str):
        return False
    if at(held, "action.routeType") != "edge2Cloud":
        return True
    needs_ipv4 = value in (CLOUD_SS, WEB_SS)
    return needs_ipv4 and at(held, "match.ipVersion") != "IPv4"


def with_flags_only(cfg: dict[str, Json]) -> dict[str, Json]:
    keep = ("type", "bypassGateway", "backhaulEdgesAutoSelection")
    return {k: v for k, v in cfg.items() if k in keep}


def says_and_changes(
    scope: Scope, rule: dict[str, Json], value: Json
) -> tuple[bool, bool]:
    held = qos({**rule, "name": "Web"})
    (shown,) = rules_of(named(QOS, held, scope, profile=profile_for(scope)))
    assert is_dict(shown)
    said = shown.get("network_service") == value
    try:
        after = target(QOS, web({"network_service": value}), held, ctx=context(scope))
        return said, diff(QOS, held, after, scope) == ()
    except DocumentError:
        return said, False


@PROPERTY_SETTINGS
@given(st.sampled_from(SCOPES), st.data())
def test_k2_the_export_states_a_target_exactly_when_stating_it_changes_nothing(
    scope: Scope, data: st.DataObject
) -> None:
    held = data.draw(stored_rules(scope))
    value = data.draw(stated_targets())
    said, nothing = says_and_changes(scope, held, value)
    event(f"states it: {said}, changes nothing: {nothing}")
    judged()
    assert said == nothing


@PROPERTY_SETTINGS
@given(st.sampled_from(SCOPES), st.data())
def test_k2_the_export_of_a_target_rule_reads_back_offline_as_no_change(
    scope: Scope, data: st.DataObject
) -> None:
    held = qos(data.draw(stored_rules(scope)))
    ctx = Context(scope, profile=profile_for(scope))
    exported = named(QOS, held, scope, profile=ctx.profile)
    reading = read_document(QOS, exported, held, ctx=ctx)
    judged()
    assert plan_edits(QOS, held, reading, scope) == ()


def test_the_declared_names_table_serves_both_hubs() -> None:
    assert Names().identities(type(H1)) == []
    assert SERVICES.hub_service(0, str(H1.logical_id)) == str(SERVED[H1.logical_id])
    assert SERVICES.hub_service(1, str(H1.logical_id)) is None
    assert SERVICES.hub_service(0, str(H2.logical_id)) is not None


def test_a_target_choice_prints_as_it_was_stated() -> None:
    document_ = web(
        {
            "_op": "add",
            "networkService": {"backhaul": {"cloudSecurityService": "zs"}},
        }
    )
    assert unparse(parse(QOS, document_, EDGE_QOS)) == document_


def with_name(rule: dict[str, Json], name: str) -> dict[str, Json]:
    return {**rule, "name": name}


def auto_rule(scope: Scope) -> dict[str, Json]:
    return with_name(with_auto(backhauled(scope, HUBS), value=True), "Auto")


def other_rule(scope: Scope) -> dict[str, Json]:
    return with_name(direct(scope), "Other")


@pytest.mark.parametrize("scope", SCOPES)
def test_a_stored_auto_rule_is_reported_when_the_document_names_another_rule(
    scope: Scope,
) -> None:
    held = qos(auto_rule(scope), other_rule(scope))
    document_ = nest(RULES, {"Other": {"priority": "high"}})
    plan = plan_row("QOS", held, document_, context(scope))
    assert plan.changed
    (repair,) = plan.repairs
    assert repair.kind == "hubs_auto"
    assert repair.reason == {"hubs": ["h1", "h2"]}


@pytest.mark.parametrize("scope", SCOPES)
def test_a_stored_auto_rule_is_reported_with_no_document(scope: Scope) -> None:
    held = qos(auto_rule(scope), other_rule(scope), with_name(direct(scope), "Third"))
    plan = plan_row("QOS", held, {}, context(scope))
    assert not plan.changed
    (repair,) = plan.repairs
    assert repair.reason == {"hubs": ["h1", "h2"]}
    assert repair.path.steps[-1] == ItemStep("Auto")


@pytest.mark.parametrize("scope", SCOPES)
def test_every_stored_auto_rule_is_reported_once(scope: Scope) -> None:
    second = with_name(auto_rule(scope), "Again")
    held = qos(auto_rule(scope), second)
    plan = plan_row(
        "QOS", held, nest(RULES, {"Auto": {"priority": "low"}}), context(scope)
    )
    assert [r.kind for r in plan.repairs] == ["hubs_auto", "hubs_auto"]


@pytest.mark.parametrize("scope", SCOPES)
def test_a_rule_that_does_not_hold_auto_selection_is_not_reported(scope: Scope) -> None:
    held = qos(with_name(backhauled(scope, HUBS), "Hubs"), other_rule(scope))
    plan = plan_row("QOS", held, {}, context(scope))
    assert plan.repairs == ()


@pytest.mark.parametrize("scope", SCOPES)
def test_an_auto_entry_with_no_name_is_reported_with_no_names_to_fix_by(
    scope: Scope,
) -> None:
    held = auto_rule(scope)
    entries = at(held, f"{CLOUD}.routeCfg.backhaulEdges")
    assert isinstance(entries, list)
    first = entries[0]
    assert is_dict(first)
    del first["name"]
    plan = plan_row("QOS", qos(held), {}, context(scope))
    (repair,) = plan.repairs
    assert repair.reason == {"hubs": [None, "h2"]}
    assert repair.fix is None


def broken(
    scope: Scope, value: Json, damage: dict[str, Json | None]
) -> dict[str, Json]:
    held = backhauled(scope, value)
    cfg = at(held, f"{CLOUD}.routeCfg")
    assert is_dict(cfg)
    for key, found in damage.items():
        if found is None:
            del cfg[key]
        else:
            cfg[key] = found
    return held


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize(
    ("value", "damage"),
    [
        (CLOUD_SS, {"logicalId": None}),
        (WEB_SS, {"logicalId": None}),
        (CLOUD_SS, {"backhaulEdges": []}),
        (CLOUD_SS, {"extra": 1}),
        (HUBS, {"logicalId": "x"}),
        (HUBS, {"backhaulEdges": []}),
    ],
)
def test_a_target_whose_route_config_is_not_exact_is_exported_as_fields(
    scope: Scope, value: Json, damage: dict[str, Json | None]
) -> None:
    held = broken(scope, value, damage)
    said, nothing = says_and_changes(scope, held, value)
    assert not said
    assert not nothing
    (shown,) = rules_of(
        named(QOS, qos(with_name(held, "Web")), scope, profile=profile_for(scope))
    )
    assert is_dict(shown)
    assert "network_service" not in shown
    assert at(shown, "action.edge_to_cloud_route_action.route_cfg")


@pytest.mark.parametrize("scope", SCOPES)
def test_a_hub_entry_without_its_edge_is_exported_as_fields(scope: Scope) -> None:
    held = backhauled(scope, HUBS)
    entries = at(held, f"{CLOUD}.routeCfg.backhaulEdges")
    assert isinstance(entries, list)
    first = entries[0]
    assert is_dict(first)
    del first["edgeLogicalId"]
    said, nothing = says_and_changes(scope, held, HUBS)
    assert not said
    assert not nothing


@pytest.mark.parametrize("scope", SCOPES)
def test_restating_a_target_over_a_damaged_route_config_repairs_it(
    scope: Scope,
) -> None:
    held = broken(scope, CLOUD_SS, {"logicalId": None, "backhaulEdges": []})
    after = read_rule(scope, held, {"network_service": CLOUD_SS})
    assert at(after, f"{CLOUD}.routeCfg") == route_config(CLOUD_SS)


@pytest.mark.parametrize("scope", SCOPES)
def test_a_repeated_hub_is_invalid(scope: Scope) -> None:
    error = refusal(
        scope, None, {"network_service": {"backhaul": {"hubs": ["h1", "h2", "h1"]}}}
    )
    assert error.rule == "invalid"


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize(
    ("known", "text"),
    [
        ((CSS, NetworkServiceIdentity("zs", uuid.UUID(int=0xC2), 24, CSS.type_)), "zs"),
        (
            (
                NetworkServiceIdentity("Zs", uuid.UUID(int=0xC3), 25, CSS.type_),
                NetworkServiceIdentity("ZS", uuid.UUID(int=0xC4), 26, CSS.type_),
            ),
            "zs",
        ),
    ],
)
def test_two_services_of_the_wanted_type_with_one_name_are_ambiguous(
    scope: Scope, known: tuple[NetworkServiceIdentity, ...], text: str
) -> None:
    ctx = Context(scope, names=Names(H1, *known), route_services=SERVICES)
    value: Json = {"backhaul": {"cloud_security_service": text}}
    error = refusal(scope, None, {"network_service": value}, ctx)
    assert error.rule == "names"
    assert error.data == {"identity": "NetworkServiceIdentity", "ambiguous": text}


@pytest.mark.parametrize("scope", SCOPES)
def test_a_service_of_another_type_with_the_same_name_is_not_ambiguous(
    scope: Scope,
) -> None:
    found = backhauled(scope, CLOUD_SS)
    assert at(found, f"{CLOUD}.routeCfg.logicalId") == str(CSS.logical_id)


@pytest.mark.parametrize("scope", SCOPES)
def test_a_segment_stated_by_name_before_the_names_are_loaded_is_refused_as_names(
    scope: Scope,
) -> None:
    east = SegmentIdentity("East", 3, 11, uuid.UUID(int=0xA2))
    document_: Json = {
        "segments": {
            "East": {
                "_op": "add",
                "segment": {"name": "East"},
                "rules": {"Web": {"_op": "add", "network_service": HUBS}},
            }
        }
    }
    for loaded, identity in ((False, "SegmentIdentity"), (True, "HubService")):
        ctx = Context(
            scope,
            names=Names(H1, H2, H3, GLOBAL, east, loaded=loaded),
            route_services=SERVICES,
        )
        with pytest.raises(DocumentError) as caught:
            _ = read_document(QOS, document_, qos(), ctx=ctx)
        assert caught.value.rule == "names"
        assert caught.value.data["identity"] == identity


def counting_keys(monkeypatch: pytest.MonkeyPatch) -> list[int]:
    calls: list[int] = []
    original = pairing.key_of

    def counted(*args: Any, **kwargs: Any) -> Any:
        calls.append(1)
        return original(*args, **kwargs)

    monkeypatch.setattr(pairing, "key_of", counted)
    return calls


@pytest.mark.parametrize("scope", SCOPES)
def test_the_stored_repairs_of_a_large_module_key_each_list_at_most_once(
    scope: Scope, monkeypatch: pytest.MonkeyPatch
) -> None:
    size = 2000
    plain = direct(scope)
    rules = [with_name(copy_json(plain), f"rule{i}") for i in range(size)]
    held = qos(*rules)
    calls = counting_keys(monkeypatch)
    assert repairs.stored_repairs(QOS, held, scope) == ()
    assert calls == []
    rules[1500] = with_name(auto_rule(scope), "rule1500")
    (repair,) = repairs.stored_repairs(QOS, qos(*rules), scope)
    assert repair.kind == "hubs_auto"
    assert repair.path.steps[-1] == ItemStep("rule1500")
    assert len(calls) <= 2 * size


VIA_EDGE_SS: Json = {"backhaul": {"cloud_security_service": "ve"}}


def via_edge_ctx(scope: Scope, *more: object) -> Context:
    return context(scope, Names(*NSD_NAMES.known, *more))


@pytest.mark.parametrize("scope", SCOPES)
def test_a_cloud_security_service_target_finds_an_nsd_via_edge(scope: Scope) -> None:
    body: dict[str, Json] = {"network_service": VIA_EDGE_SS}
    (rule,) = rules_of(reading_of(scope, None, body, via_edge_ctx(scope)).value)
    assert at(rule, f"{CLOUD}.routeCfg") == {
        "type": "cloudSecurityService",
        "bypassGateway": False,
        "logicalId": str(VE.logical_id),
        "name": "ve",
    }


@pytest.mark.parametrize("scope", SCOPES)
def test_a_name_a_cloud_security_service_and_an_nsd_via_edge_share_is_ambiguous(
    scope: Scope,
) -> None:
    twin = NetworkServiceIdentity("zs", uuid.UUID(int=0xD9), 41, "nvsViaEdgeService")
    error = refusal(
        scope, None, {"network_service": CLOUD_SS}, via_edge_ctx(scope, twin)
    )
    assert (error.rule, error.data) == (
        "names",
        {"identity": "NetworkServiceIdentity", "ambiguous": "zs"},
    )


@pytest.mark.parametrize("scope", SCOPES)
def test_a_stored_rule_to_an_nsd_via_edge_exports_its_name_which_reads_back(
    scope: Scope,
) -> None:
    body: dict[str, Json] = {"network_service": VIA_EDGE_SS}
    (rule,) = rules_of(reading_of(scope, None, body, via_edge_ctx(scope)).value)
    held = qos({**cast("dict[str, Json]", rule), "name": "Web"})
    (shown,) = rules_of(named(QOS, held, scope, profile=profile_for(scope)))
    assert is_dict(shown)
    assert shown["network_service"] == VIA_EDGE_SS
    for ctx in (Context(scope), via_edge_ctx(scope)):
        reading = read_document(
            QOS, named(QOS, held, scope, profile=profile_for(scope)), held, ctx=ctx
        )
        assert plan_edits(QOS, held, reading, scope) == ()
    again = target(
        QOS, web({"network_service": VIA_EDGE_SS}), held, ctx=via_edge_ctx(scope)
    )
    assert diff(QOS, held, again, scope) == ()


PROFILE_CONFIG = 100
EDGE_CONFIG = 555


def _profile_listing_hubs() -> dict[str, Json]:
    descriptor: dict[str, Json] = {
        "segmentId": GLOBAL.segment_id,
        "name": GLOBAL.name,
        "segmentLogicalId": str(GLOBAL.logical_id),
        "type": "REGULAR",
    }
    hubs: list[Json] = [
        {"logicalId": str(h.logical_id), "name": h.name, "type": "edgeHub"}
        for h in (H1, H2)
    ]
    vpn: dict[str, Json] = {
        "enabled": True,
        "edgeToEdgeHub": {"enabled": True, "vpnHubs": hubs},
        "backHaulEdges": list(hubs),
    }
    return {"segments": [{"segment": descriptor, "vpn": vpn}]}


def _profile_roles() -> dict[RoleKey, Json]:
    return {
        RoleKey(str(h.logical_id), PROFILE_CONFIG, GLOBAL.segment_id, role): {
            "hub": str(h.logical_id),
            "kind": "edge",
            "name": h.name,
            "configurationId": PROFILE_CONFIG,
            "segmentId": GLOBAL.segment_id,
            "segmentObjectId": GLOBAL.object_id,
            "role": role,
            "targetId": h.edge_id,
        }
        for h in (H1, H2)
        for role in ("hub", "backhaul")
    }


def _edge_backhaul_plan(profile: dict[str, Json] | None) -> Plan:
    facts = Facts(
        segments={
            GLOBAL.segment_id: SegmentFact(
                GLOBAL.object_id, GLOBAL.name, str(GLOBAL.logical_id)
            )
        },
        hub_services_by_id={
            (GLOBAL.object_id, str(SERVED[h.logical_id])): HubServiceFact(
                number, str(SERVED[h.logical_id]), "edge", h.name
            )
            for number, h in enumerate((H1, H2), start=301)
        },
        edge_profiles={EDGE_CONFIG: PROFILE_CONFIG},
    )
    return plan_configuration(
        "edge",
        EDGE_CONFIG,
        {"QOS": Unit("QOS", 11, "v1", qos(), {})},
        {"QOS": web({"_op": "add", "match": {"appid": 5}, "network_service": HUBS})},
        facts,
        context(EDGE_QOS),
        profile=profile,
        stored_roles=_profile_roles(),
    )


def test_an_edge_plan_adds_a_backhaul_rule_to_its_profiles_hubs() -> None:
    found = _edge_backhaul_plan(
        {"deviceSettings": _profile_listing_hubs(), "QOS": qos()}
    )
    assert refusals(found.findings) == ()
    ((step,),) = found.rounds
    assert isinstance(step, ModuleStep)
    assert step.module == "QOS"
    (rule,) = rules_of(step.data)
    assert (
        at(rule, f"{CLOUD}.routeCfg.backhaulEdges")
        == route_config(HUBS)["backhaulEdges"]
    )


def test_an_edge_plan_backhauling_through_a_hub_no_layer_lists_is_refused() -> None:
    found = _edge_backhaul_plan({"deviceSettings": {"segments": []}, "QOS": qos()})
    assert {f.rule for f in refusals(found.findings)} == {"reference_unknown"}
    assert found.rounds == ()
