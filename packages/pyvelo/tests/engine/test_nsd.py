from typing import cast

import pytest
from hypothesis import event, given
from hypothesis import strategies as st
from pyvelo.core.identity import NetworkServiceIdentity
from pyvelo.engine import choices
from pyvelo.engine.diff import diff
from pyvelo.engine.document import (
    Context,
    DocumentError,
    compose,
    document,
    named,
    nest,
    plan_edits,
    read_document,
    target,
)
from pyvelo.engine.grammar import parse, unparse
from pyvelo.engine.json import Json, copy_json, is_dict, same_json
from pyvelo.engine.paths import FieldStep
from pyvelo.engine.places import Scope

from .backhaul_support import (
    CSS,
    GW,
    NAMES,
    NSD,
    NSD_NAMES,
    VE,
    WSS,
    Names,
    context,
    nsd_rule_parts,
)
from .document_support import (
    EDGE_QOS,
    PROFILE_QOS,
    QOS,
    ROUTES,
    RULES,
    over,
    qos,
    qos_rule_place,
    rules_of,
    stored,
)
from .strategies import PROPERTY_SETTINGS
from .test_templates import template_of

SCOPES = [PROFILE_QOS, EDGE_QOS]
CLOUD_SS: Json = {"backhaul": {"cloud_security_service": "zs"}}
CENTER = "action.edge2DataCenterRouteAction"
FLAGS = ("action.allowConditionalBh", "action.userDisableConditionalBh")


def at(value: Json, dotted: str) -> Json:
    found: Json = value
    for step in dotted.split("."):
        found = found.get(step) if is_dict(found) else None
    return found


def web(body: Json) -> Json:
    return nest(RULES, {"Web": body})


def ctx_of(scope: Scope, names: Names = NSD_NAMES) -> Context:
    return context(scope, names)


def read_rule(
    scope: Scope,
    held: dict[str, Json] | None,
    body: dict[str, Json],
    ctx: Context | None = None,
) -> dict[str, Json]:
    operation = {} if held is not None else {"_op": "add"}
    found = qos(*([] if held is None else [held]))
    value = read_document(
        QOS, web({**operation, **body}), found, ctx=ctx or ctx_of(scope)
    ).value
    (rule,) = rules_of(value)
    assert is_dict(rule)
    return rule


def refusal(
    scope: Scope,
    held: dict[str, Json] | None,
    body: dict[str, Json],
    ctx: Context | None = None,
) -> DocumentError:
    with pytest.raises(DocumentError) as caught:
        _ = read_rule(scope, held, body, ctx)
    return caught.value


def to(name: str, **more: Json) -> dict[str, Json]:
    match = cast("dict[str, Json]", more.pop("match", {}))
    return {"match": {"nsd": name, **match}, **more}


def wire_rule(scope: Scope, nsd: NetworkServiceIdentity) -> Json:
    logical_id = str(nsd.logical_id)
    center = "auto" if nsd is VE else "gateway"
    return over(
        template_of(qos_rule_place(), scope),
        {
            "name": "Web",
            "match": {
                "dip": f"dc:{logical_id}",
                "dsm": "255.255.255.255",
                "d_rule_type": "prefix",
            },
            "action": {
                "routeType": "edge2DataCenter",
                "allowConditionalBh": False,
                "userDisableConditionalBh": True,
                "edge2EdgeRouteAction": {
                    "routePolicy": "auto",
                    "routeCfg": {},
                    "linkOuterDscpTag": "CS0",
                },
                "edge2DataCenterRouteAction": {
                    "routePolicy": center,
                    "routeCfg": {
                        "name": nsd.name,
                        "logicalId": logical_id,
                        "bypassGateway": False,
                    },
                    "linkOuterDscpTag": "CS0",
                },
                "edge2CloudRouteAction": {
                    "routePolicy": "gateway",
                    "routeCfg": {},
                    "linkOuterDscpTag": "CS0",
                },
            },
        },
    )


def stored_nsd(
    scope: Scope, nsd: NetworkServiceIdentity, tag: Json = "CS0", **flags: Json
) -> dict[str, Json]:
    rule = copy_json(stored(scope, network_service="direct"))
    match, action = nsd_rule_parts(nsd, tag)
    held_match = cast("dict[str, Json]", rule["match"])
    held_action = cast("dict[str, Json]", rule["action"])
    rule["match"] = {**held_match, **match}
    rule["action"] = {**held_action, **action}
    for key in ("allowConditionalBh", "userDisableConditionalBh"):
        cast("dict[str, Json]", rule["action"]).pop(key, None)
    cast("dict[str, Json]", rule["action"]).update(flags)
    return rule


def older_via_edge(scope: Scope) -> dict[str, Json]:
    rule = stored_nsd(scope, VE)
    center = at(rule, CENTER)
    assert is_dict(center)
    center["routePolicy"] = "direct"
    center["routeCfg"] = {
        **cast("dict[str, Json]", center["routeCfg"]),
        "bypassGateway": True,
    }
    return rule


def css_rule(scope: Scope, **flags: Json) -> dict[str, Json]:
    rule = read_rule(scope, None, {"match": {"appid": 5}, "network_service": CLOUD_SS})
    cast("dict[str, Json]", rule["action"]).update(flags)
    return rule


def flags_of(rule: Json) -> tuple[Json, Json]:
    return at(rule, FLAGS[0]), at(rule, FLAGS[1])


def leaf_paths(value: Json, prefix: str = "") -> dict[str, Json]:
    if is_dict(value) and value:
        return {
            path: leaf
            for key, below in value.items()
            for path, leaf in leaf_paths(below, f"{prefix}{key}.").items()
        }
    return {prefix.rstrip("."): value}


@pytest.mark.parametrize("scope", SCOPES)
def test_a_rule_stating_only_its_destination_via_gateway_is_the_wire_rule(
    scope: Scope,
) -> None:
    assert read_rule(scope, None, to("gw")) == wire_rule(scope, GW)


@pytest.mark.parametrize("scope", SCOPES)
def test_a_rule_stating_only_its_destination_via_edge_is_the_wire_rule(
    scope: Scope,
) -> None:
    read = read_rule(scope, None, to("ve"))
    captured = over(
        wire_rule(scope, VE),
        {"action": {"allowConditionalBh": False, "userDisableConditionalBh": False}},
    )
    differ = {
        path
        for path, leaf in leaf_paths(read).items()
        if leaf_paths(captured).get(path) != leaf
    }
    assert differ == {FLAGS[1]}
    assert flags_of(read) == (False, True)


@pytest.mark.parametrize("scope", SCOPES)
def test_the_two_kinds_differ_only_in_policy_and_target(scope: Scope) -> None:
    gw = leaf_paths(read_rule(scope, None, to("gw")))
    ve = leaf_paths(read_rule(scope, None, to("ve")))
    assert set(gw) == set(ve)
    assert {path for path in gw if gw[path] != ve[path]} == {
        "match.dip",
        f"{CENTER}.routeCfg.logicalId",
        f"{CENTER}.routeCfg.name",
        f"{CENTER}.routePolicy",
    }


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize("nsd", [GW, VE])
def test_an_old_nsd_rule_with_neither_flag_exports_nsd_and_restating_it_plans_nothing(
    scope: Scope, nsd: NetworkServiceIdentity
) -> None:
    held = qos(stored_nsd(scope, nsd))
    (shown,) = rules_of(named(QOS, held, scope))
    assert at(shown, "match.nsd") == nsd.name
    assert "conditional_backhaul" not in cast("dict[str, Json]", shown)
    assert at(shown, "action.allow_conditional_bh") is None
    assert at(shown, "action.user_disable_conditional_bh") is None
    assert (
        diff(
            QOS,
            held,
            target(QOS, named(QOS, held, scope), held, ctx=ctx_of(scope)),
            scope,
        )
        == ()
    )


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize("nsd", [GW, VE])
def test_a_stored_nsd_rule_keeps_its_flags_when_nsd_is_restated(
    scope: Scope, nsd: NetworkServiceIdentity
) -> None:
    rule = stored_nsd(
        scope, nsd, allowConditionalBh=False, userDisableConditionalBh=False
    )
    held = qos(rule)
    after = target(QOS, web(to(nsd.name)), held, ctx=ctx_of(scope))
    assert diff(QOS, held, after, scope) == ()


@pytest.mark.parametrize("scope", SCOPES)
def test_a_css_rule_changed_to_an_nsd_gets_the_flags_off(scope: Scope) -> None:
    held = css_rule(scope, allowConditionalBh=True, userDisableConditionalBh=False)
    assert flags_of(read_rule(scope, held, to("gw"))) == (False, True)


@pytest.mark.parametrize("scope", SCOPES)
def test_an_added_nsd_rule_gets_the_flags_off(scope: Scope) -> None:
    assert flags_of(read_rule(scope, None, to("ve"))) == (False, True)


@pytest.mark.parametrize("scope", SCOPES)
def test_a_flag_stated_beside_nsd_wins_over_the_entry(scope: Scope) -> None:
    body = to("gw", action={"userDisableConditionalBh": False})
    assert flags_of(read_rule(scope, None, body)) == (False, False)
    held = css_rule(scope, allowConditionalBh=True, userDisableConditionalBh=False)
    body = to("ve", action={"allowConditionalBh": True})
    assert flags_of(read_rule(scope, held, body)) == (True, True)


CLOUD = "action.edge2CloudRouteAction"
EDGE = "action.edge2EdgeRouteAction"


def with_flags_on(rule: dict[str, Json]) -> dict[str, Json]:
    cast("dict[str, Json]", rule["action"]).update(
        {"allowConditionalBh": True, "userDisableConditionalBh": False}
    )
    return rule


@pytest.mark.parametrize("scope", SCOPES)
def test_a_stored_nsd_rule_with_no_tags_keeps_its_flags_when_restated(
    scope: Scope,
) -> None:
    held = with_flags_on(stored_nsd(scope, VE, tag=None))
    read = read_rule(scope, held, to("ve"))
    assert flags_of(read) == (True, False)
    assert at(read, f"{CENTER}.linkOuterDscpTag") == "CS0"


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize("route", [EDGE, CLOUD])
def test_a_stored_nsd_rule_with_a_leftover_target_keeps_its_flags_when_restated(
    scope: Scope, route: str
) -> None:
    held = with_flags_on(stored_nsd(scope, GW))
    leftover = at(held, route)
    assert is_dict(leftover)
    leftover["routeCfg"] = {"type": "edge", "logicalId": "left-over"}
    read = read_rule(scope, held, to("gw"))
    assert flags_of(read) == (True, False)
    assert at(read, f"{route}.routeCfg") == {}


@pytest.mark.parametrize("scope", SCOPES)
def test_a_stored_nsd_rule_switched_to_another_nsd_keeps_its_flags_and_policies(
    scope: Scope,
) -> None:
    held = with_flags_on(stored_nsd(scope, GW))
    cloud = at(held, CLOUD)
    assert is_dict(cloud)
    cloud["routePolicy"] = "direct"
    read = read_rule(scope, held, to("ve"))
    assert flags_of(read) == (True, False)
    assert at(read, f"{CLOUD}.routePolicy") == "direct"
    assert at(read, f"{CENTER}.routeCfg.name") == "ve"
    assert at(read, f"{CENTER}.routePolicy") == "auto"


@pytest.mark.parametrize("scope", SCOPES)
def test_a_direct_rule_changed_to_an_nsd_gets_the_cloud_gateway(scope: Scope) -> None:
    held = copy_json(stored(scope, network_service="direct"))
    assert at(held, f"{CLOUD}.routePolicy") == "direct"
    read = read_rule(scope, held, to("gw"))
    assert at(read, f"{CLOUD}.routePolicy") == "gateway"
    assert at(read, f"{EDGE}.routePolicy") == "auto"


@pytest.mark.parametrize("scope", SCOPES)
def test_a_css_rule_changed_to_an_nsd_gets_the_cloud_gateway_and_no_target(
    scope: Scope,
) -> None:
    held = css_rule(scope)
    assert at(held, f"{CLOUD}.routePolicy") == "backhaul"
    read = read_rule(scope, held, to("ve"))
    assert at(read, f"{CLOUD}.routePolicy") == "gateway"
    assert at(read, f"{CLOUD}.routeCfg") == {}


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize("nsd", [GW, VE])
def test_a_stored_nsd_rule_with_a_direct_cloud_policy_exports_nsd_and_plans_nothing(
    scope: Scope, nsd: NetworkServiceIdentity
) -> None:
    rule = stored_nsd(scope, nsd)
    cloud = at(rule, CLOUD)
    assert is_dict(cloud)
    cloud["routePolicy"] = "direct"
    held = qos(rule)
    (shown,) = rules_of(named(QOS, held, scope))
    assert at(shown, "match.nsd") == nsd.name
    after = target(QOS, web(to(nsd.name)), held, ctx=ctx_of(scope))
    assert diff(QOS, held, after, scope) == ()


def round_trip_rules(scope: Scope) -> list[tuple[str, dict[str, Json]]]:
    return [
        ("gw", stored_nsd(scope, GW)),
        ("ve", stored_nsd(scope, VE)),
        ("ve", older_via_edge(scope)),
    ]


@pytest.mark.parametrize("scope", SCOPES)
def test_the_export_of_a_stored_nsd_rule_is_its_name_and_reads_back_offline(
    scope: Scope,
) -> None:
    row_fields = (
        "match.destination_ip",
        "match.destination_subnet_mask",
        "match.destination_rule_type",
        "action.route_type",
    )
    for name, rule in round_trip_rules(scope):
        held = qos(rule)
        exported = named(QOS, held, scope)
        (shown,) = rules_of(exported)
        assert at(shown, "match.nsd") == name
        assert all(at(shown, path) is None for path in row_fields), shown
        center = at(shown, "action.edge_to_data_center_route_action")
        assert center is None or not {"route_cfg", "route_policy"} & set(
            cast("dict[str, Json]", center)
        )
        reading = read_document(QOS, exported, held, ctx=Context(scope))
        assert plan_edits(QOS, held, reading, scope) == ()


@pytest.mark.parametrize("scope", SCOPES)
def test_a_stored_nsd_rule_with_another_tag_exports_it_beside_nsd(scope: Scope) -> None:
    held = qos(stored_nsd(scope, GW, tag="CS1"))
    (shown,) = rules_of(named(QOS, held, scope))
    assert at(shown, "match.nsd") == "gw"
    for route in ("edge_to_edge", "edge_to_data_center", "edge_to_cloud"):
        assert at(shown, f"action.{route}_route_action.link_outer_dscp_tag") == "CS1"
    reading = read_document(QOS, named(QOS, held, scope), held, ctx=Context(scope))
    assert plan_edits(QOS, held, reading, scope) == ()


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize(
    ("beside", "field"),
    [
        ({"network_service": "direct"}, "network_service"),
        ({"conditional_backhaul": False}, "conditional_backhaul"),
        ({"match": {"dip": "any"}}, "match.dip"),
        ({"match": {"dsm": "255.255.255.0"}}, "match.dsm"),
        ({"action": {"routeType": "edge2Any"}}, "action.routeType"),
        (
            {"action": {"edge2DataCenterRouteAction": {"routeCfg": {}}}},
            f"{CENTER}.routeCfg",
        ),
    ],
)
def test_nsd_beside_a_path_choice_or_a_field_of_its_row_is_refused(
    scope: Scope, beside: dict[str, Json], field: str
) -> None:
    body = to("gw", **beside)
    for held in (None, css_rule(scope)):
        found = refusal(scope, held, body)
        assert (found.rule, found.data) == (
            "choice_and_field",
            {"choice": "nsd", "field": field},
        )
        assert found.path.steps[-2:] == (FieldStep("match"), FieldStep("nsd"))


@pytest.mark.parametrize("scope", SCOPES)
def test_a_name_held_only_by_another_type_is_refused_naming_the_two_types(
    scope: Scope,
) -> None:
    for name, names in (("wss", NSD_NAMES), ("zs", Names(CSS, WSS, GW, VE))):
        found = refusal(scope, None, to(name), ctx_of(scope, names))
        assert found.rule == "names"
        assert found.data["text"] == name
        assert found.data["types"] == ["nvsViaEdgeService", "dataCenter"]


@pytest.mark.parametrize("scope", SCOPES)
def test_a_name_two_nsds_share_is_refused_as_ambiguous(scope: Scope) -> None:
    found = refusal(scope, None, to("twin"))
    assert (found.rule, found.data) == (
        "names",
        {"identity": "NetworkServiceIdentity", "ambiguous": "twin"},
    )


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize("value", [7, True, "", ["gw"], {"gw": 1}])
def test_a_value_that_is_not_a_name_is_invalid(scope: Scope, value: Json) -> None:
    assert refusal(scope, None, {"match": {"nsd": value}}).rule == "invalid"


@pytest.mark.parametrize("scope", SCOPES)
def test_an_nsd_in_the_backhaul_names_table_is_found_by_name(scope: Scope) -> None:
    read = read_rule(scope, None, to("zs"), ctx_of(scope, NAMES))
    assert at(read, f"{CENTER}.routeCfg.logicalId") == str(NSD.logical_id)


@pytest.mark.parametrize("scope", SCOPES)
def test_with_no_names_a_new_nsd_is_refused_as_names(scope: Scope) -> None:
    assert refusal(scope, None, to("gw"), Context(scope)).rule == "names"


@pytest.mark.parametrize("scope", SCOPES)
def test_a_path_choice_on_a_stored_nsd_rule_without_a_new_destination_is_unsupported(
    scope: Scope,
) -> None:
    held = stored_nsd(scope, GW)
    found = refusal(scope, held, {"network_service": "direct"})
    assert found.rule == "choice_unsupported"


@pytest.mark.parametrize("scope", SCOPES)
def test_priority_class_and_match_fields_are_accepted_beside_nsd(scope: Scope) -> None:
    body = to("gw", match={"dport_low": 443}, priority="high", service_class="realtime")
    read = read_rule(scope, None, body)
    assert at(read, "match.dport_low") == 443
    assert at(read, "action.QoS.txScheduler.priority") == "high"
    assert at(read, "action.QoS.type") == "realtime"
    assert at(read, "match.dip") == f"dc:{GW.logical_id}"


@pytest.mark.parametrize("scope", SCOPES)
def test_leaving_an_nsd_empties_every_route_config(scope: Scope) -> None:
    held = stored_nsd(scope, GW)
    read = read_rule(
        scope, held, {"match": {"dip": "any"}, "network_service": "direct"}
    )
    assert at(read, "match.dip") == "any"
    assert all(at(read, f"action.{route}.routeCfg") == {} for route in ROUTES)


@pytest.mark.parametrize("scope", SCOPES)
def test_a_switch_from_a_css_rule_to_an_nsd_leaves_no_cloud_target(
    scope: Scope,
) -> None:
    read = read_rule(scope, css_rule(scope), to("gw"))
    assert at(read, "action.edge2CloudRouteAction.routeCfg") == {}
    assert at(read, f"{CENTER}.routeCfg.name") == "gw"


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize("nsd", [GW, VE])
def test_the_document_of_a_change_to_an_nsd_is_the_name_and_the_flags(
    scope: Scope, nsd: NetworkServiceIdentity
) -> None:
    before = copy_json(stored(scope, network_service="direct"))
    cast("dict[str, Json]", before["action"]).update(
        {"allowConditionalBh": True, "userDisableConditionalBh": False}
    )
    after = read_rule(scope, before, to(nsd.name))
    edits = diff(QOS, qos(before), qos(after), scope)
    written = document(QOS, edits, qos(before), scope)
    (body,) = rules_of_document(written)
    assert at(body, "match.nsd") == nsd.name
    assert "conditional_backhaul" not in cast("dict[str, Json]", body)
    assert at(body, "action.allowConditionalBh") is False
    assert at(body, "match.dip") is None
    again = target(QOS, written, qos(before), ctx=ctx_of(scope))
    assert diff(QOS, qos(after), again, scope) == ()


@pytest.mark.parametrize("scope", SCOPES)
def test_the_document_of_a_css_rule_changed_to_an_nsd_reads_back(
    scope: Scope,
) -> None:
    before = css_rule(scope, allowConditionalBh=True, userDisableConditionalBh=False)
    after = read_rule(scope, before, to("gw"))
    written = document(
        QOS, diff(QOS, qos(before), qos(after), scope), qos(before), scope
    )
    again = target(QOS, written, qos(before), ctx=ctx_of(scope))
    assert diff(QOS, qos(after), again, scope) == ()


def rules_of_document(doc: Json) -> list[Json]:
    segments = cast("dict[str, Json]", cast("dict[str, Json]", doc)["segments"])
    (segment,) = segments.values()
    return list(
        cast("dict[str, Json]", cast("dict[str, Json]", segment)["rules"]).values()
    )


def test_a_later_field_of_an_earlier_nsd_row_is_refused() -> None:
    laters: tuple[Json, ...] = (
        {"action": {"routeType": "edge2Any"}},
        {"match": {"dip": "any"}},
        {"action": {"edge2DataCenterRouteAction": {"routeCfg": {"name": "x"}}}},
    )
    for later in laters:
        with pytest.raises(DocumentError) as caught:
            _ = compose(QOS, web(to("gw")), web(later))
        assert caught.value.rule == "compose"


def test_a_later_nsd_over_earlier_fields_of_its_row_clears_them() -> None:
    first = web({"match": {"dip": "dc:1"}, "action": {"routeType": "edge2Any"}})
    assert compose(QOS, first, web(to("gw"))) == web(to("gw"))


def test_a_later_nsd_over_an_earlier_nsd_is_the_later() -> None:
    assert compose(QOS, web(to("gw")), web(to("ve"))) == web(to("ve"))


def test_a_later_field_beside_an_earlier_nsd_composes() -> None:
    later: Json = {"match": {"dport_low": 80}, "priority": "low"}
    composed = compose(QOS, web(to("gw")), web(later))
    assert composed == web(to("gw", match={"dport_low": 80}, priority="low"))


LAYOUTS = ("direct", "css", "gw", "ve", "older", "gw_cs1", "ve_bare")


@st.composite
def stored_rules(draw: st.DrawFn, scope: Scope) -> dict[str, Json]:
    kind = draw(st.sampled_from(LAYOUTS))
    flags: dict[str, Json] = draw(
        st.sampled_from(
            (
                {},
                {"allowConditionalBh": False, "userDisableConditionalBh": False},
                {"allowConditionalBh": True, "userDisableConditionalBh": False},
            )
        )
    )
    if kind == "direct":
        rule = copy_json(stored(scope, network_service="direct"))
    elif kind == "css":
        rule = css_rule(scope)
    elif kind == "older":
        rule = older_via_edge(scope)
    elif kind == "gw_cs1":
        rule = stored_nsd(scope, GW, tag="CS1")
    elif kind == "ve_bare":
        rule = stored_nsd(scope, VE, tag=None)
    else:
        rule = stored_nsd(scope, GW if kind == "gw" else VE)
    action = cast("dict[str, Json]", rule["action"])
    for key in ("allowConditionalBh", "userDisableConditionalBh"):
        action.pop(key, None)
    action.update(flags)
    event(f"stored: {kind}")
    return rule


def attempt(doc: Json, held: Json, ctx: Context) -> Json | None:
    try:
        return read_document(QOS, doc, held, ctx=ctx).value
    except DocumentError:
        return None


def as_fields(
    scope: Scope, rule: dict[str, Json], nsd: NetworkServiceIdentity
) -> dict[str, Json]:
    if choices.held(qos_rule_place(), scope, rule).get("nsd") == nsd.name:
        return {}
    match, wire = nsd_rule_parts(nsd, None)
    becomes = not str(at(rule, "match.dip")).startswith("dc:")
    action: dict[str, Json] = {"routeType": "edge2DataCenter"}
    if becomes:
        action |= {"allowConditionalBh": False, "userDisableConditionalBh": True}
    for route in ROUTES:
        found = cast("dict[str, Json]", wire[route])
        given: dict[str, Json] = {"routeCfg": found["routeCfg"]}
        if route == "edge2DataCenterRouteAction" or becomes:
            given["routePolicy"] = found["routePolicy"]
        if at(rule, f"action.{route}.linkOuterDscpTag") is None:
            given["linkOuterDscpTag"] = "CS0"
        action[route] = given
    return {"match": match, "action": action}


@PROPERTY_SETTINGS
@given(st.sampled_from(SCOPES), st.data())
def test_k1_an_nsd_choice_reads_as_its_row(scope: Scope, data: st.DataObject) -> None:
    held = data.draw(stored_rules(scope))
    nsd = data.draw(st.sampled_from((GW, VE)))
    cleared = copy_json(held)
    for route in ROUTES:
        found = at(cleared, f"action.{route}")
        assert is_dict(found)
        found["routeCfg"] = {}
    center = at(cleared, CENTER)
    assert is_dict(center)
    center["routeCfg"] = {"bypassGateway": False}
    first = attempt(web(to(nsd.name)), qos(held), ctx_of(scope))
    fields = as_fields(scope, held, nsd)
    second = attempt(web(fields), qos(cleared if fields else held), ctx_of(scope))
    event(f"stated: {nsd.name}, refused: {first is None}")
    assert (first is None) == (second is None)
    assert first is None or same_json(first, second)


def says_and_changes(
    scope: Scope, rule: dict[str, Json], nsd: NetworkServiceIdentity
) -> tuple[bool, bool]:
    held = qos(rule)
    (shown,) = rules_of(named(QOS, held, scope))
    said = at(shown, "match.nsd") == nsd.name
    after = target(QOS, web(to(nsd.name)), held, ctx=ctx_of(scope))
    return said, diff(QOS, held, after, scope) == ()


@PROPERTY_SETTINGS
@given(st.sampled_from(SCOPES), st.data())
def test_k2_the_export_states_nsd_exactly_when_stating_it_changes_nothing(
    scope: Scope, data: st.DataObject
) -> None:
    held = data.draw(stored_rules(scope))
    nsd = data.draw(st.sampled_from((GW, VE)))
    said, nothing = says_and_changes(scope, held, nsd)
    event(f"states it: {said}, changes nothing: {nothing}")
    assert said == nothing


@PROPERTY_SETTINGS
@given(st.sampled_from(SCOPES), st.data())
def test_k2_the_export_of_an_nsd_rule_reads_back_offline_as_no_change(
    scope: Scope, data: st.DataObject
) -> None:
    held = qos(data.draw(stored_rules(scope)))
    reading = read_document(QOS, named(QOS, held, scope), held, ctx=Context(scope))
    assert plan_edits(QOS, held, reading, scope) == ()


@pytest.mark.parametrize("scope", SCOPES)
def test_an_nsd_choice_prints_as_it_was_stated(scope: Scope) -> None:
    doc = web(to("gw", priority="high"))
    assert unparse(parse(QOS, doc, scope)) == doc
