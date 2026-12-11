from typing import cast

import pytest
from hypothesis import event, given
from hypothesis import strategies as st
from pyvelo.core.identity import NetworkServiceIdentity
from pyvelo.engine import choices
from pyvelo.engine.contracts import plan_row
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
    V6_KEYS,
    VE,
    WSS,
    Names,
    context,
    family_of,
    in_family,
    nsd_rule_parts,
)
from .document_support import (
    EDGE_QOS,
    PROFILE_QOS,
    QOS,
    ROUTES,
    RULES,
    over,
    profile_for,
    qos,
    qos_rule_place,
    rules_of,
    stored,
)
from .laws import judged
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
    center = "direct" if nsd is VE else "gateway"
    template = template_of(qos_rule_place(), scope)
    held_match = cast("dict[str, Json]", template["match"])
    match, _ = nsd_rule_parts(nsd, "CS0")
    marked = in_family({**held_match, **match}, family_of(nsd))
    return over(
        {**template, "match": marked},
        {
            "name": "Web",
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
                        "bypassGateway": nsd is VE,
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
    rule["match"] = in_family({**held_match, **match}, family_of(nsd))
    rule["action"] = {**held_action, **action}
    for key in ("allowConditionalBh", "userDisableConditionalBh"):
        cast("dict[str, Json]", rule["action"]).pop(key, None)
    cast("dict[str, Json]", rule["action"]).update(flags)
    return rule


def older_via_edge(scope: Scope) -> dict[str, Json]:
    rule = stored_nsd(scope, VE)
    center = at(rule, CENTER)
    assert is_dict(center)
    center["routeCfg"] = {
        **cast("dict[str, Json]", center["routeCfg"]),
        "bypassGateway": False,
    }
    return rule


def css_rule(scope: Scope, **flags: Json) -> dict[str, Json]:
    rule = read_rule(scope, None, {"match": {"appid": 5}, "network_service": CLOUD_SS})
    cast("dict[str, Json]", rule["action"]).update(flags)
    return rule


def unread(rule: Json) -> Json:
    stripped = copy_json(rule)
    center = at(stripped, CENTER)
    assert is_dict(center)
    cast("dict[str, Json]", center["routeCfg"]).pop("bypassGateway", None)
    return stripped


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
    assert read_rule(scope, None, to("gw")) == unread(wire_rule(scope, GW))


@pytest.mark.parametrize("scope", SCOPES)
def test_a_rule_stating_only_its_destination_via_edge_is_the_wire_rule(
    scope: Scope,
) -> None:
    read = read_rule(scope, None, to("ve"))
    assert read == unread(wire_rule(scope, VE))
    captured = over(
        unread(wire_rule(scope, VE)),
        {
            "action": {
                "allowConditionalBh": False,
                "userDisableConditionalBh": False,
                "edge2DataCenterRouteAction": {
                    "routePolicy": "auto",
                    "routeCfg": {},
                },
            }
        },
    )
    differ = {
        path
        for path, leaf in leaf_paths(read).items()
        if leaf_paths(captured).get(path) != leaf
    }
    assert differ == {
        FLAGS[1],
        f"{CENTER}.routePolicy",
    }
    assert flags_of(read) == (False, True)
    assert at(read, f"{CENTER}.routePolicy") == "direct"
    assert at(read, f"{CENTER}.routeCfg.bypassGateway") is None


@pytest.mark.parametrize("scope", SCOPES)
def test_the_two_kinds_differ_only_in_policy_and_target(scope: Scope) -> None:
    gw = leaf_paths(read_rule(scope, None, to("gw")))
    ve = leaf_paths(read_rule(scope, None, to("ve")))
    assert set(gw) - set(ve) == {f"match.{key}" for key in V6_KEYS}
    assert set(ve) <= set(gw)
    assert {path for path in ve if gw[path] != ve[path]} == {
        "match.ipVersion",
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
    (shown,) = rules_of(named(QOS, held, scope, profile=profile_for(scope)))
    assert at(shown, "match.nsd") == nsd.name
    assert "conditional_backhaul" not in cast("dict[str, Json]", shown)
    assert at(shown, "action.allow_conditional_bh") is None
    assert at(shown, "action.user_disable_conditional_bh") is None
    assert (
        diff(
            QOS,
            held,
            target(
                QOS,
                named(QOS, held, scope, profile=profile_for(scope)),
                held,
                ctx=ctx_of(scope),
            ),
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
    held = with_flags_on(stored_nsd(scope, VE))
    cloud = at(held, CLOUD)
    assert is_dict(cloud)
    cloud["routePolicy"] = "direct"
    read = read_rule(scope, held, to("gw"))
    assert flags_of(read) == (True, False)
    assert at(read, f"{CLOUD}.routePolicy") == "direct"
    assert at(read, f"{CENTER}.routeCfg.name") == "gw"
    assert at(read, f"{CENTER}.routePolicy") == "gateway"
    assert at(read, "match.dip") == f"dc:{GW.logical_id}"
    assert at(read, "match.dipV6") is None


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
    (shown,) = rules_of(named(QOS, held, scope, profile=profile_for(scope)))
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
    ctx = Context(scope, profile=profile_for(scope))
    for name, rule in round_trip_rules(scope):
        held = qos(rule)
        exported = named(QOS, held, scope, profile=ctx.profile)
        (shown,) = rules_of(exported)
        assert at(shown, "match.nsd") == name
        assert all(at(shown, path) is None for path in row_fields), shown
        center = at(shown, "action.edge_to_data_center_route_action")
        assert center is None or not {"route_cfg", "route_policy"} & set(
            cast("dict[str, Json]", center)
        )
        reading = read_document(QOS, exported, held, ctx=ctx)
        assert plan_edits(QOS, held, reading, scope) == ()


@pytest.mark.parametrize("scope", SCOPES)
def test_a_stored_nsd_rule_with_another_tag_exports_it_beside_nsd(scope: Scope) -> None:
    held = qos(stored_nsd(scope, GW, tag="CS1"))
    (shown,) = rules_of(named(QOS, held, scope, profile=profile_for(scope)))
    assert at(shown, "match.nsd") == "gw"
    for route in ("edge_to_edge", "edge_to_data_center", "edge_to_cloud"):
        assert at(shown, f"action.{route}_route_action.link_outer_dscp_tag") == "CS1"
    ctx = Context(scope, profile=profile_for(scope))
    reading = read_document(
        QOS,
        named(QOS, held, scope, profile=ctx.profile),
        held,
        ctx=ctx,
    )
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
    leaving: dict[str, Json] = {"dip": "any", "dipV6": "any", "destination": "any"}
    read = read_rule(scope, held, {"match": leaving, "network_service": "direct"})
    assert at(read, "match.dip") == "any"
    assert at(read, "action.routeType") == "edge2Any"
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
    family: dict[str, Json] = {"ipVersion": family_of(nsd)} if nsd is VE else {}
    after = read_rule(scope, before, to(nsd.name, match=family))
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


LAYOUTS = ("direct", "css", "gw", "ve", "older", "ve_auto", "gw_cs1", "ve_bare")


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
    elif kind == "ve_auto":
        rule = via_edge_layout(scope, "auto", bypass=draw(st.booleans()))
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
    match, wire = nsd_rule_parts(nsd, None, cast("str", at(rule, "match.ipVersion")))
    becomes = at(rule, "action.routeType") != "edge2DataCenter"
    action: dict[str, Json] = {"routeType": "edge2DataCenter"}
    if becomes:
        action |= {"allowConditionalBh": False, "userDisableConditionalBh": True}
    for route in ROUTES:
        found = cast("dict[str, Json]", wire[route])
        given: dict[str, Json] = {
            "routeCfg": {
                key: value
                for key, value in cast("dict[str, Json]", found["routeCfg"]).items()
                if key != "bypassGateway"
            }
        }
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
    center["routeCfg"] = {}
    first = attempt(web(to(nsd.name)), qos(held), ctx_of(scope))
    judged()
    if nsd is VE and at(held, "match.ipVersion") != family_of(VE):
        assert first is None
        return
    fields = as_fields(scope, held, nsd)
    second = attempt(web(fields), qos(cleared if fields else held), ctx_of(scope))
    event(f"stated: {nsd.name}, refused: {first is None}")
    assert (first is None) == (second is None)
    assert first is None or same_json(first, second)


def says_and_changes(
    scope: Scope, rule: dict[str, Json], nsd: NetworkServiceIdentity
) -> tuple[bool, bool]:
    held = qos(rule)
    (shown,) = rules_of(named(QOS, held, scope, profile=profile_for(scope)))
    said = at(shown, "match.nsd") == nsd.name
    try:
        after = target(QOS, web(to(nsd.name)), held, ctx=ctx_of(scope))
    except DocumentError:
        return said, False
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
    judged()
    assert said == nothing


@PROPERTY_SETTINGS
@given(st.sampled_from(SCOPES), st.data())
def test_k2_the_export_of_an_nsd_rule_reads_back_offline_as_no_change(
    scope: Scope, data: st.DataObject
) -> None:
    held = qos(data.draw(stored_rules(scope)))
    ctx = Context(scope, profile=profile_for(scope))
    reading = read_document(
        QOS,
        named(QOS, held, scope, profile=ctx.profile),
        held,
        ctx=ctx,
    )
    judged()
    assert plan_edits(QOS, held, reading, scope) == ()


@pytest.mark.parametrize("scope", SCOPES)
def test_an_nsd_choice_prints_as_it_was_stated(scope: Scope) -> None:
    doc = web(to("gw", priority="high"))
    assert unparse(parse(QOS, doc, scope)) == doc


def via_edge_layout(scope: Scope, policy: str, *, bypass: bool) -> dict[str, Json]:
    rule = stored_nsd(scope, VE)
    center = at(rule, CENTER)
    assert is_dict(center)
    center["routePolicy"] = policy
    center["routeCfg"] = {
        **cast("dict[str, Json]", center["routeCfg"]),
        "bypassGateway": bypass,
    }
    return rule


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize("bypass", [False, True])
def test_a_direct_via_edge_layout_exports_nsd_and_restating_it_sends_nothing(
    scope: Scope, *, bypass: bool
) -> None:
    rule = via_edge_layout(scope, "direct", bypass=bypass)
    assert says_and_changes(scope, rule, VE) == (True, True)
    held = qos(rule)
    plan = plan_row("QOS", held, web(to("ve")), ctx_of(scope))
    assert not plan.changed
    assert plan.repairs == ()
    ctx = Context(scope, profile=profile_for(scope))
    reading = read_document(
        QOS,
        named(QOS, held, scope, profile=ctx.profile),
        held,
        ctx=ctx,
    )
    assert plan_edits(QOS, held, reading, scope) == ()


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize("bypass", [False, True])
def test_an_auto_via_edge_layout_exports_fields_and_restating_it_writes_direct(
    scope: Scope, *, bypass: bool
) -> None:
    rule = via_edge_layout(scope, "auto", bypass=bypass)
    assert says_and_changes(scope, rule, VE) == (False, False)
    held = qos(rule)
    (shown,) = rules_of(named(QOS, held, scope, profile=profile_for(scope)))
    assert at(shown, "match.nsd") is None
    ctx = Context(scope, profile=profile_for(scope))
    reading = read_document(
        QOS,
        named(QOS, held, scope, profile=ctx.profile),
        held,
        ctx=ctx,
    )
    assert plan_edits(QOS, held, reading, scope) == ()
    plan = plan_row("QOS", held, web(to("ve")), ctx_of(scope))
    (sent,) = rules_of(plan.payload)
    assert at(sent, f"{CENTER}.routePolicy") == "direct"
    assert at(sent, f"{CENTER}.routeCfg.bypassGateway") is bypass
    assert [e.path.steps[-1] for e in plan.edits] == [FieldStep("routePolicy")]


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize(
    ("family", "marked", "absent"),
    [
        ("IPv4", ("dip",), "dipV6"),
        ("IPv6", ("dipV6",), "dip"),
        ("IPv4v6", ("dip", "dipV6"), None),
    ],
)
def test_the_marker_goes_on_the_keys_of_the_rules_family(
    scope: Scope, family: str, marked: tuple[str, ...], absent: str | None
) -> None:
    rule = read_rule(scope, None, to("gw", match={"ipVersion": family}))
    for key in marked:
        assert at(rule, f"match.{key}") == f"dc:{GW.logical_id}"
    if absent is not None:
        assert absent not in cast("dict[str, Json]", rule["match"])


def marked_only_on(scope: Scope, key: str, family: str) -> dict[str, Json]:
    rule = stored_nsd(scope, GW)
    match = cast("dict[str, Json]", rule["match"])
    match["ipVersion"] = family
    other = "dipV6" if key == "dip" else "dip"
    match[other] = "any"
    return rule


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize(("key", "family"), [("dip", "IPv4"), ("dipV6", "IPv6")])
def test_a_single_family_rule_marked_on_its_key_is_held(
    scope: Scope, key: str, family: str
) -> None:
    rule = marked_only_on(scope, key, family)
    assert says_and_changes(scope, rule, GW) == (True, True)


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize("key", ["dip", "dipV6"])
def test_a_mixed_rule_marked_on_one_key_is_not_held_and_restating_marks_both(
    scope: Scope, key: str
) -> None:
    rule = marked_only_on(scope, key, "IPv4v6")
    assert says_and_changes(scope, rule, GW) == (False, False)
    plan = plan_row("QOS", qos(rule), web(to("gw")), ctx_of(scope))
    (sent,) = rules_of(plan.payload)
    marker = f"dc:{GW.logical_id}"
    assert (at(sent, "match.dip"), at(sent, "match.dipV6")) == (marker, marker)


def nsd_by_route_type(scope: Scope, dip: str, dip_v6: str) -> dict[str, Json]:
    rule = with_flags_on(stored_nsd(scope, GW))
    match = cast("dict[str, Json]", rule["match"])
    match["dip"], match["dipV6"] = dip, dip_v6
    return rule


NSD_SHAPES = [
    ("any", f"dc:{GW.logical_id}"),
    ("10.1.1.0", "any"),
]


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize(("dip", "dip_v6"), NSD_SHAPES)
@pytest.mark.parametrize(
    "body",
    [
        {"network_service": "direct"},
        {"network_service": "multipath"},
        {"conditional_backhaul": True},
    ],
)
def test_a_path_choice_on_any_nsd_rule_is_unsupported(
    scope: Scope, dip: str, dip_v6: str, body: dict[str, Json]
) -> None:
    held = nsd_by_route_type(scope, dip, dip_v6)
    assert refusal(scope, held, body).rule == "choice_unsupported"


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize(("dip", "dip_v6"), NSD_SHAPES)
def test_restating_nsd_on_any_nsd_rule_keeps_its_flags(
    scope: Scope, dip: str, dip_v6: str
) -> None:
    held = nsd_by_route_type(scope, dip, dip_v6)
    plan = plan_row("QOS", qos(held), web(to("gw")), ctx_of(scope))
    (sent,) = rules_of(plan.payload)
    assert flags_of(sent) == (True, False)
    assert at(sent, "match.dip") == f"dc:{GW.logical_id}"


@pytest.mark.parametrize("scope", SCOPES)
def test_a_rule_marked_only_on_its_ipv6_key_is_an_nsd_rule_without_its_route_type(
    scope: Scope,
) -> None:
    held = nsd_by_route_type(scope, "any", f"dc:{GW.logical_id}")
    cast("dict[str, Json]", held["action"])["routeType"] = "edge2Any"
    assert refusal(scope, held, {"network_service": "direct"}).rule == (
        "choice_unsupported"
    )


@pytest.mark.parametrize("scope", SCOPES)
def test_a_destination_on_a_marked_nsd_rule_is_unsupported(scope: Scope) -> None:
    held = nsd_by_route_type(scope, "any", f"dc:{GW.logical_id}")
    found = refusal(scope, held, {"match": {"destination": "any"}})
    assert found.rule == "choice_unsupported"


@pytest.mark.parametrize("scope", SCOPES)
def test_a_destination_leaves_an_nsd_rule_with_its_new_address(scope: Scope) -> None:
    held = nsd_by_route_type(scope, "10.1.1.0", "any")
    body: dict[str, Json] = {
        "match": {"destination": "any", "dip": "10.2.0.0", "dipV6": "any"},
        "network_service": "direct",
    }
    plan = plan_row("QOS", qos(held), web(body), ctx_of(scope))
    (sent,) = rules_of(plan.payload)
    assert at(sent, "action.routeType") == "edge2Any"
    assert at(sent, "match.dip") == "10.2.0.0"
    assert at(sent, f"{CENTER}.routeCfg") == {"bypassGateway": False}
    assert at(sent, f"{CLOUD}.routePolicy") == "direct"


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize(
    ("dip", "dip_v6", "match"),
    [
        (f"dc:{GW.logical_id}", "any", {}),
        ("10.1.1.0", f"dc:{GW.logical_id}", {"dip": "10.2.0.0"}),
        ("any", f"dc:{GW.logical_id}", {"dip": "any"}),
        ("10.1.1.0", "any", {"dip": f"dc:{VE.logical_id}", "dipV6": "any"}),
    ],
)
def test_a_destination_on_an_nsd_rule_needs_a_new_address_for_the_rules_family(
    scope: Scope, dip: str, dip_v6: str, match: dict[str, Json]
) -> None:
    held = nsd_by_route_type(scope, dip, dip_v6)
    body: dict[str, Json] = {"match": {"destination": "internet", **match}}
    found = refusal(scope, held, body)
    assert (found.rule, found.data) == (
        "choice_unsupported",
        {
            "choice": "destination",
            "value": "internet",
            "address": ["match.dip", "match.dipV6"],
        },
    )


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize(
    ("match", "dip"),
    [({}, "10.1.1.0"), ({"dip": "10.2.0.0"}, "10.2.0.0")],
)
def test_a_destination_leaves_an_nsd_rule_whose_planned_address_is_real(
    scope: Scope, match: dict[str, Json], dip: str
) -> None:
    held = nsd_by_route_type(scope, "10.1.1.0", "any")
    body: dict[str, Json] = {
        "match": {"destination": "any", **match},
        "network_service": "direct",
    }
    plan = plan_row("QOS", qos(held), web(body), ctx_of(scope))
    (sent,) = rules_of(plan.payload)
    assert at(sent, "action.routeType") == "edge2Any"
    assert at(sent, "match.dip") == dip
    assert at(sent, f"{CENTER}.routeCfg") == {"bypassGateway": False}
    assert not plan_row("QOS", plan.payload, web(body), ctx_of(scope)).changed


@pytest.mark.parametrize("scope", SCOPES)
def test_a_destination_on_an_ipv4_nsd_rule_needs_only_its_ipv4_address(
    scope: Scope,
) -> None:
    held = stored_nsd(scope, GW)
    match = cast("dict[str, Json]", held["match"])
    match["ipVersion"] = "IPv4"
    del match["dipV6"]
    with_family: dict[str, Json] = {"ipVersion": "IPv4", "destination": "internet"}
    found = refusal(scope, held, {"match": with_family})
    assert found.data["address"] == ["match.dip"]
    body: dict[str, Json] = {"match": {**with_family, "dip": "10.2.0.0"}}
    (sent,) = rules_of(plan_row("QOS", qos(held), web(body), ctx_of(scope)).payload)
    assert at(sent, "action.routeType") == "edge2Cloud"
    assert at(sent, f"{CENTER}.routeCfg") == {"bypassGateway": False}


def in_layout(
    scope: Scope, nsd: NetworkServiceIdentity, policy: str, *, bypass: bool
) -> dict[str, Json]:
    rule = stored_nsd(scope, nsd)
    center = at(rule, CENTER)
    assert is_dict(center)
    center["routePolicy"] = policy
    center["routeCfg"] = {
        **cast("dict[str, Json]", center["routeCfg"]),
        "bypassGateway": bypass,
    }
    return rule


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize(
    ("nsd", "layout", "written"),
    [
        (GW, ("direct", True), ("gateway", False)),
        (VE, ("gateway", False), ("direct", True)),
    ],
)
def test_an_nsd_in_the_other_kinds_layout_is_not_held_by_its_name(
    scope: Scope,
    nsd: NetworkServiceIdentity,
    layout: tuple[str, bool],
    written: tuple[str, bool],
) -> None:
    rule = in_layout(scope, nsd, layout[0], bypass=layout[1])
    held = qos(rule)
    (shown,) = rules_of(named(QOS, held, scope, profile=profile_for(scope)))
    assert at(shown, "match.nsd") == nsd.name
    offline = read_document(QOS, web(to(nsd.name)), held, ctx=Context(scope))
    assert plan_edits(QOS, held, offline, scope) == ()
    plan = plan_row("QOS", held, web(to(nsd.name)), ctx_of(scope))
    assert plan.changed
    (sent,) = rules_of(plan.payload)
    assert at(sent, f"{CENTER}.routePolicy") == written[0]
    assert at(sent, f"{CENTER}.routeCfg.bypassGateway") is layout[1]
    again = plan_row("QOS", plan.payload, web(to(nsd.name)), ctx_of(scope))
    assert not again.changed


@pytest.mark.parametrize("scope", SCOPES)
def test_a_via_gateway_layout_with_bypass_is_held_by_its_name(scope: Scope) -> None:
    rule = in_layout(scope, GW, "gateway", bypass=True)
    (shown,) = rules_of(named(QOS, qos(rule), scope, profile=profile_for(scope)))
    assert at(shown, "match.nsd") == GW.name
    plan = plan_row("QOS", qos(rule), web(to(GW.name)), ctx_of(scope))
    assert not plan.changed
    assert [r.kind for r in plan.repairs] == ["family_addresses"]
