import functools
from collections.abc import Callable
from typing import cast

import pytest
from pyvelo.core.identity import NetworkServiceIdentity
from pyvelo.engine import repairs
from pyvelo.engine.contracts import plan_row
from pyvelo.engine.diff import diff
from pyvelo.engine.document import Context, DocumentError, document, nest, target
from pyvelo.engine.json import Json, copy_json, is_dict
from pyvelo.engine.paths import FieldStep, ItemStep, Path
from pyvelo.engine.places import Scope
from pyvelo.engine.repairs import Repair, repair_document, stored_repairs
from pyvelo.engine.schema import MODULE_ROOTS, Object, schema_of

from .backhaul_support import (
    GW,
    NSD_NAMES,
    VE,
    Names,
    context,
    in_family,
    nsd_rule_parts,
)
from .document_support import EDGE_FW, EDGE_QOS, FIREWALL, QOS, RULES, qos, rules_of
from .test_backhaul import at, auto_rule, other_rule, read_rule
from .test_destination import to
from .test_export_form import STALE_ROUTES, TYPICAL_ROUTES, with_stale_routes
from .test_nsd import SCOPES, in_layout, stored_nsd, via_edge_layout
from .test_templates import SEGMENT

type Rule = Callable[[Scope], dict[str, Json]]


def nsd_auto(scope: Scope) -> dict[str, Json]:
    return via_edge_layout(scope, "auto", bypass=False)


def gateway_nsd_via_edge(scope: Scope) -> dict[str, Json]:
    return in_layout(scope, GW, "direct", bypass=True)


def edge_nsd_via_gateway(scope: Scope) -> dict[str, Json]:
    return in_layout(scope, VE, "gateway", bypass=False)


KINDS: list[tuple[Rule, str, Json, Json]] = [
    (
        auto_rule,
        "hubs_auto",
        {"hubs": ["h1", "h2"]},
        {"Auto": {"network_service": {"backhaul": {"hubs": ["h1", "h2"]}}}},
    ),
    (nsd_auto, "nsd_via_edge_auto", {"nsd": "ve"}, {"Web": {"match": {"nsd": "ve"}}}),
    (
        gateway_nsd_via_edge,
        "nsd_kind_layout",
        {"nsd": "gw"},
        {"Web": {"match": {"nsd": "gw"}}},
    ),
    (
        edge_nsd_via_gateway,
        "nsd_kind_layout",
        {"nsd": "ve"},
        {"Web": {"match": {"nsd": "ve"}}},
    ),
    *(
        (
            functools.partial(with_stale_routes, route_type=route_type),
            "unused_route_action",
            {"unused": [f"action.{route}.routePolicy" for route in stale]},
            {
                "Web": {
                    "action": {
                        route: {"routePolicy": reset} for route, reset in resets.items()
                    }
                }
            },
        )
        for route_type, stale, resets in (
            (
                "edge2Cloud",
                STALE_ROUTES["edge2Cloud"],
                {"edge2EdgeRouteAction": "auto", "edge2DataCenterRouteAction": "auto"},
            ),
            (
                "edge2Edge",
                STALE_ROUTES["edge2Edge"],
                {
                    "edge2DataCenterRouteAction": "auto",
                    "edge2CloudRouteAction": "gateway",
                },
            ),
            (
                "edge2DataCenter",
                STALE_ROUTES["edge2DataCenter"],
                {"edge2EdgeRouteAction": "auto", "edge2CloudRouteAction": "gateway"},
            ),
        )
    ),
]


def layout_repairs(
    held: Json, scope: Scope, names: Names | None = None
) -> tuple[Repair, ...]:
    found = stored_repairs(QOS, held, scope, names)
    return tuple(r for r in found if r.kind != "family_addresses")


def under(path: tuple[object, ...], outer: tuple[object, ...]) -> bool:
    return path[: len(outer)] == outer


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize(("rule", "kind", "reason", "fix"), KINDS)
def test_a_repair_is_found_and_its_fix_settles_it(
    scope: Scope, rule: Rule, kind: str, reason: Json, fix: Json
) -> None:
    held = qos(rule(scope), other_rule(scope))
    ctx = context(scope, NSD_NAMES)
    (repair,) = layout_repairs(held, scope, NSD_NAMES)
    assert (repair.kind, repair.reason) == (kind, reason)
    assert repair.fix == nest(RULES, fix)
    plan = plan_row("QOS", held, repair.fix, ctx)
    assert plan.changed
    assert tuple(r for r in plan.repairs if r.kind == kind) == (repair,)
    assert all(under(e.path.steps, repair.path.steps) for e in plan.edits)
    assert layout_repairs(plan.payload, scope, NSD_NAMES) == ()
    again = plan_row("QOS", plan.payload, repair.fix, ctx)
    assert not again.changed
    assert [r.kind for r in again.repairs] <= ["family_addresses"]


@pytest.mark.parametrize("scope", SCOPES)
def test_the_fixes_of_a_module_compose_into_one_document(scope: Scope) -> None:
    held = qos(auto_rule(scope), nsd_auto(scope), other_rule(scope))
    found = stored_repairs(QOS, held, scope)
    assert sorted(r.kind for r in found) == ["hubs_auto", "nsd_via_edge_auto"]
    document_ = repair_document(QOS, found)
    assert document_ == nest(
        RULES,
        {
            "Auto": {"network_service": {"backhaul": {"hubs": ["h1", "h2"]}}},
            "Web": {"match": {"nsd": "ve"}},
        },
    )
    plan = plan_row("QOS", held, document_, context(scope, NSD_NAMES))
    assert stored_repairs(QOS, plan.payload, scope) == ()


@pytest.mark.parametrize("scope", SCOPES)
def test_a_repair_with_no_fix_is_left_out_of_the_document(scope: Scope) -> None:
    held = qos(auto_rule(scope))
    (repair,) = stored_repairs(QOS, held, scope)
    nameless = Repair(repair.path, repair.kind, {"hubs": [None, "h2"]}, None)
    assert repair_document(QOS, [nameless]) == {}


@pytest.mark.parametrize("scope", SCOPES)
def test_two_fixes_of_one_item_are_reported_as_a_conflict(scope: Scope) -> None:
    held = qos(auto_rule(scope))
    (repair,) = stored_repairs(QOS, held, scope)
    other = Repair(repair.path, "nsd_via_edge_auto", {"nsd": "ve"}, repair.fix)
    with pytest.raises(DocumentError) as caught:
        _ = repair_document(QOS, [repair, other])
    assert caught.value.rule == "compose"
    assert caught.value.path == repair.path
    assert caught.value.data == {"repairs": ["hubs_auto", "nsd_via_edge_auto"]}


@pytest.mark.parametrize("scope", SCOPES)
def test_two_fixes_of_one_item_stating_other_fields_are_a_conflict_unless_one_resets(
    scope: Scope,
) -> None:
    held = qos(auto_rule(scope))
    (repair,) = stored_repairs(QOS, held, scope)
    nsd = nest(repair.path, {"match": {"nsd": "ve"}})
    other = Repair(repair.path, "nsd_via_edge_auto", {"nsd": "ve"}, nsd)
    with pytest.raises(DocumentError) as caught:
        _ = repair_document(QOS, [repair, other])
    assert caught.value.data == {"repairs": ["hubs_auto", "nsd_via_edge_auto"]}


QOS_REPAIRS = "qos/templates/repairs.json"


@pytest.mark.parametrize(
    ("names", "text"),
    [
        (
            {"reset": ["action.edge2EdgeRouteAction.routePolicy"]},
            "names the choice row it resets to in 'from'",
        ),
        (
            {
                "reset": ["action.edge2EdgeRouteAction.linkPolicy"],
                "from": {"network_service": "multipath"},
            },
            "network_service: multipath gives nothing at action.edge2EdgeRouteAction",
        ),
        (
            {
                "reset": ["action.edge2EdgeRouteAction.routePolicy"],
                "from": {"nsd": "via_nowhere"},
            },
            "nsd: via_nowhere gives nothing",
        ),
    ],
    ids=["no-row", "field-not-given", "unknown-row"],
)
def test_a_reset_its_row_does_not_give_fails_to_load(names: Json, text: str) -> None:
    entry: dict[str, Json] = {
        "kind": "unused_route_action",
        "names": names,
        "reason": "unused",
        "fix": None,
    }
    with pytest.raises(repairs.RepairDeclarationError, match=text):
        _ = repairs._declared(QOS_REPAIRS, entry)  # pyright: ignore[reportPrivateUsage] (one entry is the case)


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize("route_type", TYPICAL_ROUTES)
def test_a_typical_rule_needs_no_unused_route_action_repair(
    scope: Scope, route_type: str
) -> None:
    held = qos(TYPICAL_ROUTES[route_type](scope))
    found = stored_repairs(QOS, held, scope, NSD_NAMES)
    assert [r for r in found if r.kind == "unused_route_action"] == []


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize("route_type", STALE_ROUTES)
def test_an_unused_route_action_repair_leaves_the_used_actions(
    scope: Scope, route_type: str
) -> None:
    rule = with_stale_routes(scope, route_type)
    held = qos(rule)
    (repair,) = layout_repairs(held, scope, NSD_NAMES)
    repaired = target(QOS, repair.fix, held, ctx=context(scope, NSD_NAMES))
    (after,) = rules_of(repaired)
    assert is_dict(after)
    action, before = after["action"], rule["action"]
    assert is_dict(action)
    assert is_dict(before)
    kept = {k: v for k, v in before.items() if k not in STALE_ROUTES[route_type]}
    assert {k: action[k] for k in kept} == kept
    assert layout_repairs(repaired, scope, NSD_NAMES) == ()


def _with_policies(rule: dict[str, Json], **policies: str) -> dict[str, Json]:
    action = rule["action"]
    assert is_dict(action)
    for route, policy in policies.items():
        held = action[route]
        assert is_dict(held)
        held["routePolicy"] = policy
    return rule


@pytest.mark.parametrize("scope", SCOPES)
def test_an_unused_route_action_an_older_form_of_the_rule_holds_is_not_repaired(
    scope: Scope,
) -> None:
    rule = read_rule(scope, None, to("internet", network_service="multipath"))
    stale = _with_policies(
        rule, edge2EdgeRouteAction="gateway", edge2DataCenterRouteAction="gateway"
    )
    assert at(stale, "action.routeType") == "edge2Cloud"
    assert layout_repairs(qos(stale), scope, NSD_NAMES) == ()


@pytest.mark.parametrize("scope", SCOPES)
def test_a_rule_with_auto_hubs_and_unused_route_actions_takes_both_fixes(
    scope: Scope,
) -> None:
    rule = _with_policies(
        auto_rule(scope),
        edge2EdgeRouteAction="gateway",
        edge2DataCenterRouteAction="gateway",
    )
    held = qos(rule)
    found = layout_repairs(held, scope, NSD_NAMES)
    assert sorted(r.kind for r in found) == ["hubs_auto", "unused_route_action"]
    fix = repair_document(QOS, found)
    repaired = target(QOS, fix, held, ctx=context(scope, NSD_NAMES))
    assert layout_repairs(repaired, scope, NSD_NAMES) == ()


def test_every_declared_kind_is_covered() -> None:
    declared = {k.kind for row in repairs.TABLE for k in repairs.loaded(row.file)}
    assert declared == {kind for _, kind, _, _ in KINDS} | {
        "family_addresses",
        "nat_missing",
    }


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize("rule", [gateway_nsd_via_edge, edge_nsd_via_gateway])
def test_an_nsd_in_the_other_kinds_layout_needs_names_to_be_found(
    scope: Scope, rule: Rule
) -> None:
    assert layout_repairs(qos(rule(scope), other_rule(scope)), scope) == ()


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize("nsd", [GW, VE])
def test_an_nsd_in_its_own_kinds_layout_needs_no_repair(
    scope: Scope, nsd: NetworkServiceIdentity
) -> None:
    held = qos(stored_nsd(scope, nsd), other_rule(scope))
    assert layout_repairs(held, scope, NSD_NAMES) == ()


FAMILY_SCOPES = [(QOS, EDGE_QOS), (FIREWALL, EDGE_FW)]
V4 = {"sip": "any", "dip": "any"}
V6 = {"sipV6": "any", "dipV6": "any"}


def stored_rule(root: Object, match: dict[str, Json]) -> Json:
    if root is FIREWALL:
        held: Json = {"name": "r", "match": match, "action": {"allow_or_deny": "allow"}}
        return {"segments": [{"segment": {**SEGMENT}, "outbound": [held]}]}
    return qos({"name": "r", "match": match, "action": {"routeType": "edge2Any"}})


FAMILY_CASES: list[tuple[dict[str, Json], Json]] = [
    (
        {"ipVersion": "IPv4", **V4, "sipV6": "any"},
        {"family": "IPv4", "other_family": ["match.sipV6"]},
    ),
    (
        {"ipVersion": "IPv4", **V4, **V6},
        {"family": "IPv4", "other_family": ["match.sipV6", "match.dipV6"]},
    ),
    (
        {"ipVersion": "IPv6", **V6, "dip": "10.0.0.1"},
        {"family": "IPv6", "other_family": ["match.dip"]},
    ),
    (
        {"ipVersion": "IPv4v6", **V4, "sipV6": "any"},
        {"family": "IPv4v6", "missing": ["match.dipV6"]},
    ),
    (
        {"ipVersion": "IPv4v6", "dip": "any"},
        {"family": "IPv4v6", "missing": ["match.sip", "match.sipV6", "match.dipV6"]},
    ),
]


@pytest.mark.parametrize(("root", "scope"), FAMILY_SCOPES)
@pytest.mark.parametrize(("match", "reason"), FAMILY_CASES)
def test_addresses_of_the_wrong_family_are_reported_with_no_fix(
    root: Object, scope: Scope, match: dict[str, Json], reason: Json
) -> None:
    held = stored_rule(root, match)
    (repair,) = stored_repairs(root, held, scope)
    assert (repair.kind, repair.reason) == ("family_addresses", reason)
    assert repair.fix is None
    assert repair_document(root, [repair]) == {}


@pytest.mark.parametrize(("root", "scope"), FAMILY_SCOPES)
@pytest.mark.parametrize(
    "match",
    [
        {"ipVersion": "IPv4", "sip": "10.0.0.1", "dip": "any"},
        {"ipVersion": "IPv6", "sipV6": "2001:db8::1", "dipV6": "any"},
        {"ipVersion": "IPv4v6", **V4, **V6},
    ],
)
def test_addresses_of_the_rules_family_need_no_repair(
    root: Object, scope: Scope, match: dict[str, Json]
) -> None:
    assert stored_repairs(root, stored_rule(root, match), scope) == ()


@pytest.mark.parametrize(
    ("root", "scope", "match"),
    [
        (QOS, EDGE_QOS, {"sipV6": "any", "dipV6": "any"}),
        (FIREWALL, EDGE_FW, {"sip": "any", "sipV6": "any", "dip": "any"}),
    ],
)
def test_a_rule_with_no_family_takes_the_templates(
    root: Object, scope: Scope, match: dict[str, Json]
) -> None:
    (repair,) = stored_repairs(root, stored_rule(root, match), scope)
    family = "IPv4v6" if root is QOS else "IPv4"
    assert cast("dict[str, Json]", repair.reason)["family"] == family


@pytest.mark.parametrize(("root", "scope"), FAMILY_SCOPES)
@pytest.mark.parametrize(
    ("field", "other"),
    [("sip", "10.0.0.1"), ("sipV6", "2001:db8::1"), ("dip", "10.0.0.1")],
)
def test_an_ipv4v6_rule_holding_an_address_is_reported_with_no_fix(
    root: Object, scope: Scope, field: str, other: str
) -> None:
    held = stored_rule(root, {"ipVersion": "IPv4v6", **V4, **V6, field: other})
    (repair,) = stored_repairs(root, held, scope)
    assert (repair.kind, repair.reason) == (
        "family_addresses",
        {"family": "IPv4v6", "not_any": [f"match.{field}"]},
    )
    assert repair.fix is None


@pytest.mark.parametrize("field", ["dip", "dipV6"])
def test_a_firewall_address_has_no_data_center_exemption(field: str) -> None:
    held = stored_rule(FIREWALL, {"ipVersion": "IPv4v6", **V4, **V6, field: "dc:abc"})
    (repair,) = stored_repairs(FIREWALL, held, EDGE_FW)
    assert (repair.kind, repair.reason) == (
        "family_addresses",
        {"family": "IPv4v6", "not_any": [f"match.{field}"]},
    )
    assert repair.fix is None


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize("nsd", [GW, VE])
def test_an_ipv4v6_nsd_rule_is_reported_once_with_no_fix(
    scope: Scope, nsd: NetworkServiceIdentity
) -> None:
    rule = copy_json(stored_nsd(scope, nsd))
    match, action = nsd_rule_parts(nsd, "CS0", "IPv4v6")
    rule["match"] = {**cast("dict[str, Json]", rule["match"]), **V4, **V6, **match}
    rule["action"] = {**cast("dict[str, Json]", rule["action"]), **action}
    (repair,) = stored_repairs(QOS, qos(rule), scope, NSD_NAMES)
    assert repair.kind == "family_addresses"
    assert repair.reason == {"family": "IPv4v6", "nsd_family": [nsd.name]}
    assert repair.fix is None


@pytest.mark.parametrize("scope", SCOPES)
def test_an_ipv4v6_nsd_rule_holding_a_source_address_is_reported_for_it(
    scope: Scope,
) -> None:
    rule = stored_nsd(scope, GW)
    cast("dict[str, Json]", rule["match"])["sip"] = "10.0.0.1"
    reasons = [r.reason for r in stored_repairs(QOS, qos(rule), scope, NSD_NAMES)]
    assert {"family": "IPv4v6", "not_any": ["match.sip"]} in reasons


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize("family", ["IPv4", "IPv6"])
def test_an_nsd_via_edge_rule_of_one_family_needs_no_repair(
    scope: Scope, family: str
) -> None:
    rule = copy_json(stored_nsd(scope, VE))
    match, action = nsd_rule_parts(VE, "CS0", family)
    held = {**cast("dict[str, Json]", rule["match"]), **match}
    if family == "IPv6":
        held.pop("sip", None)
        held.pop("dip", None)
    rule["match"] = in_family(held, family)
    rule["action"] = {**cast("dict[str, Json]", rule["action"]), **action}
    assert stored_repairs(QOS, qos(rule), scope, NSD_NAMES) == ()


DS = schema_of(MODULE_ROOTS["deviceSettings"])
DS_SCOPES = [Scope("edge", "deviceSettings"), Scope("profile", "deviceSettings")]


def routed(addressing: Json, v6: Json) -> Json:
    interface: Json = {
        "name": "USB1",
        "segmentId": -1,
        "addressing": addressing,
        "v6Detail": {"addressing": v6},
    }
    return {"segments": [], "routedInterfaces": [interface]}


def prefix_path(*above: str) -> Path:
    wires = ("routedInterfaces", *above, "cidrPrefix")
    return Path((FieldStep(wires[0]), ItemStep("USB1"), *map(FieldStep, wires[1:])))


def numbers_as_text(held: Json, scope: Scope) -> tuple[Repair, ...]:
    found = stored_repairs(DS, held, scope)
    return tuple(r for r in found if r.kind == "number_as_text")


@pytest.mark.parametrize("scope", DS_SCOPES)
def test_an_interface_prefix_held_as_numeric_text_is_repaired_to_the_number(
    scope: Scope,
) -> None:
    held = routed({"cidrPrefix": "24"}, {"cidrPrefix": "64"})
    v4, v6 = prefix_path("addressing"), prefix_path("v6Detail", "addressing")
    assert numbers_as_text(held, scope) == (
        Repair(v4, "number_as_text", {"text": "24"}, nest(v4, 24)),
        Repair(v6, "number_as_text", {"text": "64"}, nest(v6, 64)),
    )
    fix = repair_document(DS, numbers_as_text(held, scope))
    fixed = target(DS, fix, held, ctx=Context(scope))
    assert fixed == routed({"cidrPrefix": 24}, {"cidrPrefix": 64})
    assert numbers_as_text(fixed, scope) == ()


@pytest.mark.parametrize("scope", DS_SCOPES)
@pytest.mark.parametrize("prefix", ["", 24, None, "x"])
def test_an_interface_prefix_of_the_models_type_needs_no_repair(
    scope: Scope, prefix: Json
) -> None:
    assert numbers_as_text(routed({"cidrPrefix": prefix}, {}), scope) == ()


def test_a_prefix_written_as_numeric_text_is_sent_as_the_number_it_repairs_to() -> None:
    scope = Scope("profile", "deviceSettings")
    s, t = routed({"cidrPrefix": ""}, {}), routed({"cidrPrefix": "1"}, {})
    doc = document(DS, diff(DS, s, t, scope), s, scope)
    (repair,) = numbers_as_text(t, scope)
    read = target(DS, doc, s, ctx=Context(scope))
    assert read == target(DS, repair_document(DS, (repair,)), t, ctx=Context(scope))


EDGE_DS = Scope("edge", "deviceSettings")
PROVIDER = "00000000-0000-0000-0000-0000000013a5"
SITE = "00000000-0000-0000-0000-0000000013a6"
GLOBAL_SEGMENT: dict[str, Json] = {
    "segment": {"segmentId": 0, "name": "Global Segment"}
}


def edge_direct(provider: dict[str, Json], *, override: bool | None = None) -> Json:
    section: dict[str, Json] = {"providers": [{"config": {}, **provider}]}
    if override is not None:
        section["override"] = override
    segment: Json = {**GLOBAL_SEGMENT, "edgeDirect": section}
    return {"segments": [segment]}


def stale(held: Json, profile: Json, scope: Scope = EDGE_DS) -> tuple[Repair, ...]:
    found = stored_repairs(DS, held, scope, profile=profile)
    return tuple(r for r in found if r.kind == "stale_inherited")


PROVIDERS = Path(
    (
        FieldStep("segments"),
        ItemStep("Global Segment"),
        FieldStep("edgeDirect"),
        FieldStep("providers"),
    )
)


SECTION = Path(PROVIDERS.steps[:-1])


@pytest.mark.parametrize(
    ("profile", "path"),
    [
        (
            {"segments": [{**GLOBAL_SEGMENT, "edgeDirect": {"providers": []}}]},
            Path((*PROVIDERS.steps, ItemStep(PROVIDER))),
        ),
        ({"segments": [GLOBAL_SEGMENT]}, SECTION),
        ({}, SECTION),
    ],
    ids=["item", "section", "segment"],
)
def test_a_value_an_inheriting_section_holds_but_its_profile_lacks_is_stale(
    profile: Json, path: Path
) -> None:
    held = edge_direct({"logicalId": PROVIDER}, override=False)
    (repair,) = stale(held, profile)
    assert (repair.path, repair.kind, repair.fix) == (path, "stale_inherited", None)
    assert repair.reason == {"why": repairs.STALE_INHERITED}
    assert repair_document(DS, (repair,)) == {}


@pytest.mark.parametrize("profile", [{"segments": [GLOBAL_SEGMENT]}, {}])
def test_a_default_shaped_inheriting_section_is_not_stale(profile: Json) -> None:
    section: Json = {"enabled": False, "override": False, "providers": []}
    held: Json = {"segments": [{**GLOBAL_SEGMENT, "edgeDirect": section}]}
    assert stale(held, profile) == ()


def test_an_edge_local_field_under_an_inheriting_section_is_not_stale() -> None:
    profile = edge_direct({"logicalId": PROVIDER})
    held = edge_direct({"logicalId": PROVIDER, "sites": [{"logicalId": SITE}]})
    assert stale(held, profile) == ()


def test_a_section_that_runs_local_or_matches_its_profile_is_not_stale() -> None:
    held = edge_direct({"logicalId": PROVIDER})
    lacking: Json = {"segments": [GLOBAL_SEGMENT]}
    assert stale(edge_direct({"logicalId": PROVIDER}, override=True), lacking) == ()
    assert stale(held, held) == ()
    assert stale(held, lacking, Scope("profile", "deviceSettings")) == ()
    assert stored_repairs(DS, held, EDGE_DS) == ()


ZSCALER = Path((FieldStep("zscaler"), FieldStep("config")))


def test_a_zscaler_config_with_no_flag_runs_local_and_is_not_stale() -> None:
    held: Json = {"zscaler": {"config": {"enabled": True, "cloud": "cloud-a"}}}
    assert stale(held, {}) == ()


def test_an_inheriting_zscaler_config_its_profile_lacks_is_stale_once() -> None:
    config: Json = {"override": False, "enabled": True, "cloud": "cloud-a"}
    (repair,) = stale({"zscaler": {"config": config}}, {"zscaler": {}})
    assert (repair.path, repair.kind) == (ZSCALER, "stale_inherited")


@pytest.mark.parametrize("mode", ["IP", "MAC"])
def test_a_lan_visibility_stored_with_its_flag_false_is_removed_not_stale(
    mode: str,
) -> None:
    held: Json = {"lan": {"visibility": {"mode": mode, "override": False}}}
    found = stored_repairs(DS, held, EDGE_DS, profile={"lan": {}})
    visibility = Path((FieldStep("lan"), FieldStep("visibility")))
    assert [(r.path, r.kind, r.fix) for r in found] == [
        (visibility, "rule_broken", {"lan": {"visibility": None}})
    ]


def test_firewall_and_qos_edges_report_nothing_stale() -> None:
    rule: Json = {"name": "Web", "match": {}, "action": {"allow_or_deny": "allow"}}
    segment: Json = {**GLOBAL_SEGMENT, "outbound": [rule]}
    held_fw: Json = {"firewall_enabled": True, "segments": [segment]}
    held_qos = qos(other_rule(EDGE_QOS))
    fw = stored_repairs(FIREWALL, held_fw, EDGE_FW, profile={"segments": []})
    by_qos = stored_repairs(QOS, held_qos, EDGE_QOS, profile=qos())
    assert [r for r in (*fw, *by_qos) if r.kind == "stale_inherited"] == []


def nat_segment(number: int, name: str, **held: Json) -> Json:
    return {"segment": {"segmentId": number, "name": name, "type": "REGULAR"}, **held}


def nat_missing(held: Json, scope: Scope) -> tuple[Repair, ...]:
    return tuple(r for r in stored_repairs(DS, held, scope) if r.kind == "nat_missing")


def test_a_profile_segment_without_nat_is_repaired_to_an_empty_nat() -> None:
    scope = Scope("profile", "deviceSettings")
    held: Json = {
        "segments": [
            nat_segment(0, "Global Segment"),
            nat_segment(1, "Guest", nat={"rules": []}),
        ]
    }
    path = Path((FieldStep("segments"), ItemStep("Global Segment")))
    fix = nest(path, {"nat": {"rules": [], "dual_rules": []}})
    assert nat_missing(held, scope) == (
        Repair(path, "nat_missing", {"missing": "nat"}, fix),
    )
    fixed = target(
        DS, repair_document(DS, nat_missing(held, scope)), held, ctx=Context(scope)
    )
    assert fixed == {
        "segments": [
            nat_segment(0, "Global Segment", nat={"rules": [], "dualRules": []}),
            nat_segment(1, "Guest", nat={"rules": []}),
        ]
    }
    assert nat_missing(fixed, scope) == ()


def test_an_edge_segment_without_nat_needs_no_repair() -> None:
    held: Json = {"segments": [nat_segment(0, "Global Segment")]}
    assert nat_missing(held, EDGE_DS) == ()


def _port(**held: Json) -> Json:
    return {
        "name": "GE1",
        "type": "wired",
        "portMode": "access",
        "vlanIds": [1],
        **held,
    }


@pytest.mark.parametrize("flag", [False, None])
def test_a_stored_edge_port_with_its_flag_off_is_reported_with_no_fix(
    flag: Json,
) -> None:
    held: Json = {"lan": {"interfaces": [_port(override=flag), _port(name="GE2")]}}
    found = [
        r for r in stored_repairs(DS, held, EDGE_DS) if r.kind == "port_handed_back"
    ]
    port = Path((FieldStep("lan"), FieldStep("interfaces"), ItemStep("GE1")))
    assert [(r.path, r.reason, r.fix) for r in found] == [
        (port, {"why": repairs.PORT_HANDED_BACK}, None)
    ]
    assert repair_document(DS, found) == {}


def test_a_profile_port_with_its_flag_off_is_not_reported() -> None:
    held: Json = {"lan": {"interfaces": [_port(override=False)]}}
    profile = Scope("profile", "deviceSettings")
    found = stored_repairs(DS, held, profile)
    assert [r for r in found if r.kind == "port_handed_back"] == []
