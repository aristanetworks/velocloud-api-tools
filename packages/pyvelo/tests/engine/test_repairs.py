from collections.abc import Callable
from typing import cast

import pytest
from pyvelo.core.identity import NetworkServiceIdentity
from pyvelo.engine import repairs
from pyvelo.engine.contracts import plan_row
from pyvelo.engine.document import DocumentError, nest
from pyvelo.engine.json import Json
from pyvelo.engine.places import Scope
from pyvelo.engine.repairs import Repair, repair_document, stored_repairs
from pyvelo.engine.schema import Object

from .backhaul_support import GW, NSD_NAMES, VE, context
from .document_support import EDGE_FW, EDGE_QOS, FIREWALL, QOS, RULES, qos
from .test_backhaul import auto_rule, other_rule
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
]


def under(path: tuple[object, ...], outer: tuple[object, ...]) -> bool:
    return path[: len(outer)] == outer


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize(("rule", "kind", "reason", "fix"), KINDS)
def test_a_repair_is_found_and_its_fix_settles_it(
    scope: Scope, rule: Rule, kind: str, reason: Json, fix: Json
) -> None:
    held = qos(rule(scope), other_rule(scope))
    ctx = context(scope, NSD_NAMES)
    (repair,) = stored_repairs(QOS, held, scope, NSD_NAMES)
    assert (repair.kind, repair.reason) == (kind, reason)
    assert repair.fix == nest(RULES, fix)
    plan = plan_row("QOS", held, repair.fix, ctx)
    assert plan.changed
    assert plan.repairs == (repair,)
    assert all(under(e.path.steps, repair.path.steps) for e in plan.edits)
    assert stored_repairs(QOS, plan.payload, scope, NSD_NAMES) == ()
    again = plan_row("QOS", plan.payload, repair.fix, ctx)
    assert not again.changed
    assert again.repairs == ()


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


def test_every_declared_kind_is_covered() -> None:
    declared = {k.kind for row in repairs.TABLE for k in repairs.loaded(row.file)}
    assert declared == {kind for _, kind, _, _ in KINDS} | {"family_addresses"}


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize("rule", [gateway_nsd_via_edge, edge_nsd_via_gateway])
def test_an_nsd_in_the_other_kinds_layout_needs_names_to_be_found(
    scope: Scope, rule: Rule
) -> None:
    assert stored_repairs(QOS, qos(rule(scope), other_rule(scope)), scope) == ()


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize("nsd", [GW, VE])
def test_an_nsd_in_its_own_kinds_layout_needs_no_repair(
    scope: Scope, nsd: NetworkServiceIdentity
) -> None:
    held = qos(stored_nsd(scope, nsd), other_rule(scope))
    assert stored_repairs(QOS, held, scope, NSD_NAMES) == ()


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
        {"ipVersion": "IPv4v6", "dip": "10.0.0.1"},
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
