from collections.abc import Callable
from typing import cast

import pytest
from pyvelo.core.identity import NetworkServiceIdentity
from pyvelo.engine import repairs
from pyvelo.engine.configuration import Unit, plan_configuration
from pyvelo.engine.contracts import plan_row
from pyvelo.engine.diff import diff
from pyvelo.engine.document import Context, DocumentError, document, nest, target
from pyvelo.engine.facts import Facts
from pyvelo.engine.findings import refusals
from pyvelo.engine.json import Json, copy_json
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
from .document_support import (
    EDGE_FW,
    EDGE_QOS,
    FIREWALL,
    QOS,
    RULES,
    qos,
    rules_of,
    save_refusals,
)
from .test_address_family import flagged
from .test_backhaul import at, auto_rule, other_rule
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
def test_two_fixes_of_one_key_at_different_paths_are_reported_as_a_conflict(
    scope: Scope,
) -> None:
    held = qos(unmigrated(scope, "IPv4"))
    first, *_ = stored_repairs(QOS, held, scope)
    whole = Repair(key_path("Web", "match"), "nsd_via_edge_auto", None, first.fix)
    with pytest.raises(DocumentError) as caught:
        _ = repair_document(QOS, [first, whole])
    assert caught.value.data == {
        "repairs": ["family_keys_missing", "nsd_via_edge_auto"]
    }


def test_every_declared_kind_is_covered() -> None:
    declared = {k.kind for row in repairs.TABLE for k in repairs.loaded(row.file)}
    assert declared == {kind for _, kind, _, _ in KINDS} | {
        "family_addresses",
        "unmodeled_key",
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


def address_repairs(
    root: Object, held: Json, scope: Scope, names: Names | None = None
) -> tuple[Repair, ...]:
    found = stored_repairs(root, held, scope, names)
    return tuple(r for r in found if r.kind != "family_keys_missing")


@pytest.mark.parametrize(("root", "scope"), FAMILY_SCOPES)
@pytest.mark.parametrize(("match", "reason"), FAMILY_CASES)
def test_addresses_of_the_wrong_family_are_reported_with_no_fix(
    root: Object, scope: Scope, match: dict[str, Json], reason: Json
) -> None:
    held = stored_rule(root, match)
    (repair,) = address_repairs(root, held, scope)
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
    assert address_repairs(root, stored_rule(root, match), scope) == ()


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
    (repair,) = address_repairs(root, stored_rule(root, match), scope)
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
    (repair,) = address_repairs(root, held, scope)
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
    (repair,) = address_repairs(QOS, qos(rule), scope, NSD_NAMES)
    assert repair.kind == "family_addresses"
    assert repair.reason == {"family": "IPv4v6", "nsd_family": [nsd.name]}
    assert repair.fix is None


@pytest.mark.parametrize("scope", SCOPES)
def test_an_ipv4v6_nsd_rule_holding_a_source_address_is_reported_for_it(
    scope: Scope,
) -> None:
    rule = stored_nsd(scope, GW)
    cast("dict[str, Json]", rule["match"])["sip"] = "10.0.0.1"
    reasons = [r.reason for r in address_repairs(QOS, qos(rule), scope, NSD_NAMES)]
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
    assert address_repairs(QOS, qos(rule), scope, NSD_NAMES) == ()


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


@pytest.mark.parametrize(("mode", "found"), [("IP", 1), ("MAC", 0)])
def test_an_inheriting_lan_visibility_is_stale_only_when_it_differs_from_the_default(
    mode: str, found: int
) -> None:
    held: Json = {"lan": {"visibility": {"mode": mode, "override": False}}}
    visibility = Path((FieldStep("lan"), FieldStep("visibility")))
    assert [r.path for r in stale(held, {"lan": {}})] == [visibility] * found


def test_firewall_and_qos_edges_report_nothing_stale() -> None:
    rule: Json = {"name": "Web", "match": {}, "action": {"allow_or_deny": "allow"}}
    segment: Json = {**GLOBAL_SEGMENT, "outbound": [rule]}
    held_fw: Json = {"firewall_enabled": True, "segments": [segment]}
    held_qos = qos(other_rule(EDGE_QOS))
    fw = stored_repairs(FIREWALL, held_fw, EDGE_FW, profile={"segments": []})
    by_qos = stored_repairs(QOS, held_qos, EDGE_QOS, profile=qos())
    assert [r for r in (*fw, *by_qos) if r.kind == "stale_inherited"] == []


FLAGS_V4 = ("match.sip_prenat_enabled", "match.dip_prenat_enabled")
FLAGS_V6 = ("match.sip_prenat_enabledV6", "match.dip_prenat_enabledV6")
FAMILY_KEYS = {
    "IPv4": (*FLAGS_V4, "action.nat"),
    "IPv6": (*FLAGS_V6, "action.natV6"),
    "IPv4v6": (*FLAGS_V4, *FLAGS_V6, "action.nat", "action.natV6"),
}
NAT_OFF: Json = {"sourceIp": "no", "destIp": "no"}


def unmigrated(scope: Scope, family: str) -> dict[str, Json]:
    rule = flagged(scope, family, 0)
    for text in FAMILY_KEYS["IPv4v6"]:
        part, key = text.split(".")
        cast("dict[str, Json]", rule[part]).pop(key, None)
    return rule


def key_path(name: str, dotted: str) -> Path:
    keys = map(FieldStep, dotted.split("."))
    return Path((*RULES.steps, ItemStep(name), *keys))


def missing_of(repair: Repair) -> set[str]:
    return set(cast("list[str]", cast("dict[str, Json]", repair.reason)["missing"]))


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize("family", ["IPv4", "IPv6", "IPv4v6"])
def test_a_rule_without_its_familys_nat_and_flags_is_repaired_with_their_resets(
    scope: Scope, family: str
) -> None:
    held = qos(unmigrated(scope, family))
    found = stored_repairs(QOS, held, scope)
    assert {r.kind for r in found} == {"family_keys_missing"}
    assert {key for r in found for key in missing_of(r)} == set(FAMILY_KEYS[family])
    for repair in found:
        (key,) = missing_of(repair)
        assert repair.path == key_path("Web", key)
    fix = repair_document(QOS, found)
    plan = plan_row("QOS", held, fix, context(scope, NSD_NAMES))
    (sent,) = rules_of(plan.payload)
    for text in FAMILY_KEYS[family]:
        assert at(sent, text) == (NAT_OFF if text.startswith("action") else 0)
    assert stored_repairs(QOS, plan.payload, scope) == ()


@pytest.mark.parametrize("scope", SCOPES)
def test_an_edit_over_an_unmigrated_rule_sends_only_that_edit(scope: Scope) -> None:
    s = qos(unmigrated(scope, "IPv4v6"))
    t = copy_json(s)
    (changed,) = rules_of(t)
    cast("dict[str, Json]", cast("dict[str, Json]", changed)["match"])["proto"] = 6
    doc = document(QOS, diff(QOS, s, t, scope), s, scope)
    assert diff(QOS, t, target(QOS, doc, s, ctx=Context(scope)), scope) == ()
    plan = plan_row("QOS", s, doc, context(scope, NSD_NAMES))
    proto = Path(
        (*RULES.steps, ItemStep("Web"), FieldStep("match"), FieldStep("proto"))
    )
    assert [e.path for e in plan.edits] == [proto]
    assert {r.kind for r in plan.repairs} == {"family_keys_missing"}


@pytest.mark.parametrize("scope", SCOPES)
def test_an_unmigrated_rule_states_itself_with_no_edits(scope: Scope) -> None:
    s = qos(unmigrated(scope, "IPv4v6"))
    assert document(QOS, diff(QOS, s, copy_json(s), scope), s, scope) == {}


@pytest.mark.parametrize("scope", SCOPES)
def test_an_unmigrated_ipv4_rule_moves_to_both_families(scope: Scope) -> None:
    held = qos(unmigrated(scope, "IPv4"))
    moved = nest(RULES, {"Web": {"match": {"ipVersion": "IPv4v6"}}})
    plan = plan_row("QOS", held, moved, context(scope, NSD_NAMES))
    (sent,) = rules_of(plan.payload)
    for text in FAMILY_KEYS["IPv4v6"]:
        assert at(sent, text) == (NAT_OFF if text.startswith("action") else 0)


@pytest.mark.parametrize("scope", SCOPES)
def test_removing_a_held_pre_nat_flag_is_still_refused(scope: Scope) -> None:
    s = qos(flagged(scope, "IPv4", 0))
    t = copy_json(s)
    (changed,) = rules_of(t)
    del cast("dict[str, Json]", cast("dict[str, Json]", changed)["match"])[
        "sip_prenat_enabled"
    ]
    doc = document(QOS, diff(QOS, s, t, scope), s, scope)
    (found,) = save_refusals("QOS", scope, s, doc)
    assert (found.rule, found.path.steps[-1]) == (
        "active_field_missing",
        FieldStep("sip_prenat_enabled"),
    )


def mixed_with(scope: Scope, part: str, key: str, value: Json) -> Json:
    rule = flagged(scope, "IPv4v6", 0)
    held = cast("dict[str, Json]", rule[part])
    if key.count("."):
        outer, inner = key.split(".")
        held[outer] = {**cast("dict[str, Json]", held[outer]), inner: value}
    else:
        held[key] = value
    return qos(rule)


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize(
    ("part", "key", "value"),
    [
        ("action", "nat.sourceIp", "192.0.2.1"),
        ("action", "natV6.destIp", "2001:db8::1"),
        ("match", "sip_prenat_enabled", 1),
    ],
)
def test_a_mixed_rule_holding_nat_or_pre_nat_on_is_repaired_to_off(
    scope: Scope, part: str, key: str, value: Json
) -> None:
    held = mixed_with(scope, part, key, value)
    (repair,) = stored_repairs(QOS, held, scope)
    assert repair.kind == "family_keys_not_applied"
    assert cast("dict[str, Json]", repair.reason)["set"] == [f"{part}.{key}"]
    assert repair.path == key_path("Web", f"{part}.{key.partition('.')[0]}")
    plan = plan_row("QOS", held, repair.fix, context(scope, NSD_NAMES))
    (sent,) = rules_of(plan.payload)
    assert at(sent, "action.nat") == NAT_OFF
    assert at(sent, "action.natV6") == NAT_OFF
    assert at(sent, "match.sip_prenat_enabled") == 0
    assert stored_repairs(QOS, plan.payload, scope) == ()


@pytest.mark.parametrize("scope", SCOPES)
def test_every_unapplied_key_of_a_mixed_rule_is_fixed_in_one_document(
    scope: Scope,
) -> None:
    held = mixed_with(scope, "action", "nat.sourceIp", "192.0.2.1")
    (rule,) = rules_of(held)
    cast("dict[str, Json]", at(rule, "match"))["sip_prenat_enabled"] = 1
    found = stored_repairs(QOS, held, scope)
    assert [r.kind for r in found] == ["family_keys_not_applied"] * 2
    fix = repair_document(QOS, found)
    plan = plan_row("QOS", held, fix, context(scope, NSD_NAMES))
    assert stored_repairs(QOS, plan.payload, scope) == ()


@pytest.mark.parametrize("scope", SCOPES)
def test_hubs_auto_on_an_unmigrated_rule_is_fixed_in_one_document(
    scope: Scope,
) -> None:
    rule = auto_rule(scope)
    for key in FAMILY_KEYS["IPv4v6"]:
        part, name = key.split(".")
        cast("dict[str, Json]", rule[part]).pop(name, None)
    held = qos(rule)
    found = stored_repairs(QOS, held, scope)
    assert {r.kind for r in found} == {"hubs_auto", "family_keys_missing"}
    fix = repair_document(QOS, found)
    plan = plan_row("QOS", held, fix, context(scope, NSD_NAMES))
    assert stored_repairs(QOS, plan.payload, scope) == ()


def mixed_nat_held(scope: Scope) -> Json:
    held = mixed_with(scope, "action", "nat.sourceIp", "192.0.2.1")
    (rule,) = rules_of(held)
    cast("dict[str, Json]", at(rule, "action.nat"))["destIp"] = "192.0.2.2"
    return held


@pytest.mark.parametrize("scope", SCOPES)
def test_a_nat_field_set_to_no_over_a_held_nat_address_is_taken(scope: Scope) -> None:
    held = mixed_nat_held(scope)
    doc = nest(RULES, {"Web": {"action": {"nat": {"destIp": "no"}}}})
    plan = plan_row("QOS", held, doc, context(scope, NSD_NAMES))
    (sent,) = rules_of(plan.payload)
    assert at(sent, "action.nat") == {"sourceIp": "192.0.2.1", "destIp": "no"}
    (repair,) = stored_repairs(QOS, plan.payload, scope)
    assert cast("dict[str, Json]", repair.reason)["set"] == ["action.nat.sourceIp"]


@pytest.mark.parametrize("scope", SCOPES)
def test_a_held_nat_address_restated_on_a_mixed_rule_changes_nothing(
    scope: Scope,
) -> None:
    held = mixed_nat_held(scope)
    (rule,) = rules_of(held)
    doc = nest(RULES, {"Web": {"action": {"nat": copy_json(at(rule, "action.nat"))}}})
    assert not plan_row("QOS", held, doc, context(scope, NSD_NAMES)).changed


@pytest.mark.parametrize("scope", SCOPES)
def test_another_nat_address_stated_over_a_held_one_is_refused(scope: Scope) -> None:
    held = mixed_nat_held(scope)
    doc = nest(RULES, {"Web": {"action": {"nat": {"sourceIp": "192.0.2.9"}}}})
    (found,) = save_refusals("QOS", scope, held, doc, context(scope, NSD_NAMES))
    assert (found.rule, found.path.steps[-1]) == ("not_applied", FieldStep("sourceIp"))


def nat_target(held: Json, value: str) -> Json:
    wanted = copy_json(held)
    (rule,) = rules_of(wanted)
    cast("dict[str, Json]", at(rule, "action.nat"))["destIp"] = value
    return wanted


def move_to_mixed(scope: Scope, nat: Json) -> tuple[Json, Json]:
    held = with_nat(scope, "IPv4", "nat", "192.0.2.1")
    doc = nest(
        RULES, {"Web": {"match": {"ipVersion": "IPv4v6"}, "action": {"nat": nat}}}
    )
    return held, doc


def moved_to_mixed(scope: Scope, nat: Json) -> Json:
    held, doc = move_to_mixed(scope, nat)
    return plan_row("QOS", held, doc, context(scope, NSD_NAMES)).payload


@pytest.mark.parametrize("scope", SCOPES)
def test_a_move_to_mixed_keeping_a_held_nat_address_is_refused(scope: Scope) -> None:
    held, doc = move_to_mixed(scope, {"destIp": "no"})
    (found,) = save_refusals("QOS", scope, held, doc, context(scope, NSD_NAMES))
    assert (found.rule, found.path.steps[-1]) == ("not_applied", FieldStep("sourceIp"))


@pytest.mark.parametrize("scope", SCOPES)
def test_a_move_to_mixed_stating_every_nat_field_no_is_taken(scope: Scope) -> None:
    sent = moved_to_mixed(scope, {"sourceIp": "no", "destIp": "no"})
    (rule,) = rules_of(sent)
    assert at(rule, "action.nat") == NAT_OFF
    assert stored_repairs(QOS, sent, scope) == ()


@pytest.mark.parametrize("scope", SCOPES)
def test_the_writer_sets_a_nat_field_to_no_over_a_held_address(scope: Scope) -> None:
    held = mixed_nat_held(scope)
    wanted = nat_target(held, "no")
    doc = document(QOS, diff(QOS, held, wanted, scope), held, scope)
    assert target(QOS, doc, held, ctx=Context(scope)) == wanted


@pytest.mark.parametrize("scope", SCOPES)
def test_a_document_of_another_nat_address_over_a_held_one_is_refused(
    scope: Scope,
) -> None:
    held = mixed_nat_held(scope)
    edits = diff(QOS, held, nat_target(held, "192.0.2.9"), scope)
    doc = document(QOS, edits, held, scope)
    (found,) = save_refusals("QOS", scope, held, doc, context(scope, NSD_NAMES))
    assert (found.rule, found.path.steps[-1]) == ("not_applied", FieldStep("destIp"))


@pytest.mark.parametrize("scope", SCOPES)
def test_an_ipv4_rule_holding_a_nat_address_needs_no_repair(scope: Scope) -> None:
    rule = flagged(scope, "IPv4", 0)
    cast("dict[str, Json]", rule["action"])["nat"] = {
        "sourceIp": "192.0.2.1",
        "destIp": "no",
    }
    assert stored_repairs(QOS, qos(rule), scope) == ()


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize("nat", ["nat", "natV6"])
def test_a_stored_enabled_in_a_nat_object_is_reported_and_kept(
    scope: Scope, nat: str
) -> None:
    rule = flagged(scope, "IPv4v6", 0)
    cast("dict[str, Json]", rule["action"])[nat] = {
        **cast("dict[str, Json]", NAT_OFF),
        "enabled": False,
    }
    held = qos(rule)
    (repair,) = stored_repairs(QOS, held, scope)
    assert (repair.kind, repair.fix) == ("unmodeled_key", None)
    assert cast("dict[str, Json]", repair.reason)["unmodeled"] == [
        f"action.{nat}.enabled"
    ]
    assert cast("dict[str, Json]", repair.reason)["why"]
    plan = plan_row("QOS", held, {}, context(scope, NSD_NAMES))
    (sent,) = rules_of(plan.payload)
    assert at(sent, f"action.{nat}") == {
        **cast("dict[str, Json]", NAT_OFF),
        "enabled": False,
    }


@pytest.mark.parametrize("scope", SCOPES)
def test_every_stored_enabled_in_a_rule_is_reported(scope: Scope) -> None:
    rule = flagged(scope, "IPv4v6", 0)
    for nat in ("nat", "natV6"):
        cast("dict[str, Json]", rule["action"])[nat] = {
            **cast("dict[str, Json]", NAT_OFF),
            "enabled": False,
        }
    (repair,) = stored_repairs(QOS, qos(rule), scope)
    assert cast("dict[str, Json]", repair.reason)["unmodeled"] == [
        "action.nat.enabled",
        "action.natV6.enabled",
    ]


@pytest.mark.parametrize("scope", SCOPES)
def test_a_document_stating_enabled_in_a_nat_object_is_refused(scope: Scope) -> None:
    held = qos(flagged(scope, "IPv4", 0))
    doc = nest(RULES, {"Web": {"action": {"nat": {"enabled": True}}}})
    with pytest.raises(DocumentError) as raised:
        _ = plan_row("QOS", held, doc, context(scope, NSD_NAMES))
    assert raised.value.rule == "unknown_key"


NAT_ADDRESSES = [
    ("IPv4", "nat", "2001:db8::1", "nat_needs_ipv4"),
    ("IPv4", "nat", "yes", "nat_needs_ipv4"),
    ("IPv6", "natV6", "192.0.2.1", "nat_v6_needs_ipv6"),
]


def with_nat(scope: Scope, family: str, nat: str, value: Json) -> Json:
    rule = flagged(scope, family, 0)
    cast("dict[str, Json]", rule["action"])[nat] = {"sourceIp": value, "destIp": "no"}
    return qos(rule)


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize(
    ("family", "nat", "value"),
    [("IPv4", "nat", "192.0.2.1"), ("IPv6", "natV6", "2001:db8::1")],
)
def test_a_nat_address_of_the_rules_family_needs_no_repair(
    scope: Scope, family: str, nat: str, value: str
) -> None:
    assert stored_repairs(QOS, with_nat(scope, family, nat, value), scope) == ()


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize(("family", "nat", "value", "rule"), NAT_ADDRESSES)
def test_a_document_stating_a_nat_address_of_the_wrong_family_is_refused(
    scope: Scope, family: str, nat: str, value: str, rule: str
) -> None:
    held = with_nat(scope, family, nat, "no")
    doc = nest(RULES, {"Web": {"action": {nat: {"sourceIp": value}}}})
    units = {"QOS": Unit("QOS", 10, 5, held, {})}
    ctx = context(scope, NSD_NAMES)
    layer = "edge" if scope.layer == "edge" else "profile"
    plan = plan_configuration(layer, 10, units, {"QOS": doc}, Facts(), ctx)
    (found,) = refusals(plan.findings)
    assert (found.rule, found.data["value"]) == (rule, value)
