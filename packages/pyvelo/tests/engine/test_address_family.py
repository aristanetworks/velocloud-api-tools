import uuid
from typing import cast

import pytest
from pyvelo.core.identity import NetworkServiceIdentity
from pyvelo.engine.contracts import plan_row
from pyvelo.engine.document import (
    Context,
    DocumentError,
    named,
    plan_edits,
    read_document,
)
from pyvelo.engine.json import Json, copy_json, is_dict
from pyvelo.engine.paths import FieldStep, Step
from pyvelo.engine.places import Scope

from .backhaul_support import CSS, GW, NSD_NAMES, VE, Names, context, nsd_rule_parts
from .document_support import QOS, qos, rules_of, save_refusals, stored
from .test_backhaul import CLOUD_SS, SCOPES, WEB_SS, at, reading_of, web

CSS6 = NetworkServiceIdentity(
    "zs6", uuid.UUID(int=0xC6), 31, "cloudSecurityService", "IPv6"
)
VE6 = NetworkServiceIdentity(
    "ve6", uuid.UUID(int=0xD6), 32, "nvsViaEdgeService", "IPv6"
)
FAMILY_NAMES = Names(*NSD_NAMES.known, CSS6, VE6)
CSS6_SS: Json = {"backhaul": {"cloud_security_service": "zs6"}}
INTERNET: dict[str, Json] = {"destination": "internet"}


def ctx(scope: Scope) -> Context:
    return context(scope, FAMILY_NAMES)


def read(
    scope: Scope, held: dict[str, Json] | None, body: dict[str, Json]
) -> dict[str, Json]:
    (rule,) = rules_of(reading_of(scope, held, body, ctx(scope)).value)
    assert is_dict(rule)
    return rule


def refused(
    scope: Scope, held: dict[str, Json] | None, body: dict[str, Json]
) -> tuple[str, dict[str, Json]]:
    with pytest.raises(DocumentError) as caught:
        _ = read(scope, held, body)
    return caught.value.rule, dict(caught.value.data)


def sent(scope: Scope, held: dict[str, Json], body: dict[str, Json]) -> Json:
    plan = plan_row("QOS", qos(held), web(body), ctx(scope))
    assert plan.changed
    (rule,) = rules_of(plan.payload)
    return rule


def refused_on_save(
    scope: Scope, held: dict[str, Json], body: dict[str, Json]
) -> tuple[str, Step]:
    (found,) = save_refusals("QOS", scope, qos(held), web(body), ctx(scope))
    return found.rule, found.path.steps[-1]


def with_family(rule: dict[str, Json], family: str) -> dict[str, Json]:
    held = copy_json(rule)
    cast("dict[str, Json]", held["match"])["ipVersion"] = family
    return held


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize(
    ("value", "family"), [(CLOUD_SS, "IPv4"), (CSS6_SS, "IPv6"), (WEB_SS, "IPv4")]
)
def test_an_added_target_rule_takes_its_family_from_the_service(
    scope: Scope, value: Json, family: str
) -> None:
    rule = read(scope, None, {"network_service": value})
    assert at(rule, "match.ipVersion") == family
    dropped = "dipV6" if family == "IPv4" else "dip"
    assert dropped not in cast("dict[str, Json]", rule["match"])


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize(("name", "family"), [("ve", "IPv4"), ("ve6", "IPv6")])
def test_an_added_via_edge_rule_takes_its_family_and_marks_that_key(
    scope: Scope, name: str, family: str
) -> None:
    rule = read(scope, None, {"match": {"nsd": name}})
    assert at(rule, "match.ipVersion") == family
    nsd = VE if name == "ve" else VE6
    marked, other = ("dip", "dipV6") if family == "IPv4" else ("dipV6", "dip")
    assert at(rule, f"match.{marked}") == f"dc:{nsd.logical_id}"
    assert other not in cast("dict[str, Json]", rule["match"])


@pytest.mark.parametrize("scope", SCOPES)
def test_an_added_via_gateway_rule_stays_mixed(scope: Scope) -> None:
    rule = read(scope, None, {"match": {"nsd": "gw"}})
    assert at(rule, "match.ipVersion") == "IPv4v6"


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize(
    ("body", "data"),
    [
        (
            {"match": {"ipVersion": "IPv4v6"}, "network_service": CLOUD_SS},
            {"choice": "network_service", "value": "backhaul", "family": "IPv4"},
        ),
        (
            {"match": {"ipVersion": "IPv4"}, "network_service": CSS6_SS},
            {"choice": "network_service", "value": "backhaul", "family": "IPv6"},
        ),
        (
            {"match": {"ipVersion": "IPv6"}, "network_service": WEB_SS},
            {"choice": "network_service", "value": "backhaul", "family": "IPv4"},
        ),
        (
            {"match": {"ipVersion": "IPv4", "nsd": "ve6"}},
            {"choice": "nsd", "value": "ve6", "family": "IPv6"},
        ),
        (
            {"match": {"ipVersion": "IPv4v6", "nsd": "ve"}},
            {"choice": "nsd", "value": "ve", "family": "IPv4"},
        ),
    ],
)
def test_a_stated_family_that_does_not_fit_is_unsupported(
    scope: Scope, body: dict[str, Json], data: dict[str, Json]
) -> None:
    assert refused(scope, None, body) == ("choice_unsupported", data)


@pytest.mark.parametrize("scope", SCOPES)
def test_a_target_on_a_stored_mixed_rule_is_unsupported(scope: Scope) -> None:
    held = stored(scope, network_service="direct")
    body: dict[str, Json] = {"match": INTERNET, "network_service": CLOUD_SS}
    rule, data = refused(scope, held, body)
    assert (rule, data["family"]) == ("choice_unsupported", "IPv4")
    assert refused(scope, held, {"match": {"nsd": "ve"}})[0] == "choice_unsupported"


@pytest.mark.parametrize("scope", SCOPES)
def test_a_target_on_a_stored_mixed_rule_with_its_family_stated_is_sent(
    scope: Scope,
) -> None:
    held = stored(scope, network_service="direct")
    body: dict[str, Json] = {
        "match": {**INTERNET, "ipVersion": "IPv4"},
        "network_service": CLOUD_SS,
    }
    rule = sent(scope, held, body)
    assert at(rule, "match.ipVersion") == "IPv4"
    assert at(rule, "action.edge2CloudRouteAction.routeCfg.logicalId") == str(
        CSS.logical_id
    )


def mixed_css_rule(scope: Scope) -> dict[str, Json]:
    return with_family(read(scope, None, {"network_service": CLOUD_SS}), "IPv4v6")


@pytest.mark.parametrize("scope", SCOPES)
def test_a_stored_rule_of_another_family_is_not_refused_when_the_target_stays(
    scope: Scope,
) -> None:
    held = mixed_css_rule(scope)
    rule = sent(scope, held, {"priority": "high"})
    assert at(rule, "match.ipVersion") == "IPv4v6"
    assert at(rule, "action.QoS.txScheduler.priority") == "high"
    assert read(scope, held, {"network_service": CLOUD_SS}) == held


@pytest.mark.parametrize("scope", SCOPES)
def test_a_family_change_beside_the_held_target_is_unsupported(scope: Scope) -> None:
    held = read(scope, None, {"network_service": CLOUD_SS})
    body: dict[str, Json] = {
        "match": {"ipVersion": "IPv6"},
        "network_service": CLOUD_SS,
    }
    assert refused(scope, held, body) == (
        "choice_unsupported",
        {"choice": "network_service", "value": "backhaul", "family": "IPv4"},
    )


@pytest.mark.parametrize("scope", SCOPES)
def test_a_via_gateway_nsd_takes_any_family(scope: Scope) -> None:
    held = stored(scope, network_service="direct")
    for family in ("IPv4", "IPv6", "IPv4v6"):
        rule = sent(scope, held, {"match": {"nsd": GW.name, "ipVersion": family}})
        assert at(rule, "match.ipVersion") == family


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize(
    ("added", "family", "data"),
    [
        (
            {"network_service": WEB_SS},
            "IPv6",
            {"choice": "network_service", "value": "backhaul", "family": "IPv4"},
        ),
        (
            {"network_service": CLOUD_SS},
            "IPv4v6",
            {"choice": "network_service", "value": "backhaul", "family": "IPv4"},
        ),
        (
            {"match": {"nsd": "ve"}},
            "IPv6",
            {"choice": "nsd", "value": "ve", "family": "IPv4"},
        ),
    ],
)
def test_a_stated_family_is_checked_against_the_held_target(
    scope: Scope, added: dict[str, Json], family: str, data: dict[str, Json]
) -> None:
    held = read(scope, None, added)
    body: dict[str, Json] = {"match": {"ipVersion": family}}
    assert refused(scope, held, body) == ("choice_unsupported", data)
    assert refused(scope, held, {**body, "priority": "low"}) == (
        "choice_unsupported",
        data,
    )


@pytest.mark.parametrize("scope", SCOPES)
def test_a_stated_family_the_held_target_takes_is_sent(scope: Scope) -> None:
    held = with_family(read(scope, None, {"network_service": CLOUD_SS}), "IPv4v6")
    rule = sent(scope, held, {"match": {"ipVersion": "IPv4"}})
    assert at(rule, "match.ipVersion") == "IPv4"
    assert at(rule, "action.edge2CloudRouteAction.routeCfg.logicalId") == str(
        CSS.logical_id
    )


@pytest.mark.parametrize("scope", SCOPES)
def test_a_stated_family_over_a_held_service_target_needs_names(scope: Scope) -> None:
    held = read(scope, None, {"network_service": CLOUD_SS})
    with pytest.raises(DocumentError) as caught:
        _ = reading_of(scope, held, {"match": {"ipVersion": "IPv6"}}, Context(scope))
    assert caught.value.rule == "names"


def keys_of(rule: Json, part: str) -> set[str]:
    found = at(rule, part)
    assert is_dict(found)
    return set(found)


NO_NAT: Json = {"sourceIp": "no", "destIp": "no"}


def addressed(scope: Scope) -> dict[str, Json]:
    held = stored(scope, network_service="direct")
    match = cast("dict[str, Json]", held["match"])
    match |= {"sip": "10.0.0.1", "dip": "10.0.0.2"}
    match |= {"sipV6": "2001:db8::1", "dipV6": "2001:db8::2"}
    action = cast("dict[str, Json]", held["action"])
    action["nat"] = {"sourceIp": "10.0.0.9", "destIp": "no"}
    action["natV6"] = {"sourceIp": "2001:db8::9", "destIp": "no"}
    return held


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize(
    ("family", "gone", "kept", "masks"),
    [
        (
            "IPv4",
            {"sipV6", "dipV6", "natV6", "sip_prenat_enabledV6", "dip_prenat_enabledV6"},
            {"sip", "dip", "nat"},
            set[str](),
        ),
        ("IPv6", {"sip", "dip", "nat"}, {"sipV6", "dipV6", "natV6"}, {"ssm", "dsm"}),
    ],
)
def test_a_family_change_drops_the_other_familys_keys(
    scope: Scope, family: str, gone: set[str], kept: set[str], masks: set[str]
) -> None:
    held = addressed(scope)
    plan = plan_row("QOS", qos(held), web({"match": {"ipVersion": family}}), ctx(scope))
    (rule,) = rules_of(plan.payload)
    present = keys_of(rule, "match") | keys_of(rule, "action")
    assert present & gone == set()
    assert kept <= present
    match = at(rule, "match")
    assert is_dict(match)
    flags = {k: v for k, v in match.items() if "prenat" in k}
    v6 = {"sip_prenat_enabledV6": 0, "dip_prenat_enabledV6": 0}
    v4 = {"sip_prenat_enabled": 0, "dip_prenat_enabled": 0}
    assert flags == (v6 if family == "IPv6" else v4)
    prenat = () if family == "IPv4" else ("sip_prenat_enabled", "dip_prenat_enabled")
    assert {e.path.steps[-1] for e in plan.edits} == {
        FieldStep(key) for key in ("ipVersion", *gone, *masks, *prenat)
    }


@pytest.mark.parametrize("scope", SCOPES)
def test_a_change_to_mixed_resets_both_nat_objects(scope: Scope) -> None:
    held = stored(scope, network_service="direct", match={"ipVersion": "IPv4"})
    action = cast("dict[str, Json]", held["action"])
    action["nat"] = {"sourceIp": "10.0.0.1", "destIp": "no"}
    rule = sent(scope, held, {"match": {"ipVersion": "IPv4v6"}})
    assert at(rule, "action.nat") == NO_NAT
    assert at(rule, "action.natV6") == NO_NAT


@pytest.mark.parametrize("scope", SCOPES)
def test_a_key_of_the_other_family_stated_beside_the_change_is_refused(
    scope: Scope,
) -> None:
    body: dict[str, Json] = {"match": {"ipVersion": "IPv4", "dipV6": "2001:db8::3"}}
    assert refused_on_save(scope, addressed(scope), body) == (
        "other_family",
        FieldStep("dipV6"),
    )


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize(
    ("family", "key", "value"),
    [
        ("IPv4", "sipV6", "any"),
        ("IPv4", "sip_prenat_enabledV6", 0),
        ("IPv6", "sip", "any"),
        ("IPv6", "sip_prenat_enabled", 0),
    ],
)
def test_a_key_of_the_other_family_is_refused(
    scope: Scope, family: str, key: str, value: Json
) -> None:
    held = flagged(scope, family, 0)
    assert refused_on_save(scope, held, {"match": {key: value}}) == (
        "other_family",
        FieldStep(key),
    )


@pytest.mark.parametrize("scope", SCOPES)
def test_a_held_key_of_the_other_family_restated_unchanged_is_read(
    scope: Scope,
) -> None:
    held = flagged(scope, "IPv4", 0)
    cast("dict[str, Json]", held["match"])["sipV6"] = "2001:db8::1"
    body: dict[str, Json] = {"match": {"sipV6": "2001:db8::1", "proto": 6}}
    rule = sent(scope, held, body)
    assert at(rule, "match.proto") == 6
    assert save_refusals("QOS", scope, qos(held), web(body), ctx(scope)) == ()


@pytest.mark.parametrize("scope", SCOPES)
def test_the_export_of_a_rule_holding_a_key_of_the_other_family_reads_back(
    scope: Scope,
) -> None:
    held = flagged(scope, "IPv4", 0)
    cast("dict[str, Json]", held["match"])["sipV6"] = "2001:db8::1"
    reading = read_document(
        QOS, named(QOS, qos(held), scope), qos(held), ctx=Context(scope)
    )
    assert plan_edits(QOS, qos(held), reading, scope) == ()


@pytest.mark.parametrize("scope", SCOPES)
def test_a_held_key_of_the_other_family_given_a_new_value_is_refused(
    scope: Scope,
) -> None:
    held = flagged(scope, "IPv4", 0)
    cast("dict[str, Json]", held["match"])["sipV6"] = "2001:db8::1"
    body: dict[str, Json] = {"match": {"sipV6": "2001:db8::2"}}
    assert refused_on_save(scope, held, body) == ("other_family", FieldStep("sipV6"))


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize("key", ["sip", "dip", "sip_prenat_enabled"])
def test_a_null_on_a_key_of_the_rules_own_family_is_refused(
    scope: Scope, key: str
) -> None:
    held = flagged(scope, "IPv4", 0)
    assert refused_on_save(scope, held, {"match": {key: None}}) == (
        "active_field_missing",
        FieldStep(key),
    )


@pytest.mark.parametrize("scope", SCOPES)
def test_a_null_on_a_held_key_of_the_other_family_removes_it(scope: Scope) -> None:
    held = flagged(scope, "IPv4", 0)
    cast("dict[str, Json]", held["match"])["sipV6"] = "2001:db8::1"
    rule = sent(scope, held, {"match": {"sipV6": None}})
    assert "sipV6" not in keys_of(rule, "match")


@pytest.mark.parametrize("scope", SCOPES)
def test_a_restated_family_drops_nothing(scope: Scope) -> None:
    held = stored(scope, network_service="direct")
    plan = plan_row(
        "QOS", qos(held), web({"match": {"ipVersion": "IPv4v6"}}), ctx(scope)
    )
    assert not plan.changed


@pytest.mark.parametrize("scope", SCOPES)
def test_a_mixed_via_gateway_rule_restated_to_an_ipv4_via_edge_sends_no_v6_marker(
    scope: Scope,
) -> None:
    held = read(scope, None, {"match": {"nsd": "gw"}})
    assert at(held, "match.dipV6") == f"dc:{GW.logical_id}"
    rule = sent(scope, held, {"match": {"nsd": "ve", "ipVersion": "IPv4"}})
    assert at(rule, "match.dip") == f"dc:{VE.logical_id}"
    assert "dipV6" not in keys_of(rule, "match")


@pytest.mark.parametrize("scope", SCOPES)
def test_a_stale_marker_of_the_other_family_is_shown_in_the_export(
    scope: Scope,
) -> None:
    match, action = nsd_rule_parts(GW, "CS0", "IPv4")
    held = stored(scope, network_service="direct")
    held["match"] = {**cast("dict[str, Json]", held["match"]), **match}
    held["action"] = {**cast("dict[str, Json]", held["action"]), **action}
    held["match"]["dipV6"] = f"dc:{VE.logical_id}"
    (shown,) = rules_of(named(QOS, qos(held), scope))
    assert at(shown, "match.nsd") == "gw"
    assert at(shown, "match.destination_ip_v6") == f"dc:{VE.logical_id}"
    reading = read_document(
        QOS, named(QOS, qos(held), scope), qos(held), ctx=Context(scope)
    )
    assert plan_edits(QOS, qos(held), reading, scope) == ()


def ipv4_nsd_rule(scope: Scope, nsd: NetworkServiceIdentity) -> dict[str, Json]:
    match, action = nsd_rule_parts(nsd, "CS0", "IPv4")
    held = stored(scope, network_service="direct")
    held["match"] = {**cast("dict[str, Json]", held["match"]), **match}
    held["action"] = {**cast("dict[str, Json]", held["action"]), **action}
    return held


MARKERS = {"IPv6": {"dipV6"}, "IPv4v6": {"dip", "dipV6"}}


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize("family", ["IPv6", "IPv4v6"])
@pytest.mark.parametrize("stating", [False, True])
@pytest.mark.parametrize("loaded", [True, False])
def test_a_family_change_on_an_nsd_rule_keeps_its_destination(
    scope: Scope, family: str, *, stating: bool, loaded: bool
) -> None:
    held = ipv4_nsd_rule(scope, GW)
    match: dict[str, Json] = {"ipVersion": family}
    if stating:
        match["nsd"] = GW.name
    document = web({"match": match})
    used = ctx(scope) if loaded else Context(scope)
    plan = plan_row("QOS", qos(held), document, used)
    assert plan.changed
    (rule,) = rules_of(plan.payload)
    marker = f"dc:{GW.logical_id}"
    assert {k for k in ("dip", "dipV6") if at(rule, f"match.{k}") == marker} == (
        MARKERS[family]
    )
    if family == "IPv6":
        assert "dip" not in keys_of(rule, "match")
    assert at(rule, "action.routeType") == "edge2DataCenter"
    assert at(rule, "action.edge2DataCenterRouteAction.routePolicy") == "gateway"
    again = plan_row("QOS", plan.payload, document, used)
    assert not again.changed
    (shown,) = rules_of(named(QOS, plan.payload, scope))
    assert at(shown, "match.nsd") == GW.name


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize("stating", [False, True])
def test_a_family_change_on_a_via_edge_nsd_rule_writes_the_marker_where_it_fits(
    scope: Scope, *, stating: bool
) -> None:
    held = ipv4_nsd_rule(scope, VE6)
    match: dict[str, Json] = {"ipVersion": "IPv6"}
    if stating:
        match["nsd"] = VE6.name
    document = web({"match": match})
    plan = plan_row("QOS", qos(held), document, ctx(scope))
    (rule,) = rules_of(plan.payload)
    assert at(rule, "match.dipV6") == f"dc:{VE6.logical_id}"
    assert "dip" not in keys_of(rule, "match")
    assert at(rule, "action.edge2DataCenterRouteAction.routePolicy") == "direct"
    assert not plan_row("QOS", plan.payload, document, ctx(scope)).changed
    with pytest.raises(DocumentError) as caught:
        _ = plan_row("QOS", qos(held), document, Context(scope))
    assert caught.value.rule == "names"


@pytest.mark.parametrize("scope", SCOPES)
def test_a_family_change_beside_a_new_address_leaves_the_marker_to_the_fields(
    scope: Scope,
) -> None:
    held = ipv4_nsd_rule(scope, GW)
    rule = sent(scope, held, {"match": {"ipVersion": "IPv6", "dipV6": "2001:db8::9"}})
    assert at(rule, "match.dipV6") == "2001:db8::9"


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize(
    "beside", [{"dsm": "255.255.255.255"}, {"d_rule_type": "prefix"}]
)
def test_a_family_change_beside_another_row_field_still_writes_the_marker(
    scope: Scope, beside: dict[str, Json]
) -> None:
    held = ipv4_nsd_rule(scope, GW)
    document = web({"match": {"ipVersion": "IPv6", **beside}})
    plan = plan_row("QOS", qos(held), document, ctx(scope))
    (rule,) = rules_of(plan.payload)
    assert at(rule, "match.dipV6") == f"dc:{GW.logical_id}"
    assert "dip" not in keys_of(rule, "match")
    assert not plan_row("QOS", plan.payload, document, ctx(scope)).changed


PRENAT = ("sip_prenat_enabled", "dip_prenat_enabled")
PRENAT_V6 = ("sip_prenat_enabledV6", "dip_prenat_enabledV6")


def flagged(scope: Scope, family: str, value: int) -> dict[str, Json]:
    held = stored(scope, network_service="direct", match={"ipVersion": family})
    match = cast("dict[str, Json]", held["match"])
    own = {"IPv4": ("sip", "dip", *PRENAT), "IPv6": ("sipV6", "dipV6", *PRENAT_V6)}
    for other, keys in own.items():
        for key in keys if family not in {other, "IPv4v6"} else ():
            match.pop(key, None)
    flags = {"IPv4": PRENAT, "IPv6": PRENAT_V6}.get(family, (*PRENAT, *PRENAT_V6))
    match |= dict.fromkeys(flags, value)
    return held


@pytest.mark.parametrize("scope", SCOPES)
def test_a_change_to_mixed_sets_every_pre_nat_flag_to_zero(scope: Scope) -> None:
    rule = sent(scope, flagged(scope, "IPv4", 1), {"match": {"ipVersion": "IPv4v6"}})
    assert [at(rule, f"match.{key}") for key in (*PRENAT, *PRENAT_V6)] == [0] * 4


@pytest.mark.parametrize("scope", SCOPES)
def test_a_change_to_ipv6_drops_the_ipv4_pre_nat_flags_and_zeroes_the_v6_ones(
    scope: Scope,
) -> None:
    rule = sent(scope, flagged(scope, "IPv4", 1), {"match": {"ipVersion": "IPv6"}})
    match = at(rule, "match")
    assert is_dict(match)
    assert set(PRENAT).isdisjoint(match)
    assert [match[key] for key in PRENAT_V6] == [0, 0]


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize("family", ["IPv6", "IPv4v6"])
@pytest.mark.parametrize("key", PRENAT_V6)
def test_a_set_ipv6_pre_nat_flag_is_refused(
    scope: Scope, family: str, key: str
) -> None:
    held = flagged(scope, family, 0)
    assert refused_on_save(scope, held, {"match": {key: 1}}) == (
        "not_applied",
        FieldStep(key),
    )


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize("key", PRENAT)
def test_a_set_ipv4_pre_nat_flag_is_refused_on_a_mixed_rule(
    scope: Scope, key: str
) -> None:
    held = flagged(scope, "IPv4v6", 0)
    assert refused_on_save(scope, held, {"match": {key: 1}}) == (
        "not_applied",
        FieldStep(key),
    )


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize("key", PRENAT)
def test_a_set_ipv4_pre_nat_flag_is_kept_on_an_ipv4_rule(
    scope: Scope, key: str
) -> None:
    rule = sent(scope, flagged(scope, "IPv4", 0), {"match": {key: 1}})
    assert at(rule, f"match.{key}") == 1


@pytest.mark.parametrize("scope", SCOPES)
@pytest.mark.parametrize(
    ("nat", "key", "value"),
    [("nat", "sourceIp", "192.0.2.1"), ("natV6", "destIp", "2001:db8::1")],
)
def test_a_nat_field_other_than_no_is_refused_on_a_mixed_rule(
    scope: Scope, nat: str, key: str, value: str
) -> None:
    held = flagged(scope, "IPv4v6", 0)
    (found,) = save_refusals(
        "QOS", scope, qos(held), web({"action": {nat: {key: value}}}), ctx(scope)
    )
    assert found.rule == "not_applied"
    assert found.path.steps[-2:] == (FieldStep(nat), FieldStep(key))


@pytest.mark.parametrize("scope", SCOPES)
def test_nat_fields_stated_no_on_a_mixed_rule_change_nothing(scope: Scope) -> None:
    held = flagged(scope, "IPv4v6", 0)
    off: Json = {"sourceIp": "no", "destIp": "no"}
    body: dict[str, Json] = {"action": {"nat": off, "natV6": off}}
    plan = plan_row("QOS", qos(held), web(body), ctx(scope))
    assert not plan.changed


@pytest.mark.parametrize("scope", SCOPES)
def test_a_nat_address_is_kept_on_an_ipv4_rule(scope: Scope) -> None:
    body: dict[str, Json] = {"action": {"nat": {"sourceIp": "192.0.2.1"}}}
    rule = sent(scope, flagged(scope, "IPv4", 0), body)
    assert at(rule, "action.nat") == {"sourceIp": "192.0.2.1", "destIp": "no"}
