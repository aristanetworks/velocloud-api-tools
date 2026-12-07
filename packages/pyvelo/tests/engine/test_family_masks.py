import pytest
from pyvelo.engine.contracts import plan_row
from pyvelo.engine.diff import diff
from pyvelo.engine.document import Context, nest, read_document, target
from pyvelo.engine.json import Json, copy_json, is_dict
from pyvelo.engine.paths import FieldStep, ItemStep, Path
from pyvelo.engine.places import Scope
from pyvelo.engine.records import (
    INSTEAD_OWN_FAMILY_KEY,
    OWN_FAMILY_KEY,
    DocumentError,
)
from pyvelo.engine.schema import Object
from pyvelo.engine.writing import document

from .document_support import EDGE_FW, EDGE_QOS, FIREWALL, QOS, RULES, qos, rules_of
from .test_templates import OUTBOUND, SEGMENT, STORED_FIREWALL, outbound_of

V4_MASK = "255.255.255.255"
V6_MASK = "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"
CASES = [(FIREWALL, EDGE_FW, OUTBOUND), (QOS, EDGE_QOS, RULES)]
MODULES = {FIREWALL: "firewall", QOS: "QOS"}
ADDRESSES = {"IPv4": ("sip", "dip"), "IPv6": ("sipV6", "dipV6")}
OTHER = {"IPv4": "IPv6", "IPv6": "IPv4"}
MASKS = {"IPv4": V4_MASK, "IPv6": V6_MASK}


def _stored(root: Object) -> Json:
    return copy_json(STORED_FIREWALL) if root is FIREWALL else qos()


def _match(root: Object, value: Json) -> dict[str, Json]:
    rules = outbound_of(value) if root is FIREWALL else rules_of(value)
    (rule,) = (r for r in rules if is_dict(r) and r.get("name") == "r")
    assert is_dict(rule)
    match = rule["match"]
    assert is_dict(match)
    return match


def _added(root: Object, family: str) -> dict[str, Json]:
    match: dict[str, Json] = {"ipVersion": family, "proto": 6}
    if root is FIREWALL:
        return {"match": match, "action": {"allow_or_deny": "allow"}}
    return {"match": match, "action": {"QoS": {}}}


@pytest.mark.parametrize(("root", "scope", "where"), CASES)
@pytest.mark.parametrize(("before", "after"), [("IPv4", "IPv6"), ("IPv6", "IPv4")])
def test_a_family_change_takes_the_new_familys_masks(
    root: Object, scope: Scope, where: Path, before: str, after: str
) -> None:
    ctx = Context(scope)
    added = nest(where, {"r": _added(root, before)})
    first = read_document(root, added, _stored(root), ctx=ctx).value
    assert _match(root, first)["ssm"] == MASKS[before]
    changed = nest(where, {"r": {"match": {"ipVersion": after}}})
    second = read_document(root, changed, first, ctx=ctx).value
    match = _match(root, second)
    assert (match["ipVersion"], match["ssm"], match["dsm"]) == (
        after,
        MASKS[after],
        MASKS[after],
    )
    gone = {"IPv4": {"sipV6", "dipV6"}, "IPv6": {"sip", "dip"}}[after]
    assert gone.isdisjoint(match)


@pytest.mark.parametrize(("root", "scope", "where"), CASES)
def test_a_mask_stated_beside_a_family_change_is_kept(
    root: Object, scope: Scope, where: Path
) -> None:
    ctx = Context(scope)
    added = nest(where, {"r": _added(root, "IPv4")})
    first = read_document(root, added, _stored(root), ctx=ctx).value
    stated = "ffff:ffff:ffff:ffff::"
    changed = nest(where, {"r": {"match": {"ipVersion": "IPv6", "dsm": stated}}})
    match = _match(root, read_document(root, changed, first, ctx=ctx).value)
    assert (match["ssm"], match["dsm"]) == (V6_MASK, stated)


@pytest.mark.parametrize(("root", "scope", "where"), CASES)
@pytest.mark.parametrize(("before", "after"), [("IPv4", "IPv4v6"), ("IPv4v6", "IPv4")])
def test_a_family_change_between_ipv4_mask_families_keeps_a_stored_mask(
    root: Object, scope: Scope, where: Path, before: str, after: str
) -> None:
    ctx = Context(scope)
    rule = _added(root, before)
    match = rule["match"]
    assert is_dict(match)
    rule["match"] = {
        **match,
        "sip": "10.1.0.0",
        "ssm": "255.255.0.0",
        "dip": "10.2.0.0",
        "dsm": "255.255.0.0",
    }
    first = read_document(root, nest(where, {"r": rule}), _stored(root), ctx=ctx).value
    assert _match(root, first)["ssm"] == "255.255.0.0"
    changed = nest(where, {"r": {"match": {"ipVersion": after}}})
    match = _match(root, read_document(root, changed, first, ctx=ctx).value)
    assert (match["ipVersion"], match["ssm"], match["dsm"]) == (
        after,
        "255.255.0.0",
        "255.255.0.0",
    )


@pytest.mark.parametrize(("root", "scope", "where"), CASES)
def test_a_stored_rule_without_a_family_moves_from_ipv4(
    root: Object, scope: Scope, where: Path
) -> None:
    ctx = Context(scope)
    added = nest(where, {"r": _added(root, "IPv4")})
    first = read_document(root, added, _stored(root), ctx=ctx).value
    del _match(root, first)["ipVersion"]
    changed = nest(where, {"r": {"match": {"ipVersion": "IPv6"}}})
    match = _match(root, read_document(root, changed, first, ctx=ctx).value)
    found = (match["ipVersion"], match["ssm"], match["dsm"])
    assert found == ("IPv6", V6_MASK, V6_MASK)


def test_an_ipv6_move_with_its_masks_stated_reads_back_to_itself() -> None:
    ctx = Context(EDGE_FW)
    added = nest(OUTBOUND, {"r": _added(FIREWALL, "IPv4")})
    s = read_document(FIREWALL, added, _stored(FIREWALL), ctx=ctx).value
    t = copy_json(s)
    match = _match(FIREWALL, t)
    match.update({"ipVersion": "IPv6", "ssm": V6_MASK, "dsm": V6_MASK})
    match.update({"sipV6": "any", "dipV6": "any"})
    for key in ("sip", "dip"):
        match.pop(key, None)
    doc = document(FIREWALL, diff(FIREWALL, s, t, EDGE_FW), s, EDGE_FW)
    read = target(FIREWALL, doc, s, ctx=ctx)
    assert diff(FIREWALL, t, read, EDGE_FW) == ()


def _held(root: Object, scope: Scope, where: Path, family: str) -> Json:
    added = nest(where, {"r": _added(root, family)})
    held = read_document(root, added, _stored(root), ctx=Context(scope)).value
    _match(root, held)[ADDRESSES[family][1]] = (
        "fd00::1" if family == "IPv6" else "10.0.0.1"
    )
    return held


@pytest.mark.parametrize(("root", "scope", "where"), CASES)
@pytest.mark.parametrize("after", ["IPv4", "IPv6"])
def test_a_family_change_sends_a_row_of_the_new_family_only(
    root: Object, scope: Scope, where: Path, after: str
) -> None:
    held = _held(root, scope, where, OTHER[after])
    changed = nest(where, {"r": {"match": {"ipVersion": after}}})
    match = _match(root, plan_row(MODULES[root], held, changed, Context(scope)).payload)
    assert match["ipVersion"] == after
    assert set(ADDRESSES[OTHER[after]]).isdisjoint(match)
    assert [match.get(key) for key in ADDRESSES[after]] == ["any", "any"]


@pytest.mark.parametrize(("root", "scope", "where"), CASES)
@pytest.mark.parametrize("after", ["IPv4", "IPv6"])
@pytest.mark.parametrize("applied", [False, True])
def test_a_family_change_read_three_ways_sends_a_row_of_the_new_family_only(
    root: Object, scope: Scope, where: Path, after: str, *, applied: bool
) -> None:
    held = _held(root, scope, where, OTHER[after])
    changed = nest(where, {"r": {"match": {"ipVersion": after}}})
    before = changed if applied else {}
    plan = plan_row(MODULES[root], held, changed, Context(scope), before=before)
    match = _match(root, plan.payload)
    assert match["ipVersion"] == after
    assert set(ADDRESSES[OTHER[after]]).isdisjoint(match)
    assert [match.get(key) for key in ADDRESSES[after]] == ["any", "any"]


@pytest.mark.parametrize(("root", "scope", "where"), CASES)
def test_a_move_to_both_families_sends_all_four_addresses(
    root: Object, scope: Scope, where: Path
) -> None:
    held = _held(root, scope, where, "IPv6")
    changed = nest(where, {"r": {"match": {"ipVersion": "IPv4v6"}}})
    match = _match(root, plan_row(MODULES[root], held, changed, Context(scope)).payload)
    assert [match.get(key) for key in ("sip", "dip", "sipV6", "dipV6")] == [
        "any",
        "any",
        "any",
        "fd00::1",
    ]


@pytest.mark.parametrize(("root", "scope", "where"), CASES)
@pytest.mark.parametrize("after", ["IPv4", "IPv6"])
def test_a_document_of_a_family_change_does_not_restate_the_old_family(
    root: Object, scope: Scope, where: Path, after: str
) -> None:
    ctx = Context(scope)
    s = _held(root, scope, where, OTHER[after])
    changed = nest(where, {"r": {"match": {"ipVersion": after}}})
    t = read_document(root, changed, s, ctx=ctx).value
    doc = document(root, diff(root, s, t, scope), s, scope)
    read = target(root, doc, s, ctx=ctx)
    assert set(ADDRESSES[OTHER[after]]).isdisjoint(_match(root, read))
    assert diff(root, t, read, scope) == ()


V4_FLAGS = ("sip_prenat_enabled", "dip_prenat_enabled")
V6_FLAGS = ("sip_prenat_enabledV6", "dip_prenat_enabledV6")
FLAGS = {"IPv4": V4_FLAGS, "IPv6": V6_FLAGS, "IPv4v6": (*V4_FLAGS, *V6_FLAGS)}


@pytest.mark.parametrize(
    ("before", "after"),
    [("IPv4", "IPv6"), ("IPv4", "IPv4v6"), ("IPv6", "IPv4"), ("IPv6", "IPv4v6")],
)
@pytest.mark.parametrize("mode", ["plan", "first", "revert"])
def test_a_qos_family_change_sends_the_new_familys_pre_nat_flags_only(
    before: str, after: str, mode: str
) -> None:
    held = _held(QOS, EDGE_QOS, RULES, before)
    changed = nest(RULES, {"r": {"match": {"ipVersion": after}}})
    since = {"plan": None, "first": {}, "revert": changed}[mode]
    plan = plan_row("QOS", held, changed, Context(EDGE_QOS), before=since)
    match = _match(QOS, plan.payload)
    assert {key: match[key] for key in match if "prenat" in key} == dict.fromkeys(
        FLAGS[after], 0
    )


def _stored_ipv4_with_blank_v6_keys() -> Json:
    rule: Json = {
        "name": "r",
        "match": {"ipVersion": "IPv4", "dipV6": "", "ssm": ""},
        "action": {"allow_or_deny": "allow"},
    }
    return {"segments": [{"segment": copy_json(SEGMENT), "outbound": [rule]}]}


def _moved_to_ipv6(s: Json, **match: Json) -> Json:
    t = copy_json(s)
    _match(FIREWALL, t).update({"ipVersion": "IPv6", "dsm": V6_MASK, **match})
    return t


def test_a_move_to_ipv6_that_keeps_a_v6_address_out_is_not_expressible() -> None:
    s = _stored_ipv4_with_blank_v6_keys()
    t = _moved_to_ipv6(s)
    with pytest.raises(DocumentError) as raised:
        _ = document(FIREWALL, diff(FIREWALL, s, t, EDGE_FW), s, EDGE_FW)
    assert raised.value.rule == "not_expressible"
    assert raised.value.data == {
        "kind": "a_removed_key_the_rule_family_holds",
        "family": "IPv6",
        "why": OWN_FAMILY_KEY,
        "instead": INSTEAD_OWN_FAMILY_KEY,
    }
    assert raised.value.path.steps[-1] == FieldStep("sipV6")


def test_a_move_to_ipv6_keeps_a_stored_blank_mask_and_address_it_states() -> None:
    s = _stored_ipv4_with_blank_v6_keys()
    t = _moved_to_ipv6(s, sipV6="any")
    doc = document(FIREWALL, diff(FIREWALL, s, t, EDGE_FW), s, EDGE_FW)
    read = target(FIREWALL, doc, s, ctx=Context(EDGE_FW))
    assert diff(FIREWALL, t, read, EDGE_FW) == ()
    match = _match(FIREWALL, read)
    assert (match["ssm"], match["dsm"], match["dipV6"]) == ("", V6_MASK, "")


def test_a_move_to_ipv6_resets_a_stored_blank_mask_it_does_not_state() -> None:
    s = _stored_ipv4_with_blank_v6_keys()
    changed = nest(OUTBOUND, {"r": {"match": {"ipVersion": "IPv6"}}})
    match = _match(FIREWALL, target(FIREWALL, changed, s, ctx=Context(EDGE_FW)))
    assert (match["ssm"], match["dsm"], match["dipV6"]) == (V6_MASK, V6_MASK, "any")


def _no_family(**match: Json) -> Json:
    rule: Json = {
        "name": "r",
        "match": {"ipVersion": None, **match},
        "action": {"allow_or_deny": "allow"},
    }
    return {"segments": [{"segment": copy_json(SEGMENT), "outbound": [rule]}]}


def test_a_rule_with_no_family_holds_every_familys_addresses() -> None:
    s = _no_family(sip="10.0.0.1", sipV6="fd00::1")
    for key in ("sip", "sipV6"):
        t = copy_json(s)
        del _match(FIREWALL, t)[key]
        with pytest.raises(DocumentError) as raised:
            _ = document(FIREWALL, diff(FIREWALL, s, t, EDGE_FW), s, EDGE_FW)
        assert raised.value.data["kind"] == "a_removed_key_the_rule_family_holds"
        assert raised.value.data["family"] is None
        nulled = nest(OUTBOUND, {"r": {"match": {key: None}}})
        with pytest.raises(DocumentError) as raised:
            _ = target(FIREWALL, nulled, s, ctx=Context(EDGE_FW))
        assert raised.value.rule == "null_refused"


PROFILE_FW = Scope("profile", "firewall")


def _no_ip_version() -> Json:
    rule: Json = {
        "name": "r",
        "match": {"sip": "any", "dip": "any"},
        "action": {"allow_or_deny": "allow"},
    }
    return {"segments": [{"segment": copy_json(SEGMENT), "outbound": [rule]}]}


def _match_key(key: str) -> Path:
    rule = OUTBOUND.child(ItemStep("r")).child(FieldStep("match"))
    return rule.child(FieldStep(key))


def test_a_pin_on_a_key_of_another_family_is_left_out() -> None:
    s = _no_ip_version()
    doc = document(FIREWALL, (), s, PROFILE_FW, [_match_key("sipV6")])
    assert doc == {}
    read = target(FIREWALL, doc, s, ctx=Context(PROFILE_FW))
    assert diff(FIREWALL, s, read, PROFILE_FW) == ()


def test_a_pin_on_an_absent_key_of_the_rules_family_writes_its_default() -> None:
    s = _no_ip_version()
    del _match(FIREWALL, s)["sip"]
    doc = document(FIREWALL, (), s, PROFILE_FW, [_match_key("sip")])
    read = target(FIREWALL, doc, s, ctx=Context(PROFILE_FW))
    assert _match(FIREWALL, read)["sip"] == "any"


def test_a_document_pinning_a_key_of_another_family_is_refused() -> None:
    s = _no_ip_version()
    doc = nest(OUTBOUND, {"r": {"match": {"sipV6": {"_pin": "any"}}}})
    with pytest.raises(DocumentError) as raised:
        _ = target(FIREWALL, doc, s, ctx=Context(PROFILE_FW))
    assert raised.value.rule == "other_family"
