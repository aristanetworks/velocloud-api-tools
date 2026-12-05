import pytest
from pyvelo.engine.diff import diff
from pyvelo.engine.document import Context, nest, read_document, target
from pyvelo.engine.json import Json, copy_json, is_dict
from pyvelo.engine.paths import Path
from pyvelo.engine.places import Scope
from pyvelo.engine.schema import Object
from pyvelo.engine.writing import document

from .document_support import EDGE_FW, EDGE_QOS, FIREWALL, QOS, RULES, qos, rules_of
from .test_templates import OUTBOUND, STORED_FIREWALL, outbound_of

V4_MASK = "255.255.255.255"
V6_MASK = "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"
CASES = [(FIREWALL, EDGE_FW, OUTBOUND), (QOS, EDGE_QOS, RULES)]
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
    for key in ("sip", "dip"):
        match.pop(key, None)
    doc = document(FIREWALL, diff(FIREWALL, s, t, EDGE_FW), s, EDGE_FW)
    read = target(FIREWALL, doc, s, ctx=ctx)
    assert diff(FIREWALL, t, read, EDGE_FW) == ()
