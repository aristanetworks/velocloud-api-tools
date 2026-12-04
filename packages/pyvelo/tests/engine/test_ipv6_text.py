import pytest
from pyvelo.client.models.configuration.firewall import (
    InboundRuleMatchV6,
    OutboundRuleMatch,
)
from pyvelo.client.models.configuration.firewall.rule_action import InboundNatSettings
from pyvelo.client.models.configuration.qos.rule import QosNatSettings, QosRuleMatch
from pyvelo.core import VcoModel
from pyvelo.engine.annotations import IPV6_TEXT, Equivalent, ipv6_text
from pyvelo.engine.diff import diff
from pyvelo.engine.document import Context, nest, read_document
from pyvelo.engine.json import Json, copy_json, is_dict
from pyvelo.engine.paths import Path
from pyvelo.engine.places import Scope
from pyvelo.engine.schema import Object, schema_of

from .document_support import EDGE_FW, EDGE_QOS, FIREWALL, QOS, RULES, qos, rules_of
from .test_templates import OUTBOUND, STORED_FIREWALL, outbound_of

EXPANDED = "2001:0DB8:0000:0000:0000:0000:0000:0001"
SHORT = "2001:db8::1"
CASES = [(FIREWALL, EDGE_FW, OUTBOUND), (QOS, EDGE_QOS, RULES)]


@pytest.mark.parametrize(
    ("text", "canonical"),
    [
        (EXPANDED, SHORT),
        ("2001:0DB8:0000::/32", "2001:db8::/32"),
        ("2001:DB8::1/64", "2001:db8::1/64"),
        ("any", "any"),
        ("10.0.0.1", "10.0.0.1"),
        ("not:an:address", "not:an:address"),
    ],
)
def test_ipv6_text_is_the_compressed_lower_case_form(text: str, canonical: str) -> None:
    assert ipv6_text(text) == canonical


@pytest.mark.parametrize("match", [OutboundRuleMatch, InboundRuleMatchV6, QosRuleMatch])
def test_every_ipv6_match_address_declares_the_ipv6_form(match: type[VcoModel]) -> None:
    node = schema_of(match)
    wires = [f.wire for f in node.fields if f.wire in {"sipV6", "dipV6"}]
    assert wires
    for wire in wires:
        found = node.by_key(wire)
        assert found is not None
        assert found.annotation(Equivalent) is IPV6_TEXT


@pytest.mark.parametrize(
    ("model", "wire"),
    [
        (InboundNatSettings, "lan_ip"),
        (QosNatSettings, "sourceIp"),
        (QosNatSettings, "destIp"),
    ],
)
def test_every_ipv6_action_address_declares_the_ipv6_form(
    model: type[VcoModel], wire: str
) -> None:
    found = schema_of(model).by_key(wire)
    assert found is not None
    assert found.annotation(Equivalent) is IPV6_TEXT


def _stored(root: Object) -> Json:
    return copy_json(STORED_FIREWALL) if root is FIREWALL else qos()


def _rules(root: Object, value: Json) -> list[Json]:
    return outbound_of(value) if root is FIREWALL else rules_of(value)


def _body(root: Object, address: str) -> dict[str, Json]:
    match: dict[str, Json] = {"ipVersion": "IPv6", "dipV6": address}
    if root is FIREWALL:
        return {"match": match, "action": {"allow_or_deny": "allow"}}
    return {"match": match, "action": {"QoS": {}}}


@pytest.mark.parametrize(("root", "scope", "where"), CASES)
def test_an_address_stated_in_another_form_is_written_compressed_once(
    root: Object, scope: Scope, where: Path
) -> None:
    ctx = Context(scope)
    document = nest(where, {"v6": _body(root, EXPANDED)})
    first = read_document(root, document, _stored(root), ctx=ctx).value
    (added,) = _rules(root, first)
    assert is_dict(added)
    match = added["match"]
    assert is_dict(match)
    assert match["dipV6"] == SHORT
    again = read_document(root, document, first, ctx=ctx).value
    assert diff(root, first, again, scope) == ()


@pytest.mark.parametrize(("root", "scope", "where"), CASES)
def test_a_stored_address_restated_in_another_form_plans_nothing(
    root: Object, scope: Scope, where: Path
) -> None:
    ctx = Context(scope)
    stored = read_document(
        root, nest(where, {"v6": _body(root, SHORT)}), _stored(root), ctx=ctx
    ).value
    restated = nest(where, {"v6": {"match": {"dipV6": EXPANDED}}})
    again = read_document(root, restated, stored, ctx=ctx).value
    assert diff(root, stored, again, scope) == ()
