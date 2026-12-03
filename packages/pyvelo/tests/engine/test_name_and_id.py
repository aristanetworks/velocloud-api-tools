from typing import Final

import pytest
from pyvelo.client.models.configuration import FirewallData, QosData
from pyvelo.engine.diff import diff
from pyvelo.engine.document import Context, DocumentError, target
from pyvelo.engine.json import Json
from pyvelo.engine.paths import FieldStep, ItemStep, Path
from pyvelo.engine.places import Scope
from pyvelo.engine.schema import schema_of

FIREWALL: Final = schema_of(FirewallData)
SCOPE: Final = Scope("profile", "firewall")
_PF: Final[Json] = {"type": "port_forwarding"}


def _rule(name: str, rule_id: str | None = None) -> dict[str, Json]:
    found: dict[str, Json] = {"name": name, "match": {}, "action": _PF}
    if rule_id is not None:
        found["ruleLogicalId"] = rule_id
    return found


def _held(*rules: dict[str, Json]) -> Json:
    return {"inboundV6": list(rules)}


CLASHING: Final = _held(_rule("b", "a"), _rule("a"))


def _read(doc: Json, held: Json) -> Json:
    return target(FIREWALL, doc, held, ctx=Context(SCOPE))


@pytest.mark.parametrize(
    "body",
    [
        pytest.param({"_op": "delete"}, id="delete"),
        pytest.param({"match": {"dport_low": 80}}, id="edit"),
    ],
)
def test_a_key_that_is_one_rules_name_and_another_rules_id_is_refused(
    body: Json,
) -> None:
    with pytest.raises(DocumentError) as raised:
        _ = _read({"inboundV6": {"a": body}}, CLASHING)
    assert raised.value.rule == "name_is_another_id"
    assert raised.value.path == Path((FieldStep("inboundV6"), ItemStep("a")))
    assert raised.value.data == {"by_name": [1], "by_id": [0]}


def test_a_delete_of_that_key_applied_twice_removes_nothing_else() -> None:
    doc: Json = {"inboundV6": {"a": {"_op": "delete"}}}
    with pytest.raises(DocumentError):
        _ = _read(doc, CLASHING)
    once = _read(doc, _held(_rule("b", "x"), _rule("a")))
    assert once == _held(_rule("b", "x"))
    assert diff(FIREWALL, once, _read(doc, once), SCOPE) == ()


def test_a_rule_named_by_its_id_is_still_found() -> None:
    held = _held(_rule("b", "a"), _rule("c"))
    once = _read({"inboundV6": {"a": {"_op": "delete"}}}, held)
    assert once == _held(_rule("c"))


def test_a_key_that_is_a_rules_name_and_its_own_id_is_not_refused() -> None:
    held = _held(_rule("a", "a"), _rule("c"))
    once = _read({"inboundV6": {"a": {"_op": "delete"}}}, held)
    assert once == _held(_rule("c"))


def test_business_policy_rules_are_refused_the_same_way() -> None:
    qos = schema_of(QosData)
    scope = Scope("profile", "QOS")
    rule: dict[str, Json] = {"name": "b", "ruleLogicalId": "a"}
    held: Json = {
        "segments": [
            {
                "segment": {"segmentId": 0, "name": "Global Segment"},
                "rules": [rule, {"name": "a"}],
            }
        ]
    }
    doc: Json = {"segments": {"Global Segment": {"rules": {"a": {"_op": "delete"}}}}}
    with pytest.raises(DocumentError) as raised:
        _ = target(qos, doc, held, ctx=Context(scope))
    assert raised.value.rule == "name_is_another_id"


def test_a_segment_delete_by_a_name_another_segment_holds_as_its_id_is_refused() -> (
    None
):
    qos = schema_of(QosData)
    held: Json = {
        "segments": [
            {"segment": {"segmentId": 0, "name": "Global Segment"}, "rules": []},
            {"segment": {"segmentId": 3, "name": "0"}, "rules": []},
        ]
    }
    doc: Json = {"segments": {"0": {"_op": "delete"}}}
    with pytest.raises(DocumentError) as raised:
        _ = target(qos, doc, held, ctx=Context(Scope("profile", "QOS")))
    assert raised.value.rule == "name_is_another_id"
