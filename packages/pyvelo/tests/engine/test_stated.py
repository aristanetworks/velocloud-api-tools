from typing import TYPE_CHECKING

from pyvelo.engine import layers
from pyvelo.engine.diff import Remove, Set
from pyvelo.engine.document import Context, nest, plan_edits, read_document
from pyvelo.engine.paths import FieldStep, ItemStep, Path
from pyvelo.engine.stated import StatedPlaces, stated

from .document_support import EDGE_QOS, PROFILE_QOS, QOS, RULES, qos
from .test_legacy_flags import EDGE_DS, routed_interface_fields
from .test_target_lists import rule

if TYPE_CHECKING:
    from pyvelo.engine.json import Json


def _at(*steps: str | ItemStep) -> Path:
    return Path(
        (*RULES.steps, *(s if isinstance(s, ItemStep) else FieldStep(s) for s in steps))
    )


def test_a_list_value_states_its_items_by_pairing_not_all_beneath_them() -> None:
    s = qos(rule("Web"), rule("Mail"))
    doc = nest(RULES, [{"name": "Web", "match": {"dscp": 5}}])
    found = stated(QOS, doc, s, PROFILE_QOS)
    web = ItemStep("Web")
    assert found.holds(Set(_at(web, "match", "dscp"), None, 5))
    assert not found.holds(
        Set(_at(web, "action", "allowConditionalBh"), before=None, after=True)
    )
    assert found.holds(Remove(_at(ItemStep("Mail")), rule("Mail")))


def test_a_field_whose_wire_is_an_item_key_text_is_not_that_item() -> None:
    s = qos(rule("Web"))
    found = stated(QOS, nest(RULES, {"Web": {"match": {"dscp": 5}}}), s, PROFILE_QOS)
    item = _at(ItemStep("Web"), "match", "dscp")
    field = Path(
        (*RULES.steps, FieldStep("Web"), FieldStep("match"), FieldStep("dscp"))
    )
    assert found.holds(Set(item, None, 5))
    assert not found.holds(Set(field, None, 5))
    by_field = StatedPlaces(places=frozenset({field}))
    assert not by_field.holds(Set(item, None, 5))
    assert by_field.holds(Set(field, None, 5))


def test_an_nsd_rule_states_its_row_and_its_family_markers() -> None:
    s = qos(rule("Web", match={"ipVersion": "IPv6"}))
    found = stated(QOS, nest(RULES, {"Web": {"match": {"nsd": "GW"}}}), s, EDGE_QOS)
    web = ItemStep("Web")
    for steps in (
        ("match", "dipV6"),
        ("action", "routeType"),
        ("action", "edge2DataCenterRouteAction", "routeCfg", "logicalId"),
    ):
        assert found.states(_at(web, *steps)), steps
    assert not found.states(_at(web, "match", "dip"))
    v4 = stated(
        QOS,
        nest(RULES, {"Web": {"match": {"nsd": "GW", "ipVersion": "IPv4"}}}),
        s,
        EDGE_QOS,
    )
    assert v4.states(_at(web, "match", "dip"))
    assert v4.states(_at(web, "match", "ipVersion"))


def test_a_stated_governed_field_holds_its_legacy_flag() -> None:
    obj, flag, sibling = routed_interface_fields()
    assert sibling in layers.governed(obj)
    held: dict[str, Json] = {flag: False, sibling.wire: False}
    found = stated(obj, {sibling.wire: True}, held, EDGE_DS)
    assert found.holds(Set(Path((FieldStep(flag),)), before=False, after=True))
    assert not stated(obj, {}, held, EDGE_DS).holds(
        Set(Path((FieldStep(flag),)), before=False, after=True)
    )


def test_a_rename_maps_the_new_path_to_the_stored_one() -> None:
    s = qos(rule("Web"))
    found = stated(QOS, nest(RULES, {"Web": {"name": "Www"}}), s, PROFILE_QOS)
    assert found.renames == ((_at(ItemStep("Www")), _at(ItemStep("Web"))),)


def test_a_choice_over_a_rule_with_no_schedulers_holds_the_objects_it_writes() -> None:
    held = qos(
        {
            "name": "1",
            "match": {},
            "action": {
                "edge2EdgeRouteAction": {},
                "edge2DataCenterRouteAction": {},
                "edge2CloudRouteAction": {},
                "QoS": {},
            },
        }
    )
    doc = nest(RULES, {"1": {"priority": "high"}})
    reading = read_document(QOS, doc, held, ctx=Context(PROFILE_QOS))
    edits = plan_edits(QOS, held, reading, PROFILE_QOS)
    assert edits
    found = stated(QOS, doc, held, PROFILE_QOS)
    assert all(found.holds(edit) for edit in edits)
