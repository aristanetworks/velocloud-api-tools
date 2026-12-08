from dataclasses import replace
from typing import Any, cast

import pytest
from pyvelo.client.models.configuration import DeviceSettingsData, WanData
from pyvelo.engine import choices, layers, pairing
from pyvelo.engine.diff import Add, Move, Remove, Set
from pyvelo.engine.document import Context, nest, plan_edits, read_document
from pyvelo.engine.json import ABSENT, Json
from pyvelo.engine.paths import AtStep, FieldStep, ItemStep, Path
from pyvelo.engine.places import Scope
from pyvelo.engine.schema import schema_of
from pyvelo.engine.stated import StatedPlaces, stated

from .document_support import EDGE_QOS, PROFILE_QOS, QOS, RULES, qos
from .strategies import fills_its_layer_defaults
from .test_ds_rules import _ds, _seg  # pyright: ignore[reportPrivateUsage]
from .test_layer_flags import EDGE_DS, routed_interface_fields
from .test_target_lists import rule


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


def test_a_fill_holds_the_exact_json_type_of_its_value() -> None:
    path = Path((FieldStep("enabled"),))
    found = StatedPlaces(fills={path: False})

    assert found.holds(Set(path, ABSENT, after=False))
    assert not found.holds(Set(path, ABSENT, 0))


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


def test_a_stated_judged_field_holds_its_flag() -> None:
    obj, flag, sibling = routed_interface_fields()
    assert sibling in [judged.field for judged in layers.judged_fields(obj)]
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


def _cs0(*route: str) -> Path:
    return _at(ItemStep("Web"), "action", *route, "linkOuterDscpTag")


def test_c2_a_stated_direct_does_not_hold_a_written_cs0() -> None:
    s = qos(rule("Web"))
    doc = nest(RULES, {"Web": {"network_service": "direct"}})
    found = stated(QOS, doc, s, PROFILE_QOS)
    edits = plan_edits(
        QOS, s, read_document(QOS, doc, s, ctx=Context(PROFILE_QOS)), PROFILE_QOS
    )
    assert all(found.holds(e) for e in edits)
    invented = Set(_cs0("edge2CloudRouteAction"), None, "CS0")
    assert not found.holds(invented)
    assert not found.holds(Set(_cs0("edge2CloudRouteAction"), "CS1", "CS0"))
    multipath = nest(RULES, {"Web": {"network_service": "multipath"}})
    assert stated(QOS, multipath, s, PROFILE_QOS).holds(invented)


def test_c2_an_emptied_row_value_holds_no_set_beneath_it() -> None:
    s = qos(rule("Web"))
    doc = nest(RULES, {"Web": {"network_service": "direct"}})
    found = stated(QOS, doc, s, PROFILE_QOS)
    cfg = _at(ItemStep("Web"), "action", "edge2CloudRouteAction", "routeCfg")
    assert not found.holds(Set(cfg.child(FieldStep("type")), None, "wssIntegration"))
    assert found.holds(Set(cfg.child(FieldStep("type")), "wssIntegration", ABSENT))
    assert found.holds(Set(cfg, None, {}))


def test_c2_a_merge_holds_no_delete_of_what_it_merges_into() -> None:
    s = qos(rule("A"), rule("B"))
    found = stated(QOS, nest(RULES, {"A": {"match": {"dscp": 5}}}), s, PROFILE_QOS)
    a = _at(ItemStep("A"))
    assert found.holds(Set(a.child(FieldStep("match")).child(FieldStep("dscp")), 1, 5))
    assert not found.holds(Remove(a, rule("A")))
    assert not found.holds(Set(a.child(FieldStep("match")), {}, ABSENT))
    deleted = stated(QOS, nest(RULES, {"A": {"_op": "delete"}}), s, PROFILE_QOS)
    assert deleted.holds(Remove(a, rule("A")))


def test_c2_a_rename_an_add_or_a_position_holds_no_invented_add() -> None:
    s = qos(rule("A"), rule("B"))
    for doc in (
        nest(RULES, {"A": {"name": "A2"}}),
        nest(RULES, {"X": {"_op": "add"}}),
        nest(RULES, {"A": {"_position": "last"}}),
    ):
        found = stated(QOS, doc, s, PROFILE_QOS)
        assert not found.holds(Add(RULES, rule("Evil"), None)), doc
        assert not found.holds(Remove(_at(ItemStep("B")), rule("B"))), doc
    added = stated(QOS, nest(RULES, {"X": {"_op": "add"}}), s, PROFILE_QOS)
    assert added.holds(Add(RULES, rule("X"), None))
    renamed = stated(QOS, nest(RULES, {"A": {"name": "A2"}}), s, PROFILE_QOS)
    assert renamed.holds(Add(RULES, rule("A2"), None))
    assert renamed.holds(Remove(_at(ItemStep("A")), rule("A")))


def test_c2_a_merge_beside_an_add_holds_no_duplicate_of_the_merged_item() -> None:
    s = qos(rule("A"), rule("B"))
    doc = nest(RULES, {"A": {"match": {"dscp": 5}}, "X": {"_op": "add"}})
    found = stated(QOS, doc, s, PROFILE_QOS)
    assert not found.holds(Add(RULES, rule("A"), None))
    assert found.holds(Add(RULES, rule("X"), None))


def test_only_an_unpositioned_new_item_leaves_its_list_unplaced() -> None:
    s = qos(rule("A"))
    unplaced = stated(QOS, nest(RULES, {"X": {}}), s, PROFILE_QOS)
    placed = stated(QOS, nest(RULES, {"X": {"_position": "first"}}), s, PROFILE_QOS)
    assert RULES in unplaced.unplaced
    assert RULES not in placed.unplaced
    assert RULES in placed.orders


def test_a_later_choice_replaces_the_row_of_the_earlier_value_alone() -> None:
    s = qos(rule("Web"))
    scope = PROFILE_QOS
    earlier = stated(
        QOS, nest(RULES, {"Web": {"network_service": "multipath"}}), s, scope
    )
    later = stated(QOS, nest(RULES, {"Web": {"network_service": "direct"}}), s, scope)
    (was,), (now,) = earlier.chosen, later.chosen
    found = choices.replaced(now.place, scope, was.fields, now.fields, now.held)
    assert _cs0("edge2CloudRouteAction") in found
    assert not choices.replaced(now.place, scope, now.fields, now.fields, now.held)
    assert not choices.replaced(was.place, scope, was.fields, was.fields, was.held)


def _nat(inside: str, **more: Json) -> Json:
    return {
        "type": "source",
        "insideCidrIp": inside,
        "insideCidrPrefix": 24,
        "insideNetmask": "255.255.255.0",
        "outsideCidrIp": "10.9.9.9",
        "outsideCidrPrefix": 32,
        "outsideNetmask": "255.255.255.255",
        **more,
    }


def _nat_segment(*rules: Json) -> Json:
    return {"segments": [{"segment": {"name": "a"}, "nat": {"rules": list(rules)}}]}


_NAT_RULES = Path(
    (FieldStep("segments"), ItemStep("a"), FieldStep("nat"), FieldStep("rules"))
)


def test_a_list_value_over_a_positional_list_states_each_item_by_index() -> None:
    root = schema_of(DeviceSettingsData)
    scope = Scope("edge", "deviceSettings")
    s = _nat_segment(_nat("10.0.0.0", description="kept"))
    doc: Json = {"segments": {"a": {"nat": {"rules": [_nat("10.1.0.0")]}}}}
    found = stated(root, doc, s, scope)
    item = _NAT_RULES.child(AtStep(0))
    assert _NAT_RULES in found.lists
    assert found.holds(Set(item.child(FieldStep("insideCidrIp")), "", "10.1.0.0"))
    assert not found.holds(Set(item.child(FieldStep("description")), "kept", "x"))
    assert not found.holds(Set(item.child(FieldStep("insidePort")), ABSENT, after=80))


def test_stated_keys_each_list_once() -> None:
    size = 2000
    s = qos(*(rule(f"R{i}") for i in range(size)))
    doc = nest(RULES, {f"R{i}": {"match": {"dscp": 5}} for i in range(size)})
    calls = 0
    original = pairing.key_of

    def counted(*args: object) -> object:
        nonlocal calls
        calls += 1
        return original(*args)  # pyright: ignore[reportArgumentType]

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(pairing, "key_of", counted)
        found = stated(QOS, doc, s, PROFILE_QOS)
    assert _at(ItemStep(f"R{size - 1}"), "match", "dscp") in found.places
    assert calls < 4 * size


def test_c2_an_unkeyed_add_holds_only_an_add_of_its_own_body_once() -> None:
    root, scope = schema_of(DeviceSettingsData), Scope("edge", "deviceSettings")
    s = _nat_segment(_nat("10.0.0.0"))
    cast("Any", s)["segments"][0]["nat"]["override"] = True
    given = {
        "type": "source",
        "inside_cidr_ip": "10.1.0.0",
        "inside_cidr_prefix": 24,
        "inside_netmask": "255.255.255.0",
        "outside_cidr_ip": "10.9.9.9",
        "outside_cidr_prefix": 32,
        "outside_netmask": "255.255.255.255",
    }
    doc: Json = {"segments": {"a": {"nat": {"rules": {"+": {"_op": "add", **given}}}}}}
    reading = read_document(root, doc, s, ctx=Context(scope))
    edits = plan_edits(root, s, reading, scope)
    found = stated(root, doc, s, scope)
    assert len(edits) == 1
    assert found.unheld(edits) == []
    (add,) = edits
    assert isinstance(add, Add)
    assert not found.holds(Add(add.path, _nat("6.6.6.6"), None))
    assert found.unheld([add, add]) == [add]


def test_a_fill_holds_only_writing_its_value_where_nothing_is_held() -> None:
    held = rule("Web")
    cast("Any", held)["action"]["edge2CloudRouteAction"]["linkOuterDscpTag"] = "CS5"
    doc = nest(RULES, {"Web": {"network_service": "multipath"}})
    found = stated(QOS, doc, qos(held), PROFILE_QOS)
    tag = _cs0("edge2CloudRouteAction")
    assert tag in found.fills
    assert not found.holds(Set(tag, "CS5", "CS0"))
    assert not found.holds(Set(tag, "CS5", "CS7"))
    assert not found.holds(Set(tag, "CS5", ABSENT))
    assert found.holds(Set(tag, ABSENT, "CS0"))
    assert not found.holds(Set(tag, ABSENT, "CS7"))


def _abc() -> Json:
    return qos(rule("A"), rule("B"), rule("C"))


@pytest.mark.parametrize(
    "document",
    [
        {"X": {"match": {"dscp": 1}}},
        {"A": {"name": "A2"}},
        {"A": {"match": {"dscp": 5}}},
    ],
)
def test_an_add_or_a_rename_holds_no_move_in_its_list(document: Json) -> None:
    found = stated(QOS, nest(RULES, document), _abc(), PROFILE_QOS)
    first = Move(_at(ItemStep("B")), None)
    after_a = Move(_at(ItemStep("C")), ItemStep("A"))
    assert not found.holds(first)
    assert not found.holds(after_a)
    assert found.unheld([first]) == [first]
    assert found.unheld([after_a]) == [after_a]


def test_a_positioned_item_holds_its_move_and_no_other_reorder() -> None:
    doc = nest(RULES, {"B": {"_position": {"after": "C"}}})
    found = stated(QOS, doc, _abc(), PROFILE_QOS)
    itself = Move(_at(ItemStep("B")), ItemStep("C"))
    other = Move(_at(ItemStep("C")), ItemStep("A"))
    assert found.holds(itself)
    assert found.unheld([other]) == []
    swap = [Move(_at(ItemStep("C")), None)]
    assert found.unheld(swap) == swap
    reading = read_document(QOS, doc, _abc(), ctx=Context(PROFILE_QOS))
    assert found.unheld(plan_edits(QOS, _abc(), reading, PROFILE_QOS)) == []


def test_an_object_the_document_creates_holds_only_what_it_states() -> None:
    s = qos(rule("Web"))
    doc = nest(RULES, {"Web": {"action": {"QoS": {"rxScheduler": {"bandwidth": 5}}}}})
    found = stated(QOS, doc, s, PROFILE_QOS)
    scheduler = _at(ItemStep("Web"), "action", "QoS", "rxScheduler")
    assert found.holds(Set(scheduler, ABSENT, {"bandwidth": 5}))
    assert not found.holds(Set(scheduler, ABSENT, {"bandwidth": 5, "burst": 99}))
    assert not found.holds(Set(scheduler.child(FieldStep("burst")), ABSENT, 99))
    reading = read_document(QOS, doc, s, ctx=Context(PROFILE_QOS))
    assert found.unheld(plan_edits(QOS, s, reading, PROFILE_QOS)) == []


def test_a_keyed_list_value_with_an_item_of_no_key_holds_the_whole_list() -> None:
    root, scope = schema_of(WanData), Scope("edge", "WAN")
    link: dict[str, Json] = {"addressingVersion": "IPv4", "type": "WIRED", "name": ""}
    stored: Json = {"links": [{**link, "type": "WIRELESS", "name": "x"}]}
    doc: Json = {"links": [link, link]}
    reading = read_document(root, doc, stored, ctx=Context(scope))
    edits = plan_edits(root, stored, reading, scope)
    assert stated(root, doc, stored, scope).unheld(edits) == []


def test_a_removal_named_by_position_is_held_only_for_the_item_deleted() -> None:
    s = qos(rule("x", ruleLogicalId="x"), rule("A"))
    doc = nest(RULES, {"A": {"_op": "delete"}, "x": {"name": "A"}})
    found = stated(QOS, doc, s, PROFILE_QOS)
    first, second = (Path((*RULES.steps, AtStep(i))) for i in (0, 1))
    assert found.holds(Remove(second, rule("A")))
    assert not found.holds(Remove(second, rule("B")))
    assert not found.holds(Remove(first, rule("A", ruleLogicalId="x")))


DS = schema_of(DeviceSettingsData)


def test_a_css_provider_a_document_builds_adds_only_its_fixed_ref() -> None:
    scope = Scope("profile", "deviceSettings")
    stored = _ds(_seg(0), _seg(1, css={"enabled": False}))
    provider: Json = {"logicalId": "00000000-0000-0000-0000-000000003707"}
    doc: Json = {"segments": {"S1": {"css": {"provider": provider}}}}
    edits = plan_edits(
        DS, stored, read_document(DS, doc, stored, ctx=Context(scope)), scope
    )
    found = stated(DS, doc, stored, scope)
    at = Path(
        (FieldStep("segments"), ItemStep("S1"), FieldStep("css"), FieldStep("provider"))
    )
    built = {**provider, "ref": "deviceSettings:css:provider"}
    unheld = found.unheld(edits)
    assert unheld == [Set(at, ABSENT, built)]
    assert fills_its_layer_defaults(DS, found, unheld[0], scope)


def test_a_vpn_section_with_hubs_a_document_builds_adds_only_its_fixed_refs() -> None:
    scope = Scope("profile", "deviceSettings")
    stored = _ds(_seg(0))
    del stored["segments"][0]["vpn"]
    doc: Json = {
        "segments": {"S0": {"vpn": {"enabled": True, "edgeToEdgeHub": {"vpnHubs": []}}}}
    }
    edits = plan_edits(
        DS, stored, read_document(DS, doc, stored, ctx=Context(scope)), scope
    )
    found = stated(DS, doc, stored, scope)
    at = Path((FieldStep("segments"), ItemStep("S0"), FieldStep("vpn")))
    built: Json = {
        "enabled": True,
        "edgeToEdgeHub": {"vpnHubs": [], "ref": "deviceSettings:vpn:edgeHub"},
        "ref": "deviceSettings:vpn:dataCenter",
    }
    unheld = found.unheld(edits)
    assert unheld == [Set(at, ABSENT, built)]
    assert fills_its_layer_defaults(DS, found, unheld[0], scope)


def _fields(*names: str) -> Path:
    return Path(tuple(FieldStep(name) for name in names))


def test_owned_follows_a_union_and_a_replace() -> None:
    a = StatedPlaces(
        places=frozenset({_fields("a"), _fields("b")}),
        created=frozenset({_fields("c")}),
        selecting=frozenset({_fields("b")}),
    )
    b = StatedPlaces(
        items=frozenset({_fields("d")}),
        whole_sections=frozenset({_fields("e")}),
        selectors=frozenset({_fields("e")}),
    )
    assert a.owned == {_fields("a"), _fields("c")}
    assert (a | b).owned == {_fields("a"), _fields("c"), _fields("d")}
    moved = replace(a, selecting=frozenset({_fields("a")}))
    assert moved.owned == {_fields("b"), _fields("c")}
    assert a == replace(a)
