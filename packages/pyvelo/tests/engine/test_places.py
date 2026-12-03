from typing import cast

from pyvelo.client.models.configuration import DeviceSettingsData, QosData
from pyvelo.client.models.configuration.device_settings.root import (
    EdgeZscaler,
    ModelLanInterfaces,
)
from pyvelo.client.models.configuration.device_settings.segment import SegmentCss
from pyvelo.client.models.configuration.qos.rule import QosRule
from pyvelo.core import VcoModel
from pyvelo.engine.json import ABSENT, Json
from pyvelo.engine.pairing import value_at
from pyvelo.engine.paths import AtStep, EntryStep, FieldStep, ItemStep, Path
from pyvelo.engine.places import (
    Place,
    Scope,
    entry_place,
    field_place,
    item_place,
    object_children,
    root_place,
    tuple_place,
    variant,
)
from pyvelo.engine.schema import (
    List,
    Map,
    Node,
    Object,
    Opaque,
    Scalar,
    Tuple,
    Union,
    Whole,
    schema_of,
)


class _Holder(VcoModel):
    pair: tuple[str, int]
    mapped: dict[str, int]


QOS = schema_of(QosData)
HOLDER = schema_of(_Holder)
DEVICE = schema_of(DeviceSettingsData)


def _union_of(*variants: Node) -> Place:
    return Place(Path(), Union(variants, None), None)


def test_a_declared_key_and_an_unknown_key() -> None:
    children = dict(object_children(root_place(QOS), {"segments": [], "futureKey": 1}))
    assert children["segments"].field is QOS.field("segments")
    assert children["segments"].path == Path((FieldStep("segments"),))
    assert children["futureKey"].field is None
    assert isinstance(children["futureKey"].node, Opaque)


def test_a_field_is_found_under_its_other_keys() -> None:
    rule = schema_of(QosRule)
    place = Place(Path(()), rule, None)
    children = dict(object_children(place, {"rule_logical_id": "x"}))
    assert children["rule_logical_id"].field is rule.field("rule_logical_id")
    assert children["rule_logical_id"].path == Path((FieldStep("ruleLogicalId"),))


def test_children_follow_the_order_of_the_value() -> None:
    value: Json = {"zzz": 1, "segments": [], "aaa": 2}
    keys = [key for key, _ in object_children(root_place(QOS), value)]
    assert keys == ["zzz", "segments", "aaa"]


def test_a_tagged_union_picks_its_variant() -> None:
    lan = cast("List", schema_of(ModelLanInterfaces).field("interfaces").node)
    place = Place(Path(()), lan.item, None)
    wired = variant(place, {"type": "wired"})
    assert wired is not None
    assert cast("Object", wired.node).cls.__name__ == "LanWiredInterface"
    wireless = variant(place, {"name": "WLAN1"})
    assert wireless is not None
    assert cast("Object", wireless.node).cls.__name__ == "LanWirelessInterface"


def test_a_place_that_is_not_a_union_is_its_own_variant() -> None:
    place = root_place(QOS)
    assert variant(place, {}) is place


def test_an_untagged_union_takes_the_first_variant_of_the_kind() -> None:
    scalar, items = Scalar((str,)), List(Scalar((int,)), Whole())
    place = _union_of(scalar, items)
    picked = variant(place, [1])
    assert picked is not None
    assert picked.node is items
    picked = variant(place, "x")
    assert picked is not None
    assert picked.node is scalar
    assert variant(place, {"a": 1}) is None


def test_a_dict_fits_a_map_in_a_union() -> None:
    entries = Map(Scalar((str,)), Opaque())
    place = _union_of(Scalar((str,)), entries)
    picked = variant(place, {"a": 1})
    assert picked is not None
    assert picked.node is entries


def test_a_union_of_objects_scores_by_the_keys_a_variant_declares() -> None:
    zscaler = schema_of(EdgeZscaler.ZscalerConfig)
    qos = QOS
    place = _union_of(zscaler, qos)
    picked = variant(place, {"segments": []})
    assert picked is not None
    assert picked.node is qos
    picked = variant(place, {"cloud": "x", "enabled": True})
    assert picked is not None
    assert picked.node is zscaler


def test_a_list_of_a_union_has_the_union_for_its_items() -> None:
    css = schema_of(SegmentCss)
    sites = field_place(root_place(css), css.field("sites"))
    assert isinstance(sites.node, List)
    assert isinstance(sites.node.item, Union)
    kinds = [cast("Object", v).cls.__name__ for v in sites.node.item.variants]
    assert kinds == ["CssIpsecSite", "CssGreSite"]
    below = item_place(sites, AtStep(0))
    gre: Json = {"data": {"linkInternalLogicalId": "x", "primaryAddressing": {}}}
    picked = variant(below, gre)
    assert picked is not None
    assert cast("Object", picked.node).cls.__name__ == "CssGreSite"
    picked = variant(below, {"data": {}})
    assert picked is not None
    assert cast("Object", picked.node).cls.__name__ == "CssIpsecSite"


def test_a_tie_between_objects_takes_the_first() -> None:
    place = _union_of(QOS, DEVICE)
    picked = variant(place, {"nothingDeclared": 1})
    assert picked is not None
    assert picked.node is QOS


def test_a_variant_keeps_the_path_and_the_field() -> None:
    lan = cast("List", schema_of(ModelLanInterfaces).field("interfaces").node)
    field = schema_of(ModelLanInterfaces).field("interfaces")
    place = Place(Path((FieldStep("interfaces"),)), lan.item, field)
    picked = variant(place, {"type": "wired"})
    assert picked is not None
    assert picked.path == place.path
    assert picked.field is field


def test_places_below_a_list_a_map_and_a_tuple() -> None:
    items = List(Opaque(), Whole())
    entries = Map(Scalar((str,)), Scalar((int,)))
    pair = Tuple((Scalar((str,)), Scalar((int,))))
    root = Path((FieldStep("a"),))
    below_item = item_place(Place(root, items, None), ItemStep("k"))
    assert below_item.path == root.child(ItemStep("k"))
    assert below_item.node is items.item
    assert below_item.field is None
    below_position = item_place(Place(root, items, None), AtStep(2))
    assert below_position.path == root.child(AtStep(2))
    below_entry = entry_place(Place(root, entries, None), "x")
    assert below_entry.path == root.child(EntryStep("x"))
    assert below_entry.node is entries.value
    below_tuple = tuple_place(Place(root, pair, None), 1)
    assert below_tuple.path == root.child(AtStep(1))
    assert below_tuple.node is pair.items[1]


def test_a_field_place_steps_by_the_wire_name() -> None:
    field = QOS.field("segments")
    place = field_place(root_place(QOS), field)
    assert place.path == Path((FieldStep(field.wire),))
    assert place.node is field.node
    assert place.field is field


def test_a_root_place_is_empty() -> None:
    place = root_place(QOS)
    assert place.path == Path()
    assert place.node is QOS
    assert place.field is None


def test_a_scope_defaults_to_nowhere() -> None:
    assert Scope() == Scope(None, None)
    assert Scope("edge", "qos").layer == "edge"


def test_value_at_names_absent_for_nothing() -> None:
    assert value_at(QOS, {}, Path((FieldStep("segments"),))) is ABSENT


def test_value_at_reads_fields_and_positions() -> None:
    interfaces: Json = {"interfaces": [{"name": "GE1"}, {"name": "GE2"}]}
    lan = schema_of(ModelLanInterfaces)
    path = Path((FieldStep("interfaces"), AtStep(1), FieldStep("name")))
    assert value_at(lan, interfaces, path) == "GE2"
    assert (
        value_at(lan, interfaces, Path((FieldStep("interfaces"), AtStep(2)))) is ABSENT
    )
    assert value_at(lan, interfaces, Path()) == interfaces


def test_value_at_reads_a_field_under_another_of_its_keys() -> None:
    rule = schema_of(QosRule)
    path = Path((FieldStep("ruleLogicalId"),))
    assert value_at(rule, {"rule_logical_id": "x"}, path) == "x"


def test_value_at_reads_a_null_and_a_value_below_a_null() -> None:
    path = Path((FieldStep("segments"),))
    assert value_at(QOS, {"segments": None}, path) is None
    below = path.child(AtStep(0))
    assert value_at(QOS, {"segments": None}, below) is ABSENT


def test_value_at_reads_a_map_entry_and_a_tuple_position() -> None:
    doc: Json = {"pair": ["a", 2], "mapped": {"x": 1, "7": 2}}
    entry = Path((FieldStep("mapped"), EntryStep("x")))
    assert value_at(HOLDER, doc, entry) == 1
    assert value_at(HOLDER, doc, Path((FieldStep("mapped"), EntryStep(7)))) == 2
    assert value_at(HOLDER, doc, Path((FieldStep("mapped"), EntryStep("y")))) is ABSENT
    assert value_at(HOLDER, doc, Path((FieldStep("pair"), AtStep(1)))) == 2
    assert value_at(HOLDER, doc, Path((FieldStep("pair"), AtStep(2)))) is ABSENT


def test_value_at_below_a_value_of_the_wrong_shape_is_absent() -> None:
    doc: Json = {"pair": "text", "mapped": [1]}
    assert value_at(HOLDER, doc, Path((FieldStep("pair"), AtStep(0)))) is ABSENT
    assert value_at(HOLDER, doc, Path((FieldStep("mapped"), EntryStep("x")))) is ABSENT
    assert value_at(HOLDER, [], Path((FieldStep("pair"),))) is ABSENT


def test_value_at_reads_below_a_key_no_field_holds() -> None:
    future: dict[str, Json] = {"a": [10, {"b": 5}], "7": 1}
    doc: dict[str, Json] = {"futureKey": future}
    children = dict(object_children(root_place(QOS), doc))
    path = children["futureKey"].path
    assert value_at(QOS, doc, path) == future
    below = path.child(FieldStep("a")).child(AtStep(1)).child(FieldStep("b"))
    assert value_at(QOS, doc, below) == 5
    assert value_at(QOS, doc, path.child(EntryStep(7))) == 1
    assert value_at(QOS, doc, path.child(AtStep(0))) is ABSENT
    assert value_at(QOS, doc, path.child(FieldStep("zzz"))) is ABSENT
    assert value_at(QOS, {}, path) is ABSENT


def test_value_at_follows_an_item_step() -> None:
    guest: Json = {"segment": {"name": "Guest", "segmentId": 1}}
    first: Json = {"segment": {"name": "Global Segment", "segmentId": 0}}
    doc: Json = {"segments": [first, guest]}
    path = Path((FieldStep("segments"), ItemStep("Guest")))
    assert value_at(QOS, doc, path) == guest
    below = path.child(FieldStep("segment")).child(FieldStep("segmentId"))
    assert value_at(QOS, doc, below) == 1
    missing = Path((FieldStep("segments"), ItemStep("Nope")))
    assert value_at(QOS, doc, missing) is ABSENT
    assert value_at(QOS, {"segments": [guest, guest]}, path) is ABSENT
    assert value_at(QOS, {"segments": {"Guest": 1}}, path) is ABSENT


def test_value_at_compares_an_item_key_under_the_scope() -> None:
    server: Json = {"server": "2001:db8::1"}
    doc: Json = {"ntp": {"servers": [server]}}
    steps = (FieldStep("ntp"), FieldStep("servers"), ItemStep("2001:DB8:0::1"))
    scope = Scope(module="deviceSettings")
    assert value_at(DEVICE, doc, Path(steps), scope=scope) == server
    assert value_at(DEVICE, doc, Path(steps)) is ABSENT


def test_value_at_finds_an_item_whose_key_folds_case() -> None:
    fixed: Json = {"macAddress": "aa:bb:cc:00:00:01", "lanIp": "10.0.0.2"}
    doc: Json = {"lan": {"networks": [{"vlanId": 1, "fixedIp": [fixed]}]}}
    steps = (
        FieldStep("lan"),
        FieldStep("networks"),
        ItemStep(1),
        FieldStep("fixedIp"),
        ItemStep("AA:BB:CC:00:00:01"),
    )
    assert value_at(DEVICE, doc, Path(steps)) == fixed


def test_a_discriminator_that_fails_on_a_value_fits_no_variant() -> None:
    lan = cast("List", schema_of(ModelLanInterfaces).field("interfaces").node)
    assert variant(Place(Path(()), lan.item, None), {"name": 5}) is None
