from typing import TYPE_CHECKING, Annotated

import pytest
from hypothesis import given
from pydantic import MISSING
from pydantic import Field as ModelField
from pyvelo.client.models.configuration import DeviceSettingsData
from pyvelo.core import Secret, VcoModel
from pyvelo.core.fields import KeyField
from pyvelo.engine.document import DocumentError
from pyvelo.engine.grammar import (
    key_parts,
    keyed,
    parse,
    parse_at,
    refusals,
    unparse,
)
from pyvelo.engine.json import Json
from pyvelo.engine.parsed import (
    Choice,
    Entries,
    EntryStatement,
    Exact,
    Fields,
    Given,
    Items,
    ItemStatement,
    Mask,
    Null,
    Parsed,
    Pin,
    Position,
    Refused,
    Selector,
    Stated,
    Statement,
)
from pyvelo.engine.paths import AtStep, EntryStep, FieldStep, ItemStep, Path
from pyvelo.engine.places import Place, field_place, item_place, root_place
from pyvelo.engine.schema import List, Map, Object, Union, schema_of

from .document_support import EDGE_FW, FIREWALL, PROFILE_FW, QOS
from .laws import judged
from .strategies import PROPERTY_SETTINGS
from .test_document_laws import Case, cases_with_patch

if TYPE_CHECKING:
    from pyvelo.engine.text import KeyScalar

DEVICE = schema_of(DeviceSettingsData)
SYSLOG = FIREWALL.field("syslog_forwarding").wire
SEGMENTS = DEVICE.field("segments")


class _Vault(VcoModel):
    password: Annotated[str, Secret()] = ""
    note: str = ""


VAULT = schema_of(_Vault)


class _Inner(VcoModel):
    size: int = 0


class _Either(VcoModel):
    holder: dict[str, int] | _Inner | MISSING = MISSING


EITHER = schema_of(_Either)


class _Slot(VcoModel):
    number: int = 0
    size: int = 0
    name: str = ""


class _Slots(VcoModel):
    slots: Annotated[list[_Slot], KeyField("number")] = ModelField(default_factory=list)
    pairs: Annotated[list[_Slot], KeyField("number", "size")] = ModelField(
        default_factory=list
    )
    named: Annotated[list[_Slot], KeyField("name")] = ModelField(default_factory=list)


SLOTS = schema_of(_Slots)


class _Folded(VcoModel):
    slots: Annotated[list[_Slot], KeyField("name", fold_case=True)] = ModelField(
        default_factory=list
    )


FOLDED = schema_of(_Folded)


def _field(parsed: Parsed, wire: str) -> Statement:
    found = [
        item.value
        for item in parsed.body.stated
        if isinstance(item, Stated) and item.field.wire == wire
    ]
    assert len(found) == 1
    return found[0]


def _at(*wires: str) -> Path:
    return Path(tuple(FieldStep(wire) for wire in wires))


def test_a_pinned_value_is_a_pin_of_its_value() -> None:
    parsed = parse(FIREWALL, {SYSLOG: {"_pin": True}}, PROFILE_FW)
    where = _at(SYSLOG)
    assert _field(parsed, SYSLOG) == Pin(where, Given(where, value=True))


def test_a_pin_beside_another_key_is_refused_as_a_directive() -> None:
    written: Json = {"_pin": True, "x": 1}
    parsed = parse(FIREWALL, {SYSLOG: written}, PROFILE_FW)
    assert _field(parsed, SYSLOG) == Refused("directive", written)


def test_a_pin_inside_a_pin_is_the_value_it_holds() -> None:
    parsed = parse(FIREWALL, {SYSLOG: {"_pin": {"_pin": True}}}, PROFILE_FW)
    where = _at(SYSLOG)
    assert _field(parsed, SYSLOG) == Pin(where, Given(where, {"_pin": True}))


def test_a_mask_at_a_secret_field_is_a_mask_and_elsewhere_text() -> None:
    parsed = parse(VAULT, {"password": "***", "note": "***"}, None)
    assert _field(parsed, "password") == Mask(_at("password"))
    assert _field(parsed, "note") == Given(_at("note"), "***")
    pinned = parse(VAULT, {"password": {"_pin": "***"}}, None)
    assert _field(pinned, "password") == Pin(_at("password"), Mask(_at("password")))


def test_null_carries_the_reading_of_its_place() -> None:
    document: Json = {SYSLOG: None}
    where = _at(SYSLOG)
    assert _field(parse(FIREWALL, document, EDGE_FW), SYSLOG) == Null(where, "inherit")
    assert _field(parse(FIREWALL, document, PROFILE_FW), SYSLOG) == Null(
        where, "refused"
    )
    assert _field(parse(FIREWALL, document, None), SYSLOG) == Null(where, None)


def test_a_pinned_null_keeps_the_reading_of_its_place() -> None:
    parsed = parse(FIREWALL, {SYSLOG: {"_pin": None}}, EDGE_FW)
    assert _field(parsed, SYSLOG) == Pin(_at(SYSLOG), Null(_at(SYSLOG), "inherit"))
    offline = parse(FIREWALL, {SYSLOG: {"_pin": None}}, None)
    assert _field(offline, SYSLOG) == Pin(_at(SYSLOG), Null(_at(SYSLOG), None))


def test_an_unknown_key_is_refused_and_the_keys_after_it_are_parsed() -> None:
    fields = parse(VAULT, {"nope": 1, "note": "a"}, None).body
    assert [type(s) for s in fields.stated] == [Refused, Stated]
    assert fields.stated[0] == Refused("unknown_key", 1, "nope")


def test_a_directive_key_and_a_second_spelling_are_refused() -> None:
    fields = parse(VAULT, {"_op": "add", "note": "a", "note ": "b"}, None).body
    assert [s.rule for s in fields.stated if isinstance(s, Refused)] == [
        "directive",
        "unknown_key",
    ]
    twice = parse(FIREWALL, {"securityFeatures": {}, "security_features": 1}, None)
    assert [type(s) for s in twice.body.stated] == [Stated, Refused]
    assert twice.body.stated[1] == Refused("duplicate", 1, "security_features")


def test_a_dict_at_a_union_place_is_a_choice_of_one_reading_per_variant() -> None:
    document: Json = {"segments": [{"dns": {"primaryProvider": {"ref": "x"}}}]}
    parsed = parse(DEVICE, document, None)
    segments = _field(parsed, "segments")
    assert isinstance(segments, Exact)
    segment = segments.items[0]
    assert isinstance(segment, Fields)
    dns = segment.stated[0]
    assert isinstance(dns, Stated)
    assert isinstance(dns.value, Fields)
    provider = dns.value.stated[0]
    assert isinstance(provider, Stated)
    assert isinstance(provider.value, Choice)
    assert [type(node) for node, _ in provider.value.readings] == [Object, List]
    assert [type(found) for _, found in provider.value.readings] == [Fields, Items]
    assert unparse(provider.value) == {"ref": "x"}


def test_a_list_value_reads_its_items_under_each_kind_they_fit() -> None:
    sites: Json = [{"logicalId": "a", "data": {"useCustomSourceIp": True}}]
    document: Json = {"segments": [{"css": {"sites": sites}}]}
    segments = _field(parse(DEVICE, document, None), "segments")
    assert isinstance(segments, Exact)
    segment = segments.items[0]
    assert isinstance(segment, Fields)
    css = segment.stated[0]
    assert isinstance(css, Stated)
    assert isinstance(css.value, Fields)
    found = css.value.stated[0]
    assert isinstance(found, Stated)
    assert isinstance(found.value, Exact)
    base = Path((FieldStep("segments"), AtStep(0), FieldStep("css")))
    where = base.child(FieldStep("sites"))
    assert found.value.path == where
    choice = found.value.items[0]
    assert isinstance(choice, Choice)
    readings = [read for _, read in choice.readings]
    assert [type(read) for read in readings] == [Fields, Fields]
    assert all(
        isinstance(read, Fields) and read.path == where.child(AtStep(0))
        for read in readings
    )
    item = found.value.node.item
    assert isinstance(item, Union)
    kinds = [v for v in item.variants if isinstance(v, Object)]
    gre = next(v for v in kinds if v.cls.__name__ == "CssGreSite")
    data = gre.field("data").node
    assert isinstance(data, Object)
    assert data.by_key("useCustomSourceIp") is not None


def test_item_operations_keep_their_selector_op_body_and_position() -> None:
    document: Json = {
        "segments": {
            "a": {"_op": "add", "_position": {"after": "b"}},
            "+": {"_op": "add"},
            "c": {},
            "d": {"_op": "delete"},
        }
    }
    segments = _field(parse(DEVICE, document, None), "segments")
    assert isinstance(segments, Items)
    a, new, c, d = segments.entries
    assert isinstance(a, ItemStatement)
    assert (a.selector.text, a.op) == ("a", "add")
    assert a.position == Position("after", a.anchor)
    assert a.anchor is not None
    assert (a.places, a.new, a.anchor.text) == (True, False, "b")
    assert a.path == Path((FieldStep("segments"), ItemStep("a")))
    assert isinstance(new, ItemStatement)
    assert (new.new, new.places, new.anchor) == (True, True, None)
    assert isinstance(c, ItemStatement)
    assert (c.op, c.places, c.position, c.body) == (
        "merge",
        False,
        None,
        Fields(c.path, ()),
    )
    assert isinstance(d, ItemStatement)
    assert (d.op, d.body, d.places) == ("delete", None, False)


def test_an_item_selected_by_position_keeps_its_place_in_the_path() -> None:
    segments = _field(parse(DEVICE, {"segments": {"#2": {}}}, None), "segments")
    assert isinstance(segments, Items)
    entry = segments.entries[0]
    assert isinstance(entry, ItemStatement)
    assert entry.path == Path((FieldStep("segments"), AtStep(2)))


def test_a_bad_op_is_a_refused_entry_under_its_selector() -> None:
    document: Json = {"segments": {"a": {"_op": "bogus"}, "b": 3, "c": {}}}
    segments = _field(parse(DEVICE, document, None), "segments")
    assert isinstance(segments, Items)
    bogus, text, kept = segments.entries
    assert bogus == Refused("directive", {"_op": "bogus"}, "a")
    assert text == Refused("directive", 3, "b")
    assert isinstance(kept, ItemStatement)


def test_former_names_are_kept_on_an_item_and_printed_back() -> None:
    filters: Json = {"F2": {"_was": ["F1", "F0"]}}
    document: Json = {"segments": {"g": {"bgp": {"filters": filters}}}}
    parsed = parse(DEVICE, document, None)
    segments = _field(parsed, "segments")
    assert isinstance(segments, Items)
    (segment,) = segments.entries
    assert isinstance(segment, ItemStatement)
    assert isinstance(segment.body, Fields)
    (bgp,) = segment.body.stated
    assert isinstance(bgp, Stated)
    assert isinstance(bgp.value, Fields)
    (filters_,) = bgp.value.stated
    assert isinstance(filters_, Stated)
    assert isinstance(filters_.value, Items)
    (entry,) = filters_.value.entries
    assert isinstance(entry, ItemStatement)
    assert (entry.was, entry.body) == (("F1", "F0"), Fields(entry.path, ()))
    assert unparse(parsed) == document


def test_former_names_on_a_segment_entry_are_refused_naming_the_segment_record() -> (
    None
):
    document: Json = {"segments": {"Guest": {"_was": ["Visitors"]}}}
    (refused,) = refusals(parse(DEVICE, document, None))
    assert (refused.rule, refused.data) == ("record", (("record", "segment"),))


def test_former_names_on_a_key_of_substance_are_refused() -> None:
    document: Json = {
        "segments": {"g": {"bgp": {"neighbors": {"10.0.0.2": {"_was": ["10.0.0.1"]}}}}}
    }
    assert [r.rule for r in refusals(parse(DEVICE, document, None))] == ["substance"]


def test_former_names_outside_an_item_body_are_refused() -> None:
    document: Json = {"segments": {"g": {"bgp": {"_was": ["x"]}}}}
    assert [r.rule for r in refusals(parse(DEVICE, document, None))] == ["directive"]


def test_a_delete_that_says_more_is_refused() -> None:
    document: Json = {"segments": {"a": {"_op": "delete", "_position": "first"}}}
    segments = _field(parse(DEVICE, document, None), "segments")
    assert isinstance(segments, Items)
    assert [e.rule for e in segments.entries if isinstance(e, Refused)] == ["directive"]


def test_a_position_that_names_nothing_usable_is_refused() -> None:
    document: Json = {"segments": {"a": {"_position": {"before": {}}}}}
    segments = _field(parse(DEVICE, document, None), "segments")
    assert isinstance(segments, Items)
    entry = segments.entries[0]
    assert isinstance(entry, ItemStatement)
    assert entry.position == Refused("directive", {"before": {}})
    assert entry.anchor is None
    assert entry.places


def test_an_anchor_given_as_a_list_is_its_key_text() -> None:
    document: Json = {"segments": {"a": {"_position": {"before": ["x", 2]}}}}
    segments = _field(parse(DEVICE, document, None), "segments")
    assert isinstance(segments, Items)
    entry = segments.entries[0]
    assert isinstance(entry, ItemStatement)
    assert isinstance(entry.position, Position)
    assert entry.position.edge == "before"
    assert entry.anchor is not None
    assert entry.anchor.text == "x,2"


def _selectors(document: "Json", wire: str) -> list[Selector]:
    items = _field(parse(SLOTS, document, None), wire)
    assert isinstance(items, Items)
    return [e.selector for e in items.entries if isinstance(e, ItemStatement)]


def test_a_selector_is_read_once_at_its_list_place() -> None:
    document: Json = {
        "slots": {
            "+": {"_op": "add"},
            "#1": {},
            "7": {"_position": {"after": "8"}},
        },
        "pairs": {"7,8": {}, "7": {}},
    }
    new, position, key = _selectors(document, "slots")
    assert new == Selector("+", "new", None, "+")
    assert (position.form, position.index) == ("position", 1)
    assert key == Selector("7", "key", None, 7)
    items = _field(parse(SLOTS, document, None), "slots")
    assert isinstance(items, Items)
    assert items.entries[2] == ItemStatement(
        _at("slots").child(ItemStep(7)),
        key,
        "merge",
        Fields(_at("slots").child(ItemStep(7)), ()),
        Position("after", Selector("8", "key", None, 8)),
    )
    pair, text = _selectors(document, "pairs")
    assert pair == Selector("7,8", "key", None, (7, 8))
    assert text == Selector("7", "text", None, None)


def test_a_selector_names_the_item_its_token_names() -> None:
    document: Json = {
        "named": {'"Web"': {}, "Web": {}, "+Web": {"_op": "add"}, "+": {"_op": "add"}},
        "slots": {'"7"': {}, "7": {}},
    }
    quoted, bare, new, again = _selectors(document, "named")
    assert (quoted.token, bare.token) == ("Web", "Web")
    assert quoted.same_item(bare)
    text, number = _selectors(document, "slots")
    assert (text.key, number.key) == ("7", 7)
    assert not text.same_item(number)
    assert not new.same_item(new)
    assert not new.same_item(again)


def test_map_entries_keep_their_key_op_and_body() -> None:
    document: Json = {
        "loopbackInterfaces": {
            "loop1": {"_op": "add", "description": "d"},
            "loop2": {"_op": "delete"},
            "loop3": {"_position": "first"},
            "loop4": None,
        }
    }
    entries = _field(parse(DEVICE, document, None), "loopbackInterfaces")
    assert isinstance(entries, Entries)
    assert isinstance(entries.node, Map)
    one, two, three, four = entries.entries
    assert isinstance(one, EntryStatement)
    assert (one.key, one.op) == ("loop1", "add")
    assert one.path == Path((FieldStep("loopbackInterfaces"), EntryStep("loop1")))
    assert isinstance(one.body, Fields)
    assert isinstance(two, EntryStatement)
    assert (two.op, two.body) == ("delete", None)
    assert three == Refused("directive", {"_position": "first"}, "loop3")
    assert four == Refused("directive", None, "loop4")


def test_a_map_entry_key_is_typed_by_the_maps_key_type() -> None:
    document: Json = {"models": {"edge500": {}}}
    entries = _field(parse(DEVICE, document, None), "models")
    assert isinstance(entries, Entries)
    assert isinstance(entries.entries[0], EntryStatement)
    assert entries.entries[0].path.steps[-1] == EntryStep("edge500")


def test_a_value_at_a_place_with_no_structure_is_given_as_written() -> None:
    document: Json = {"segments": [{"vrrp": {"a": {"b": [1]}}}], "other": 1}
    parsed = parse(DEVICE, document, None)
    segments = _field(parsed, "segments")
    assert isinstance(segments, Exact)
    segment = segments.items[0]
    assert isinstance(segment, Fields)
    vrrp = segment.stated[0]
    assert isinstance(vrrp, Stated)
    assert vrrp.value == Given(
        Path((FieldStep("segments"), AtStep(0), FieldStep("vrrp"))), {"a": {"b": [1]}}
    )


def test_an_item_of_a_list_value_is_not_a_field() -> None:
    document: Json = {"segments": [{"bgp": {"neighbors": [None, "***", {"_pin": 1}]}}]}
    segments = _field(parse(DEVICE, document, None), "segments")
    assert isinstance(segments, Exact)
    segment = segments.items[0]
    assert isinstance(segment, Fields)
    bgp = segment.stated[0]
    assert isinstance(bgp, Stated)
    assert isinstance(bgp.value, Fields)
    neighbors = bgp.value.stated[0]
    assert isinstance(neighbors, Stated)
    assert isinstance(neighbors.value, Exact)
    nothing, text, pinned = neighbors.value.items
    assert isinstance(nothing, Given)
    assert isinstance(text, Given)
    assert nothing.value is None
    assert text.value == "***"
    assert isinstance(pinned, Fields)
    assert pinned.stated == (Refused("directive", 1, "_pin"),)


def test_a_pin_in_an_item_body_is_refused_as_a_directive() -> None:
    document: Json = {"segments": {"a": {"_pin": 1}}}
    segments = _field(parse(DEVICE, document, None), "segments")
    assert isinstance(segments, Items)
    entry = segments.entries[0]
    assert isinstance(entry, ItemStatement)
    assert isinstance(entry.body, Fields)
    assert entry.body.stated == (Refused("directive", 1, "_pin"),)


SERVICES = FIREWALL.field("services").wire


def test_an_exact_object_is_its_fields_marked_exact_and_prints_as_written() -> None:
    written: Json = {SERVICES: {"_exact": {"loggingEnabled": True}}}
    parsed = parse(FIREWALL, written, PROFILE_FW)
    found = _field(parsed, SERVICES)
    assert isinstance(found, Fields)
    assert found.exact
    assert [e.key for e in found.stated if isinstance(e, Stated)] == ["loggingEnabled"]
    assert unparse(parsed) == written
    assert parse(FIREWALL, unparse(parsed), PROFILE_FW) == parsed


@pytest.mark.parametrize(
    "written",
    [{"_exact": {}, "loggingEnabled": True}, {"_exact": True}, {"_exact": None}],
    ids=str,
)
def test_an_exact_form_that_is_not_one_object_is_refused(written: Json) -> None:
    found = _field(parse(FIREWALL, {SERVICES: written}, PROFILE_FW), SERVICES)
    assert isinstance(found, Fields)
    assert [e.rule for e in found.stated if isinstance(e, Refused)] == ["directive"]


def test_an_exact_form_where_no_object_is_held_is_refused() -> None:
    written: Json = {"_exact": {"a": {}}}
    found = _field(parse(DEVICE, {"segments": written}, None), "segments")
    assert found == Refused("directive", written)


def test_an_item_replaced_keeps_its_selector_op_body_and_position() -> None:
    document: Json = {
        "segments": {"a": {"_op": "replace", "_position": "first", "vpn": {}}}
    }
    parsed = parse(DEVICE, document, None)
    segments = _field(parsed, "segments")
    assert isinstance(segments, Items)
    (entry,) = segments.entries
    assert isinstance(entry, ItemStatement)
    assert (entry.selector.text, entry.op, entry.position) == (
        "a",
        "replace",
        Position("first", None),
    )
    assert isinstance(entry.body, Fields)
    assert unparse(parsed) == document
    assert parse(DEVICE, unparse(parsed), None) == parsed


def test_a_map_entry_replaced_keeps_its_key_and_body() -> None:
    document: Json = {"loopbackInterfaces": {"loop1": {"_op": "replace"}}}
    parsed = parse(DEVICE, document, None)
    entries = _field(parsed, "loopbackInterfaces")
    assert isinstance(entries, Entries)
    (entry,) = entries.entries
    assert isinstance(entry, EntryStatement)
    assert (entry.key, entry.op) == ("loop1", "replace")
    assert unparse(parsed) == document


def test_an_exact_body_of_an_item_or_entry_is_refused_as_a_directive() -> None:
    body: Json = {"_exact": {"description": "d"}}
    document: Json = {"segments": {"a": body}, "loopbackInterfaces": {"loop1": body}}
    parsed = parse(DEVICE, document, None)
    assert [(r.rule, r.key) for r in refusals(parsed)] == [
        ("directive", "a"),
        ("directive", "loop1"),
    ]


def test_refusals_lists_every_refusal_in_walk_order() -> None:
    document: Json = {
        "segments": {"a": {"_op": "bogus", "x": 1}, "b": {"nope": 1, "_pin": 2}},
        SYSLOG: {"_pin": True, "x": 1},
    }
    parsed = parse(DEVICE, document, None)
    assert [(r.rule, r.key) for r in refusals(parsed)] == [
        ("directive", "a"),
        ("unknown_key", "nope"),
        ("directive", "_pin"),
        ("unknown_key", SYSLOG),
    ]
    assert refusals(parsed.body) == refusals(parsed)
    assert refusals(Given(Path(), 1)) == ()


def test_not_json_is_raised_by_parse() -> None:
    with pytest.raises(DocumentError, match="not_json"):
        _ = parse(VAULT, {"note": float("nan")}, None)
    with pytest.raises(DocumentError, match="not_json"):
        _ = parse(VAULT, [], None)


def test_parse_at_reads_a_value_at_its_place() -> None:
    segments = field_place(root_place(DEVICE), SEGMENTS)
    first = item_place(segments, AtStep(0))
    found = parse_at(first, {"bgp": {}}, None)
    assert isinstance(found, Fields)
    assert found.path == first.path
    assert parse_at(segments, None, EDGE_FW) == Null(segments.path, "refused")


def _rules() -> Place:
    segments = field_place(root_place(QOS), QOS.field("segments"))
    segment = item_place(segments, AtStep(0))
    assert isinstance(segment.node, Object)
    return field_place(segment, segment.node.field("rules"))


def test_keyed_fills_the_key_fields_from_its_parts() -> None:
    rules = _rules()
    web = item_place(rules, ItemStep("Web"))
    body = parse_at(web, {"match": {}}, None)
    parts: tuple[KeyScalar, ...] = key_parts("Web")
    filled = keyed(rules, body, parts, None, web.path)
    assert unparse(filled) == {"match": {}, "name": "Web"}
    assert isinstance(filled, Fields)
    assert filled.path == web.path
    stated = parse_at(web, {"name": "web"}, None)
    with pytest.raises(DocumentError) as raised:
        _ = keyed(rules, stated, parts, None, web.path)
    assert raised.value.rule == "duplicate"
    folded = field_place(root_place(FOLDED), FOLDED.field("slots"))
    there = item_place(folded, ItemStep("Web"))
    same = parse_at(there, {"name": "web"}, None)
    assert keyed(folded, same, parts, None, there.path) == same
    other = parse_at(web, {"name": "Mail"}, None)
    assert keyed(rules, other, parts, None, web.path, keep=True) == other


@PROPERTY_SETTINGS
@given(cases_with_patch())
def test_c7_a_printed_parse_parses_to_itself(case: Case) -> None:
    root, ctx, _, d = case
    p = parse(root, d, ctx.scope)
    judged()
    assert parse(root, unparse(p), ctx.scope) == p


@PROPERTY_SETTINGS
@given(cases_with_patch())
def test_unparse_prints_a_document_with_no_directive_as_written(case: Case) -> None:
    root, ctx, s, _ = case
    assert unparse(parse(root, s, ctx.scope)) == s


def test_a_choice_keeps_the_variant_that_reads_a_map_of_scalars_as_given() -> None:
    document: Json = {"holder": {"a": 1}}
    holder = _field(parse(EITHER, document, None), "holder")
    assert isinstance(holder, Choice)
    assert [type(node) for node, _ in holder.readings] == [Map, Object]
    assert [type(found) for _, found in holder.readings] == [Given, Fields]
    assert unparse(holder) == {"a": 1}
