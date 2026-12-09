import uuid
from collections.abc import Collection
from typing import Annotated, Any, cast, override

import pytest
from pydantic import MISSING
from pydantic import Field as ModelField
from pyvelo.client.models.configuration import DeviceSettingsData, WanData
from pyvelo.client.models.configuration.device_settings.segment import SegmentDns
from pyvelo.client.models.configuration.wan.link import WanLinkCos
from pyvelo.core import KeyField, Positional, VcoModel
from pyvelo.engine import diff as differ
from pyvelo.engine import pairing, reading
from pyvelo.engine.document import (
    Context,
    DocumentError,
    Reading,
    named,
    nest,
    plan_edits,
    read_document,
)
from pyvelo.engine.json import Json, copy_json, is_dict, is_list, same_json
from pyvelo.engine.normalize import layer_default
from pyvelo.engine.paths import AtStep, EntryStep, FieldStep, ItemStep, Path
from pyvelo.engine.places import Scope
from pyvelo.engine.schema import (
    MODULE_ROOTS,
    Field,
    Keyed,
    List,
    Map,
    Object,
    Scalar,
    schema_of,
)
from pyvelo.engine.secrets import MASK, is_secret
from pyvelo.engine.text import KeyScalar, key_text

from .document_support import (
    EDGE_QOS,
    PROFILE_QOS,
    QOS,
    RULES,
    built_rule,
    qos,
    rules_of,
    rules_place,
)
from .schema_support import reachable_classes
from .test_names import GLOBAL, StubLookup

ACTION: Json = {
    "edge2EdgeRouteAction": {},
    "edge2DataCenterRouteAction": {},
    "edge2CloudRouteAction": {},
    "QoS": {},
}

KEY_TYPES: frozenset[object] = frozenset((str, int))


def rule(name: str, **extra: Json) -> dict[str, Json]:
    return {"name": name, "match": {}, "action": copy_json(ACTION), **extra}


def body(**extra: Json) -> dict[str, Json]:
    return {"match": {}, "action": copy_json(ACTION), **extra}


def read(root: Object, document: Any, stored: Json, **kwargs: Any) -> Reading:
    document_before = copy_json(document)
    stored_before = copy_json(stored)
    try:
        return read_document(root, document, stored, **kwargs)
    finally:
        assert same_json(document, document_before)
        assert same_json(stored, stored_before)


def target(root: Object, document: Any, stored: Json, **kwargs: Any) -> Json:
    return read(root, document, stored, **kwargs).value


def refused(root: Object, document: Any, stored: Json, **kwargs: Any) -> DocumentError:
    with pytest.raises(DocumentError) as caught:
        _ = read(root, document, stored, **kwargs)
    return caught.value


def names_of(value: Json) -> list[Json]:
    return [r["name"] for r in rules_of(value) if is_dict(r)]


def _list_holders() -> list[tuple[Object, Field, List, Object]]:
    found: list[tuple[Object, Field, List, Object]] = []
    for cls in reachable_classes(tuple(MODULE_ROOTS.values())):
        holder = schema_of(cls)
        for field in holder.fields:
            node = field.node
            if isinstance(node, List) and isinstance(node.item, Object):
                found.append((holder, field, node, node.item))
    return found


def _secret_in_an_item() -> tuple[Object, Field, Field]:
    return next(
        (holder, field, secret)
        for holder, field, _, item in _list_holders()
        for secret in item.fields
        if is_secret(secret)
        and isinstance(secret.node, Scalar)
        and str in secret.node.types
    )


def _scalar_type(field: Field) -> object:
    assert isinstance(field.node, Scalar)
    return field.node.types[0]


def _composite_list() -> tuple[Object, Field, Object, tuple[Field, ...]]:
    for holder, field, node, item in _list_holders():
        identity = node.identity
        if not isinstance(identity, Keyed) or len(identity.key) < 2:
            continue
        if any("." in attr for attr in identity.key):
            continue
        keys = tuple(item.field(attr) for attr in identity.key)
        required = {f.attr for f in item.fields if f.required}
        if required <= set(identity.key) and all(
            _scalar_type(k) in KEY_TYPES for k in keys
        ):
            return holder, field, item, keys
    raise AssertionError


def object_map() -> tuple[Object, Field, Object]:
    return next(
        (schema_of(cls), field, field.node.value)
        for cls in reachable_classes(tuple(MODULE_ROOTS.values()))
        for field in schema_of(cls).fields
        if isinstance(field.node, Map)
        and isinstance(field.node.value, Object)
        and {f.wire for f in field.node.value.fields if f.required} == {"cidrIp"}
    )


def test_a_plain_object_under_a_new_name_creates_it() -> None:
    reading = read_document(QOS, nest(RULES, {"Mail": body()}), qos(rule("Web")))
    names = [r["name"] for r in rules_of(reading.value) if is_dict(r)]
    assert names == ["Web", "Mail"]


def test_a_delete_of_nothing_is_a_note() -> None:
    stored = qos(rule("Web"))
    reading = read_document(QOS, nest(RULES, {"Webb": {"_op": "delete"}}), stored)
    assert reading.value is stored
    assert [(n.rule, n.names) for n in reading.notes] == [
        ("nothing_to_delete", ("Web",))
    ]


def test_add_of_an_existing_name_is_refused() -> None:
    with pytest.raises(DocumentError) as raised:
        target(QOS, nest(RULES, {"Web": {"_op": "add"}}), qos(rule("Web")))
    assert raised.value.rule == "exists"


def test_repeated_names_pair_in_order() -> None:
    stored = qos(
        rule("Web", ruleLogicalId="a", __x=1),
        rule("Web", ruleLogicalId="b", __x=2),
    )
    result = target(QOS, nest(RULES, [{"name": "Web"}, {"name": "Web"}]), stored)
    assert result is stored or same_json(result, stored)


def test_a_selector_naming_two_items_is_refused() -> None:
    stored = qos(rule("Web"), rule("Web"))
    with pytest.raises(DocumentError) as raised:
        target(QOS, nest(RULES, {"Web": {}}), stored)
    assert raised.value.rule == "several_items"
    assert raised.value.data["positions"] == [0, 1]


def test_a_stale_server_owned_id_is_refused() -> None:
    with pytest.raises(DocumentError) as raised:
        target(
            QOS,
            nest(RULES, [rule("Web", ruleLogicalId="copied")]),
            qos(rule("Web", ruleLogicalId="a")),
        )
    assert raised.value.rule == "server_owned"


def test_a_list_value_keeps_an_untouched_item_as_read() -> None:
    stored = qos(rule("Web", ruleLogicalId="a", __x=1), rule("Mail"))
    result = target(QOS, nest(RULES, [{"name": "Web"}]), stored)
    assert rules_of(result) == [rule("Web", ruleLogicalId="a", __x=1)]


def test_anchor_on_an_item_added_earlier() -> None:
    doc = nest(
        RULES,
        {
            "A": {"_op": "add", **body()},
            "B": {"_op": "add", "_position": {"after": "A"}, **body()},
        },
    )
    assert names_of(target(QOS, doc, qos(rule("Web")))) == ["Web", "A", "B"]


def test_anchor_on_a_deleted_item_is_refused() -> None:
    doc = nest(
        RULES,
        {
            "Web": {"_op": "delete"},
            "A": {"_op": "add", "_position": {"after": "Web"}, **body()},
        },
    )
    with pytest.raises(DocumentError) as raised:
        target(QOS, doc, qos(rule("Web")))
    assert raised.value.rule == "anchor"


def test_a_place_the_item_has_is_no_change() -> None:
    stored = qos(rule("Web"), rule("Mail"))
    assert (
        target(QOS, nest(RULES, {"Mail": {"_position": {"after": "Web"}}}), stored)
        is stored
    )


def _stored_with_an_invalid_web(*others: dict[str, Json]) -> Json:
    web = built_rule({"name": "Web", "match": {"appid": 5}})
    match = web["match"]
    assert is_dict(match)
    match["dport_low"] = "x"
    return qos(web, *others)


def test_an_item_added_above_a_stored_invalid_item_keeps_its_error_tolerated() -> None:
    doc = nest(
        RULES, {"Mail": {"_op": "add", "_position": {"before": "Web"}, **body()}}
    )
    value = target(QOS, doc, _stored_with_an_invalid_web(), ctx=Context(PROFILE_QOS))
    assert names_of(value) == ["Mail", "Web"]


def test_an_added_item_with_its_own_invalid_value_is_still_refused_beside_a_stored_one() -> (  # noqa: E501 (a test's name)
    None
):
    mail: dict[str, Json] = {
        "_op": "add",
        "_position": {"after": "Web"},
        **body(match={"dport_low": "y"}),
    }
    error = refused(
        QOS,
        nest(RULES, {"Mail": mail}),
        _stored_with_an_invalid_web(),
        ctx=Context(PROFILE_QOS),
    )
    assert error.rule == "invalid"
    assert error.path == Path(
        (
            FieldStep("segments"),
            AtStep(0),
            FieldStep("rules"),
            AtStep(1),
            FieldStep("match"),
            FieldStep("dport_low"),
        )
    )


def test_a_deleted_stored_invalid_item_tolerates_no_error_of_its_kind_elsewhere() -> (
    None
):
    stored = _stored_with_an_invalid_web(
        built_rule({"name": "Keep", "match": {"appid": 6}})
    )
    mail: dict[str, Json] = {
        "_op": "add",
        "_position": {"after": "Keep"},
        **body(match={"dport_low": "y"}),
    }
    error = refused(
        QOS,
        nest(RULES, {"Web": {"_op": "delete"}, "Mail": mail}),
        stored,
        ctx=Context(PROFILE_QOS),
    )
    assert error.rule == "invalid"
    assert error.path == Path(
        (
            FieldStep("segments"),
            AtStep(0),
            FieldStep("rules"),
            AtStep(1),
            FieldStep("match"),
            FieldStep("dport_low"),
        )
    )


def test_a_rename_by_the_old_key_is_not_idempotent() -> None:
    stored = qos(rule("Web"), rule("Mail"))
    document: Json = {
        "segments": {"Global Segment": {"rules": {"Web": {"name": "Web2"}}}}
    }
    reading = read(QOS, document, stored, ctx=Context(PROFILE_QOS))
    assert [(n.path, n.rule) for n in reading.notes] == [
        (RULES.child(ItemStep("Web")), "not_idempotent")
    ]


def test_a_rule_renamed_into_the_name_of_a_rule_the_document_deletes_is_read() -> None:
    stored = qos(rule("A"), rule("B"))
    document = nest(RULES, {"B": {"_op": "delete"}, "A": {"name": "B"}})
    assert names_of(target(QOS, document, stored)) == ["B"]


def test_two_rules_renamed_into_each_others_names_in_one_document_are_read() -> None:
    stored = qos(rule("A"), rule("B"))
    document = nest(RULES, {"A": {"name": "B"}, "B": {"name": "A"}})
    assert names_of(target(QOS, document, stored)) == ["B", "A"]


def test_a_rule_renamed_into_the_name_of_a_kept_rule_is_refused() -> None:
    stored = qos(rule("A"), rule("B"))
    error = refused(QOS, nest(RULES, {"A": {"name": "B"}}), stored)
    assert error.rule == "exists"


def test_a_delete_of_nothing_from_a_list_stored_as_null_leaves_it_null() -> None:
    root, scope = schema_of(DeviceSettingsData), Scope("edge", "deviceSettings")
    stored: Json = {"routedInterfaces": None}
    document: Json = {"routed_interfaces": {"x": {"_op": "delete"}}}
    reading = read(root, document, stored, ctx=Context(scope))
    assert reading.value == stored
    assert [n.rule for n in reading.notes] == ["nothing_to_delete"]
    assert plan_edits(root, stored, reading, scope) == ()


@pytest.mark.parametrize(
    "profile",
    [{}, {"routedInterfaces": []}, {"routedInterfaces": [{"name": "GE3"}]}],
    ids=["no list", "empty", "rows"],
)
def test_a_delete_of_nothing_from_a_null_list_leaves_it_null_whatever_the_profile(
    profile: Json,
) -> None:
    root, scope = schema_of(DeviceSettingsData), Scope("edge", "deviceSettings")
    stored: Json = {"routedInterfaces": None}
    document: Json = {"routed_interfaces": {"x": {"_op": "delete"}}}
    reading = read(root, document, stored, ctx=Context(scope, profile=profile))
    assert reading.value == stored
    assert [n.rule for n in reading.notes] == ["nothing_to_delete"]
    assert plan_edits(root, stored, reading, scope) == ()


def test_a_position_selector_is_not_idempotent() -> None:
    reading = read_document(QOS, nest(RULES, {"#0": {}}), qos(rule("Web")))
    assert [n.rule for n in reading.notes] == ["not_idempotent"]


def test_a_delete_by_a_key_another_item_is_named_is_not_idempotent() -> None:
    root, scope = schema_of(DeviceSettingsData), Scope("profile", "deviceSettings")
    stored: Json = {
        "lan": {
            "networks": [
                {"name": "x", "vlanId": 1},
                {"name": "1", "vlanId": 0},
            ]
        }
    }
    document: Json = {"lan": {"networks": {"1": {"_op": "delete"}}}}
    reading = read(root, document, stored, ctx=Context(scope))
    assert [n.rule for n in reading.notes] == ["not_idempotent"]
    assert reading.value == {"lan": {"networks": [{"name": "1", "vlanId": 0}]}}


def test_a_delete_by_a_key_its_own_item_is_named_is_idempotent() -> None:
    root, scope = schema_of(DeviceSettingsData), Scope("profile", "deviceSettings")
    stored: Json = {"lan": {"networks": [{"name": "1", "vlanId": 1}]}}
    document: Json = {"lan": {"networks": {"1": {"_op": "delete"}}}}
    reading = read(root, document, stored, ctx=Context(scope))
    assert reading.notes == ()


def test_a_list_item_with_no_key_to_pair_by_is_not_idempotent() -> None:
    root = schema_of(WanData)
    link: Json = {"addressingVersion": "IPv4", "type": "WIRED", "name": "uplink"}
    reading = read_document(
        root, {"links": [link]}, {}, ctx=Context(Scope("edge", "WAN"))
    )
    at = Path((FieldStep("links"), AtStep(0)))
    assert [(n.path, n.rule) for n in reading.notes] == [(at, "not_idempotent")]


def test_an_item_selector_under_a_list_or_object_union_reads_the_stored_list() -> None:
    root = schema_of(SegmentDns)
    scope = Scope("profile", "deviceSettings")
    stored: Json = {"backupProvider": [{"ref": "x"}, {"ref": "y"}]}
    document: Json = {"backup_provider": {"#0": {"ref": "x"}}}
    reading = read_document(root, document, stored, ctx=Context(scope))
    assert plan_edits(root, stored, reading, scope) == ()


def test_a_mask_in_a_new_item_is_refused() -> None:
    root, field, secret = _secret_in_an_item()
    error = refused(root, {field.wire: {"+": {"_op": "add", secret.wire: MASK}}}, {})
    assert error.rule == "masked_secret"
    assert error.path.steps[0] == FieldStep(field.wire)
    assert error.path.steps[-1] == FieldStep(secret.wire)


def test_anchor_naming_itself_is_refused() -> None:
    doc = nest(RULES, {"Web": {"_position": {"after": "Web"}}})
    error = refused(QOS, doc, qos(rule("Web"), rule("Mail")))
    assert error.rule == "anchor"


def test_anchor_profile_on_an_edge() -> None:
    ctx = Context(scope=EDGE_QOS, profile=qos(rule("Shared")))
    doc = nest(
        RULES, {"A": {"_op": "add", "_position": {"before": "Shared"}, **body()}}
    )
    error = refused(QOS, doc, qos(rule("Web")), ctx=ctx)
    assert error.rule == "anchor_profile"
    error = refused(QOS, doc, qos(rule("Web")), ctx=Context(scope=PROFILE_QOS))
    assert error.rule == "anchor"


def test_a_composite_key_is_written_into_a_created_item() -> None:
    root, field, _, keys = _composite_list()
    parts: tuple[KeyScalar, ...] = tuple(
        "10.0.0.0" if _scalar_type(k) is str else 24 for k in keys
    )
    expected = {k.wire: part for k, part in zip(keys, parts, strict=True)}
    split = ",".join(str(part) for part in parts)
    for selector in (key_text(parts), split):
        result = target(root, {field.wire: {selector: {}}}, {field.wire: []})
        assert is_dict(result)
        assert result[field.wire] == [expected]


def test_a_composite_key_part_in_text_reads_as_its_key_fields_type() -> None:
    root, field, _, keys = _composite_list()
    parts: tuple[KeyScalar, ...] = tuple(
        "10.0.0.0" if _scalar_type(k) is str else 24 for k in keys
    )
    stored: Json = {k.wire: part for k, part in zip(keys, parts, strict=True)}
    texts = tuple(str(part) for part in parts)
    for selector in (key_text(texts), ",".join(texts)):
        result = target(root, {field.wire: {selector: {}}}, {field.wire: [stored]})
        assert result == {field.wire: [stored]}


class _Hop(VcoModel):
    dest: str
    prefix: int | str
    cost: int = 0


class _Hops(VcoModel):
    hops: Annotated[list[_Hop], KeyField("dest", "prefix")] = ModelField(
        default_factory=list
    )


def test_a_text_key_part_pairs_a_stored_number_a_field_of_both_holds() -> None:
    root = schema_of(_Hops)
    stored: Json = {"hops": [{"dest": "d", "prefix": 24, "cost": 0}]}
    for selector in (key_text(("d", "24")), "d,24"):
        result = target(root, {"hops": {selector: {"cost": 5}}}, stored)
        assert result == {"hops": [{"dest": "d", "prefix": 24, "cost": 5}]}


def test_a_segment_by_name_in_any_case() -> None:
    stored = qos(rule("Web"))
    doc = {"segments": {"global segment": {"rules": {"Mail": body()}}}}
    result = target(QOS, doc, stored, ctx=Context(names=StubLookup(GLOBAL)))
    assert names_of(result) == ["Web", "Mail"]
    assert is_dict(result)
    segments = result["segments"]
    assert is_list(segments)
    assert len(segments) == 1


class _Failing(StubLookup):
    @override
    def identities[T](self, identity_type: type[T], /) -> Collection[T]:
        raise KeyError(identity_type)


def test_a_lookup_that_fails_to_list_names_is_a_names_refusal() -> None:
    doc = {"segments": {"global segment": {"rules": {"Mail": body()}}}}
    error = refused(QOS, doc, qos(rule("Web")), ctx=Context(names=_Failing(GLOBAL)))
    assert (error.rule, error.path) == ("names", Path((FieldStep("segments"),)))


def test_a_new_item_gets_a_new_id() -> None:
    root = schema_of(WanLinkCos)
    new_id = str(uuid.UUID(int=1))
    cos = root.field("classes_of_service").wire
    ctx = Context(new_id=lambda _: new_id)
    gold: Json = {"name": "Gold", "dscpTags": []}
    added = target(root, {cos: {"+": {"_op": "add", **gold}}}, {}, ctx=ctx)
    assert added == {cos: [{**gold, "id": new_id}]}
    given = target(root, {cos: [gold]}, {cos: []}, ctx=ctx)
    assert given == {cos: [{**gold, "id": new_id}]}
    named = target(root, {cos: {"Gold": {"dscpTags": []}}}, {cos: []}, ctx=ctx)
    assert named == {cos: [{"dscpTags": [], "name": "Gold", "id": new_id}]}


def test_a_map_entry_is_added_and_deleted() -> None:
    root, field, _ = object_map()
    entry: Json = {"cidrIp": "10.0.0.1"}
    stored: Json = {field.wire: {"a": entry}}
    doc = {field.wire: {"b": {"_op": "add", **entry}, "a": {"_op": "delete"}}}
    assert target(root, doc, stored) == {field.wire: {"b": entry}}
    error = refused(root, {field.wire: {"a": {"_op": "add", **entry}}}, stored)
    assert error.rule == "exists"
    reading = read(root, {field.wire: {"z": {"_op": "delete"}}}, stored)
    assert reading.value is stored
    assert [n.rule for n in reading.notes] == ["nothing_to_delete"]


def test_two_new_items_with_one_key_are_refused() -> None:
    doc = nest(
        RULES, {"+a": {"_op": "add", **rule("A")}, "+b": {"_op": "add", **rule("A")}}
    )
    assert refused(QOS, doc, qos(rule("Web"))).rule == "duplicate"


def test_two_selectors_naming_one_item_are_refused() -> None:
    doc = nest(RULES, {"Web": {}, "#0": {}})
    assert refused(QOS, doc, qos(rule("Web"))).rule == "duplicate"


def test_a_delete_and_an_add_of_one_key_are_refused() -> None:
    doc = nest(RULES, {"Web": {"_op": "delete"}, "+": {"_op": "add", **rule("Web")}})
    assert refused(QOS, doc, qos(rule("Web"))).rule == "duplicate"


def test_a_value_that_is_not_an_object_under_a_selector_is_refused() -> None:
    values: tuple[Json, ...] = (None, 1, [], {"_op": "delete", "x": 1}, {"_op": "move"})
    for value in values:
        error = refused(QOS, nest(RULES, {"Web": value}), qos(rule("Web")))
        assert error.rule == "directive"


def test_a_new_item_close_to_a_stored_name_is_a_note() -> None:
    reading = read(QOS, nest(RULES, {"Webb": body()}), qos(rule("Web")))
    assert [(n.rule, n.names) for n in reading.notes] == [("close_name", ("Web",))]


def test_moves_and_adds_follow_the_order_written() -> None:
    stored = qos(rule("A"), rule("B"), rule("C"))
    doc = nest(
        RULES,
        {
            "C": {"_position": "first"},
            "D": {"_op": "add", "_position": {"before": "B"}, **body()},
        },
    )
    reading = read(QOS, doc, stored)
    assert names_of(reading.value) == ["C", "A", "D", "B"]
    assert reading.notes == ()


def test_an_item_stated_last_stays_after_an_item_added_without_a_place() -> None:
    stored = qos(rule("A"), rule("B"))
    doc = nest(RULES, {"A": {"_position": "last"}, "C": {"_op": "add", **body()}})
    assert names_of(target(QOS, doc, stored)) == ["B", "C", "A"]


def test_two_keys_for_one_field_in_an_item_are_refused() -> None:
    item = rules_place().node
    assert isinstance(item, List)
    assert isinstance(item.item, Object)
    field = item.item.field("rule_logical_id")
    other = next(key for key in field.keys if key != field.wire)
    doc = nest(RULES, {"Web": {field.wire: "a", other: "a"}})
    error = refused(QOS, doc, qos(rule("Web", ruleLogicalId="a")))
    assert error.rule == "duplicate"


def test_a_new_item_selector_takes_only_an_add() -> None:
    root, field, _, _ = _composite_list()
    error = refused(root, {field.wire: {"+": {"_op": "delete"}}}, {field.wire: []})
    assert error.rule == "directive"


def test_a_new_profile_segment_gets_its_context_defaults() -> None:
    root = schema_of(DeviceSettingsData)
    segments = root.field("segments")
    assert isinstance(segments.node, List)
    assert isinstance(segments.node.item, Object)
    filled = [
        (f.wire, found)
        for f in segments.node.item.fields
        if is_dict(found := layer_default(f, Scope("profile", "deviceSettings")))
    ]
    assert filled
    doc = {segments.wire: {"Guest": {}}}
    stored: Json = {segments.wire: []}
    profile = target(root, doc, stored, ctx=Context(Scope("profile", "deviceSettings")))
    edge = target(root, doc, stored, ctx=Context(Scope("edge", "deviceSettings")))
    assert is_dict(profile)
    assert is_dict(edge)
    [segment] = cast("list[dict[str, Json]]", profile[segments.wire])
    [edge_segment] = cast("list[dict[str, Json]]", edge[segments.wire])
    for wire, found in filled:
        assert segment[wire] == found
        assert wire not in edge_segment


def test_a_list_value_reads_under_the_list_variant_its_items_fit() -> None:
    root = schema_of(DeviceSettingsData)
    scope = Scope("edge", "deviceSettings")
    addressing: dict[str, Json] = {
        "internalRouterIp": "",
        "internalRouterMask": "",
        "internalZenIp": "",
        "internalZenMask": "",
    }
    site: Json = {
        "data": {
            "linkInternalLogicalId": str(uuid.UUID(int=0)),
            "primaryAddressing": addressing,
            "secondaryAddressing": addressing,
        }
    }
    stored: Json = {"segments": [{"segment": {"segmentId": 0, "name": "g"}}]}
    doc: Json = {"segments": {"g": {"css": {"sites": [site]}}}}
    reading = read_document(root, doc, stored, ctx=Context(scope, profile=stored))
    value = cast("dict[str, Any]", reading.value)
    assert value["segments"][0]["css"]["sites"] == [site]


def test_an_item_change_reads_under_the_list_variant_the_stored_items_fit() -> None:
    root = schema_of(DeviceSettingsData)
    scope = Scope("edge", "deviceSettings")
    addressing: dict[str, Json] = {
        "internalRouterIp": "",
        "internalRouterMask": "",
        "internalZenIp": "",
        "internalZenMask": "",
    }
    data: dict[str, Json] = {
        "linkInternalLogicalId": str(uuid.UUID(int=0)),
        "primaryAddressing": addressing,
        "secondaryAddressing": addressing,
    }
    segment: Json = {"segment": {"segmentId": 0, "name": "g"}}
    css: Json = {"override": True, "sites": [{"data": data}]}
    stored: Json = {"segments": [{**segment, "css": css}]}
    doc: Json = {"segments": {"g": {"css": {"sites": {"#0": {"data": data}}}}}}
    reading = read_document(root, doc, stored, ctx=Context(scope))
    assert same_json(reading.value, stored)


def _two_segments() -> Json:
    return {
        "segments": [
            {"segment": {"segmentId": 0, "name": "Global Segment"}, "rules": []},
            {"segment": {"segmentId": 1, "name": "Guest"}, "rules": []},
        ]
    }


@pytest.mark.parametrize(
    ("segments", "expected"),
    [
        ({"Guest": {"segment": {"segmentId": 0}}}, "record"),
        (
            {
                "Global Segment": {"_op": "delete"},
                "Guest": {"segment": {"segmentId": 0}},
            },
            "record",
        ),
        (
            {"Other": {"_op": "add", "segment": {"segmentId": 0, "name": "Other"}}},
            "exists",
        ),
        (
            {
                "A": {"_op": "add", "segment": {"segmentId": 7, "name": "A"}},
                "B": {"_op": "add", "segment": {"segmentId": 7, "name": "B"}},
            },
            "exists",
        ),
        ({"Guest": {"segment": {"name": "Global Segment"}}}, "record"),
        (
            {"Guest": {"segment": {"name": "C"}}, "C": {"_op": "add", "segment": {}}},
            "record",
        ),
    ],
)
def test_an_item_cannot_take_a_key_or_alt_key_another_item_holds(
    segments: dict[str, Json], expected: str
) -> None:
    with pytest.raises(DocumentError) as raised:
        _ = read_document(
            QOS, {"segments": segments}, _two_segments(), ctx=Context(PROFILE_QOS)
        )
    assert raised.value.rule == expected


def test_a_list_value_cannot_give_a_paired_key_again() -> None:
    given: list[Json] = [rule("Web"), rule("Web", priority=2)]
    with pytest.raises(DocumentError) as raised:
        _ = read_document(
            QOS, nest(RULES, given), qos(rule("Web")), ctx=Context(PROFILE_QOS)
        )
    assert raised.value.rule == "duplicate"


class _Tagged(VcoModel):
    name: str
    tag_id: str | MISSING = MISSING


class _Tags(VcoModel):
    tags: Annotated[list[_Tagged], KeyField("name", alt="tag_id")] = ModelField(
        default_factory=list
    )


TAGS = schema_of(_Tags)
TWO_TAGS: Json = {"tags": [{"name": "a", "tagId": "i1"}, {"name": "b", "tagId": "i2"}]}


def test_an_add_may_take_an_alt_key_the_same_document_frees() -> None:
    doc: Json = {"tags": {"a": {"_op": "delete"}, "c": {"_op": "add", "tagId": "i1"}}}
    reading = read_document(TAGS, doc, TWO_TAGS, ctx=Context(Scope()))
    assert reading.value == {
        "tags": [{"name": "b", "tagId": "i2"}, {"tagId": "i1", "name": "c"}]
    }


def test_an_added_key_equal_to_another_items_alt_key_is_not_taken() -> None:
    doc: Json = {"tags": {"+new": {"_op": "add", "name": "i2"}}}
    reading = read_document(TAGS, doc, TWO_TAGS, ctx=Context(Scope()))
    assert cast("dict[str, list[Json]]", reading.value)["tags"][-1] == {"name": "i2"}


class _Entries(VcoModel):
    by_name: dict[str, _Hop] = ModelField(default_factory=dict)


@pytest.mark.parametrize(
    ("key", "rule"), [("+", "directive"), ("+lo", "directive"), ("#0", "no_item")]
)
def test_a_new_map_entry_takes_no_selector_form(key: str, rule: str) -> None:
    root = schema_of(_Entries)
    by_name = root.field("by_name").wire
    stored: Json = {by_name: {"x": {"dest": "d", "prefix": 1, "cost": 0}}}
    body = {"dest": "d", "prefix": 1}
    for op in ({}, {"_op": "add"}):
        error = refused(root, {by_name: {key: {**body, **op}}}, stored)
        assert (error.rule, error.path) == (
            rule,
            Path((FieldStep(by_name), EntryStep(key))),
        )
    held: Json = {by_name: {key: {"dest": "d", "prefix": 1, "cost": 0}}}
    assert target(root, {by_name: {key: {"cost": 2}}}, held) == {
        by_name: {key: {"dest": "d", "prefix": 1, "cost": 2}}
    }


class _Positional(VcoModel):
    seq: Annotated[list[str], Positional()] = ModelField(default_factory=list)


def test_a_delete_whose_selector_cannot_name_an_item_is_refused() -> None:
    hops = schema_of(_Hops)
    error = refused(hops, {"hops": {"x": {"_op": "delete"}}}, {"hops": []})
    assert (error.rule, error.path) == (
        "no_item",
        Path((FieldStep("hops"),)).child(ItemStep("x")),
    )
    seq = schema_of(_Positional)
    error = refused(seq, {"seq": {"a": {"_op": "delete"}}}, {"seq": ["a"]})
    assert error.rule == "no_item"
    assert target(hops, {"hops": {"d,1": {"_op": "delete"}}}, {"hops": []}) == {
        "hops": []
    }


class _Link(VcoModel):
    internal_id: str = ""
    family: str = "IPv4"
    name: str = ""


class _Links(VcoModel):
    links: Annotated[list[_Link], KeyField("internal_id", "family")] = ModelField(
        default_factory=list
    )


def test_an_added_item_is_keyed_with_the_defaults_of_its_key_fields() -> None:
    root = schema_of(_Links)
    links = root.field("links").wire
    held: Json = {"internalId": "u1", "family": "IPv4", "name": "a"}
    add: dict[str, Json] = {"_op": "add", "internalId": "u1"}
    error = refused(root, {links: {"+": add}}, {links: [held]})
    assert error.rule == "exists"
    twice = {"+a": {**add, "name": "x"}, "+b": {**add, "name": "y"}}
    error = refused(root, {links: twice}, {links: []})
    assert error.rule == "duplicate"


class _Names(VcoModel):
    names: list[str] = ModelField(default_factory=list)


def test_an_entry_on_a_value_item_takes_a_directive() -> None:
    root = schema_of(_Names)
    error = refused(root, {"names": {"a": {}}}, {"names": ["a", "b"]})
    assert (error.rule, error.path) == (
        "directive",
        Path((FieldStep("names"), ItemStep("a"))),
    )
    moved = {"names": {"b": {"_position": "first"}}}
    assert target(root, moved, {"names": ["a", "b"]}) == {"names": ["b", "a"]}


class _TagHolder(VcoModel):
    name: str = ""
    tags: list[str] = ModelField(default_factory=list)


class _TaggedRules(VcoModel):
    rules: Annotated[list[_TagHolder], KeyField("name")] = ModelField(
        default_factory=list
    )


@pytest.mark.parametrize("entry", [{}, {"_op": "delete"}])
def test_a_list_inside_an_added_item_takes_only_adds(entry: Json) -> None:
    root = schema_of(_TaggedRules)
    added = {"z": {"_op": "add", "tags": {"t": entry}}}
    error = refused(root, {"rules": added}, {"rules": []})
    assert error.rule == "directive"
    adds = {"z": {"_op": "add", "tags": {"t": {"_op": "add"}}}}
    expected = {"rules": [{"tags": ["t"], "name": "z"}]}
    assert target(root, {"rules": adds}, {"rules": []}) == expected


@pytest.mark.parametrize(
    ("entry", "tags"),
    [({}, ["t"]), ({"_position": "first"}, ["t"]), ({"_op": "delete"}, [])],
)
def test_a_list_inside_an_item_a_list_value_builds_takes_operations(
    entry: Json, tags: list[str]
) -> None:
    root = schema_of(_TaggedRules)
    document = {"rules": [{"name": "z", "tags": {"t": entry}}]}
    assert target(root, document, {"rules": []}) == {
        "rules": [{"name": "z", "tags": tags}]
    }


class _TaggedThings(VcoModel):
    things: dict[str, _TagHolder] = ModelField(default_factory=dict)


@pytest.mark.parametrize(
    ("entry", "tags"),
    [({}, ["t"]), ({"_position": "first"}, ["t"]), ({"_op": "delete"}, [])],
)
def test_a_list_inside_a_map_entry_a_merge_builds_takes_operations(
    entry: Json, tags: list[str]
) -> None:
    root = schema_of(_TaggedThings)
    merged: Json = {"things": {"k": {"tags": {"t": entry}}}}
    assert target(root, merged, {"things": {}}) == {"things": {"k": {"tags": tags}}}
    added: Json = {"things": {"k": {"_op": "add", "tags": {"t": entry}}}}
    assert refused(root, added, {"things": {}}).rule == "directive"


class _Vlan(VcoModel):
    vlan_id: int = 1
    name: str = ""


class _Vlans(VcoModel):
    vlans: Annotated[list[_Vlan], KeyField("vlan_id", label="name")] = ModelField(
        default_factory=list
    )


def test_a_label_that_is_no_key_text_selects_its_item() -> None:
    root = schema_of(_Vlans)
    stored: Json = {"vlans": [{"vlanId": 1, "name": "a"}, {"vlanId": 2, "name": "x.y"}]}
    result = target(root, {"vlans": {"x.y": {"name": "z"}}}, stored)
    assert result == {"vlans": [{"vlanId": 1, "name": "a"}, {"vlanId": 2, "name": "z"}]}


def test_a_key_part_its_field_holds_only_as_text_stays_text() -> None:
    root = schema_of(_Hops)
    result = target(root, {"hops": {"d,true": {"cost": 1}}}, {"hops": []})
    assert result == {"hops": [{"dest": "d", "prefix": "true", "cost": 1}]}


def test_a_label_written_like_a_number_selects_its_item() -> None:
    root = schema_of(_Vlans)
    stored: Json = {"vlans": [{"vlanId": 1, "name": "5"}]}
    result = target(root, {"vlans": {"5": {"name": "z"}}}, stored)
    assert result == {"vlans": [{"vlanId": 1, "name": "z"}]}


def test_an_add_is_not_read_as_another_items_label() -> None:
    root = schema_of(_Vlans)
    stored: Json = {"vlans": [{"vlanId": 1, "name": "40"}]}
    result = target(root, {"vlans": {"40": {"_op": "add", "name": "n"}}}, stored)
    assert result == {
        "vlans": [{"vlanId": 1, "name": "40"}, {"vlanId": 40, "name": "n"}]
    }


def _both_key_orders(first: tuple[str, Json], then: tuple[str, Json]) -> list[Json]:
    return [dict([first, then]), dict([then, first])]


@pytest.mark.parametrize(
    "web",
    [
        body(),
        body(_position="first"),
        body(_op="add"),
        body(_op="add", _position="first"),
    ],
)
def test_an_anchor_on_an_item_the_document_adds_reads_the_same_in_either_key_order(
    web: Json,
) -> None:
    stored = qos(rule("Mail"), rule("Voice"))
    mail: Json = {"_position": {"after": "Web"}}
    found = []
    for order in _both_key_orders(("Mail", mail), ("Web", web)):
        reading = read(QOS, nest(RULES, order), stored)
        assert reading.notes == ()
        found.append(names_of(reading.value))
    assert found[0] == found[1]
    assert found[0].index("Mail") == found[0].index("Web") + 1


def test_an_anchor_on_a_stored_item_the_document_moves_reads_alike_either_way() -> None:
    stored = qos(rule("Web"), rule("Mail"))
    new = body(_position={"after": "Mail"})
    for order in _both_key_orders(("New", new), ("Mail", {"_position": "first"})):
        doc = nest(RULES, order)
        reading = read(QOS, doc, stored)
        assert reading.notes == ()
        assert names_of(reading.value) == ["Mail", "New", "Web"]
        assert read(QOS, doc, reading.value).value == reading.value


def test_two_items_placed_after_each_other_are_not_idempotent() -> None:
    doc = nest(
        RULES,
        {
            "Web": {"_position": {"after": "Mail"}},
            "Mail": {"_position": {"after": "Web"}},
        },
    )
    reading = read(QOS, doc, qos(rule("Web"), rule("Mail"), rule("Voice")))
    assert [(n.rule, n.path) for n in reading.notes] == [
        ("not_idempotent", RULES.child(ItemStep("Web")))
    ]


def test_a_stored_and_an_added_item_anchored_on_each_other_are_refused() -> None:
    stored = qos(rule("Web"), rule("Mail"), rule("Voice"))
    web: Json = {"_position": {"after": "New"}}
    new = body(_op="add", _position={"after": "Web"})
    for order in _both_key_orders(("Web", web), ("New", new)):
        with pytest.raises(DocumentError) as raised:
            _ = read(QOS, nest(RULES, order), stored)
        assert (raised.value.rule, raised.value.path) == (
            "anchor",
            RULES.child(ItemStep("New")),
        )


def test_an_anchor_on_an_item_added_after_each_other_is_refused() -> None:
    doc = nest(
        RULES,
        {
            "Web": body(_op="add", _position={"after": "Mail"}),
            "Mail": body(_op="add", _position={"after": "Web"}),
        },
    )
    with pytest.raises(DocumentError) as raised:
        _ = read(QOS, doc, qos(rule("Voice")))
    assert (raised.value.rule, raised.value.path) == (
        "anchor",
        RULES.child(ItemStep("Web")),
    )


def _profile(document: Json, stored: Json) -> Json:
    return target(QOS, document, stored, ctx=Context(PROFILE_QOS, new_id=lambda _: "n"))


def test_a_replaced_rule_is_its_new_body_in_its_place_with_its_stored_id() -> None:
    stored = qos(
        rule("Web", ruleLogicalId="a", match={"dscp": 5}, level=2),
        rule("Mail", ruleLogicalId="b"),
    )
    site = body(match={"sport_low": 80})
    found = _profile(nest(RULES, {"Web": {"_op": "replace", **site}}), stored)
    (want,) = rules_of(_profile(nest(RULES, {"Web": site}), qos()))
    assert is_dict(want)
    mail = rule("Mail", ruleLogicalId="b")
    assert rules_of(found) == [{**want, "ruleLogicalId": "a"}, mail]


def test_a_replace_of_a_rule_that_is_not_there_creates_it() -> None:
    replaced = _profile(nest(RULES, {"Web": {"_op": "replace", **body()}}), qos())
    assert replaced == _profile(nest(RULES, {"Web": body()}), qos())


def test_a_replace_equal_to_the_stored_rule_plans_nothing() -> None:
    doc = nest(RULES, {"Web": {"_op": "replace", **body()}})
    once = _profile(doc, qos(rule("Web", ruleLogicalId="a")))
    reading = read_document(QOS, doc, once, ctx=Context(PROFILE_QOS))
    assert plan_edits(QOS, once, reading, PROFILE_QOS) == ()


def test_a_replaced_map_entry_is_its_new_body() -> None:
    root, field, _ = object_map()
    stored: Json = {field.wire: {"a": {"cidrIp": "10.0.0.1", "description": "d"}}}
    doc = {field.wire: {"a": {"_op": "replace", "cidrIp": "10.0.0.2"}}}
    assert target(root, doc, stored) == {field.wire: {"a": {"cidrIp": "10.0.0.2"}}}


def test_an_exact_item_of_a_list_value_is_refused() -> None:
    doc = nest(RULES, [{"_exact": rule("Web")}])
    error = refused(QOS, doc, qos(rule("Web")), ctx=Context(PROFILE_QOS))
    assert error.rule == "directive"


def _rules(n: int) -> list[dict[str, Json]]:
    return [{"name": f"r{i}", "ruleLogicalId": f"id{i}"} for i in range(n)]


def _keyed_in_a_reading(monkeypatch: pytest.MonkeyPatch, n: int) -> int:
    calls = [0]
    key_of = pairing.key_of

    def counted(*args: Any) -> Any:
        calls[0] += 1
        return key_of(*args)

    with monkeypatch.context() as patch:
        patch.setattr(pairing, "key_of", counted)
        renamed: Json = {f"r{i}": {"name": f"s{i}"} for i in range(n)}
        read_document(
            QOS, nest(RULES, renamed), qos(*_rules(n)), ctx=Context(PROFILE_QOS)
        )
    return calls[0]


def test_a_reading_keys_each_stored_rule_a_fixed_number_of_times(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    small = _keyed_in_a_reading(monkeypatch, 200)
    large = _keyed_in_a_reading(monkeypatch, 2000)
    assert large <= 10 * 2000
    assert large / small <= 10.5


def _called_adding(monkeypatch: pytest.MonkeyPatch, n: int, name: str) -> int:
    calls = [0]
    called = getattr(pairing, name)

    def counted(*args: Any) -> Any:
        calls[0] += 1
        return called(*args)

    with monkeypatch.context() as patch:
        patch.setattr(pairing, name, counted)
        patch.setattr(reading, name, counted)
        added: Json = {f"new{i}": {"_op": "add"} for i in range(n)}
        read_document(
            QOS, nest(RULES, added), qos(*_rules(n)), ctx=Context(PROFILE_QOS)
        )
    return calls[0]


def test_adding_many_rules_keys_the_stored_list_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    small = _called_adding(monkeypatch, 500, "key_of")
    large = _called_adding(monkeypatch, 2000, "key_of")
    assert large / small <= 4.5


def test_adding_many_rules_reads_each_alt_id_a_fixed_number_of_times(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    small = _called_adding(monkeypatch, 500, "alt_of")
    large = _called_adding(monkeypatch, 2000, "alt_of")
    assert large / small <= 4.5


def _keyed_in_a_list_value(monkeypatch: pytest.MonkeyPatch, n: int) -> int:
    calls = [0]
    key_of = pairing.key_of

    def counted(*args: Any) -> Any:
        calls[0] += 1
        return key_of(*args)

    with monkeypatch.context() as patch:
        patch.setattr(pairing, "key_of", counted)
        given: Json = [{"name": f"r{i}"} for i in range(n)]
        read_document(
            QOS, nest(RULES, given), qos(*_rules(n)), ctx=Context(PROFILE_QOS)
        )
    return calls[0]


def test_a_list_value_keys_each_stored_rule_a_fixed_number_of_times(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    small = _keyed_in_a_list_value(monkeypatch, 200)
    large = _keyed_in_a_list_value(monkeypatch, 800)
    assert large / small <= 4.5


def _compared_in_a_reading(
    monkeypatch: pytest.MonkeyPatch, n: int, *, adding: bool
) -> int:
    calls = [0]

    def counted(a: Json, b: Json) -> bool:
        calls[0] += 1
        return same_json(a, b)

    stored = qos(*_rules(n))
    given = (
        nest(RULES, {f"new{i}": {"_op": "add"} for i in range(n)})
        if adding
        else named(QOS, stored, PROFILE_QOS)
    )
    with monkeypatch.context() as patch:
        patch.setattr(differ, "same_json", counted)
        read_document(QOS, given, stored, ctx=Context(PROFILE_QOS))
    return calls[0]


def test_a_reading_that_keeps_every_stored_value_compares_none(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    small = _compared_in_a_reading(monkeypatch, 20, adding=False)
    large = _compared_in_a_reading(monkeypatch, 200, adding=False)
    assert small == large


def test_a_reading_that_adds_rules_stops_comparing_at_the_first_difference(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    small = _compared_in_a_reading(monkeypatch, 20, adding=True)
    large = _compared_in_a_reading(monkeypatch, 200, adding=True)
    assert small == large
