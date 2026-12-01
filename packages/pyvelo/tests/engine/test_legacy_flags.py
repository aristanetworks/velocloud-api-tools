import pytest
from pyvelo.client.models.configuration import DeviceSettingsData, QosData
from pyvelo.client.models.configuration.device_settings.routed_interface import (
    RoutedInterfaceAddressing,
    RoutedInterfaceBase,
)
from pyvelo.client.models.configuration.device_settings.segment import (
    DeviceSegment,
    SegmentBgp,
)
from pyvelo.engine.diff import apply
from pyvelo.engine.document import (
    Context,
    DocumentError,
    changed,
    named,
    plan_edits,
    read_document,
    turn_on_flags,
)
from pyvelo.engine.json import ABSENT, Json, is_dict
from pyvelo.engine.legacy import flag_fields, is_edge_local
from pyvelo.engine.paths import FieldStep, ItemStep, Path
from pyvelo.engine.places import Layer, Scope
from pyvelo.engine.schema import Field, Object, schema_of

EDGE_DS = Scope(layer="edge", module="deviceSettings")


def routed_interface_fields() -> tuple[Object, str, Field]:
    obj = schema_of(RoutedInterfaceBase)
    (flag,) = flag_fields(obj)
    sibling = obj.field("advertise")
    return obj, flag.wire, sibling


def edge_local_field(obj: Object) -> Field:
    return next(f for f in obj.fields if is_edge_local(f) and f.wire != "addressing")


def test_a_changed_sibling_turns_the_flag_on() -> None:
    obj, flag, sibling = routed_interface_fields()
    before: Json = {flag: False, sibling.wire: False}
    after: Json = {flag: False, sibling.wire: True}
    assert isinstance(after, dict)
    assert turn_on_flags(obj, before, after, EDGE_DS)[flag] is True
    assert after[flag] is False


def test_an_unchanged_object_keeps_its_flag() -> None:
    obj, flag, sibling = routed_interface_fields()
    before: dict[str, Json] = {flag: False, sibling.wire: False}
    assert turn_on_flags(obj, before, dict(before), EDGE_DS) == before


def test_an_edge_local_change_keeps_the_flag() -> None:
    obj, flag, sibling = routed_interface_fields()
    local = edge_local_field(obj)
    before: dict[str, Json] = {flag: False, sibling.wire: False, local.wire: "a"}
    after: dict[str, Json] = {flag: False, sibling.wire: False, local.wire: "b"}
    assert not changed(obj, before, after, EDGE_DS)
    assert turn_on_flags(obj, before, after, EDGE_DS) == after


def test_a_rebuilt_object_turns_the_flag_on() -> None:
    obj, flag, sibling = routed_interface_fields()
    before: dict[str, Json] = {flag: False, sibling.wire: False}
    result = turn_on_flags(obj, before, dict(before), EDGE_DS, rebuilt=True)
    assert result[flag] is True


def test_an_object_the_document_builds_counts_its_fields_as_changed() -> None:
    obj, flag, sibling = routed_interface_fields()
    after: dict[str, Json] = {flag: False, sibling.wire: True}
    assert turn_on_flags(obj, ABSENT, after, EDGE_DS)[flag] is True


def test_a_change_below_a_nested_object_turns_the_flag_on() -> None:
    obj, flag, _ = routed_interface_fields()
    nested = obj.field("multicast")
    before: dict[str, Json] = {flag: False, nested.wire: {"igmp": {"enabled": False}}}
    after: dict[str, Json] = {flag: False, nested.wire: {"igmp": {"enabled": True}}}
    assert turn_on_flags(obj, before, after, EDGE_DS)[flag] is True


def test_a_nested_edge_local_change_keeps_the_flag() -> None:
    obj, flag, _ = routed_interface_fields()
    nested = obj.field("addressing")
    local = schema_of(RoutedInterfaceAddressing).field("cidr_ip").wire
    before: dict[str, Json] = {flag: False, nested.wire: {local: "10.0.0.1"}}
    after: dict[str, Json] = {flag: False, nested.wire: {local: "10.0.0.2"}}
    assert turn_on_flags(obj, before, after, EDGE_DS) == after


def test_an_object_without_flags_is_returned_itself() -> None:
    obj = schema_of(RoutedInterfaceAddressing)
    after: dict[str, Json] = {"username": "b"}
    assert turn_on_flags(obj, {"username": "a"}, after, EDGE_DS) is after


def test_a_stated_false_flag_the_change_turns_on_is_refused() -> None:
    root = schema_of(DeviceSettingsData)
    document: Json = {
        "segments": {
            "": {"ecmp": {"override": False, "load_sharing": {"hash_params": {}}}}
        }
    }
    stored: Json = {"segments": []}
    with pytest.raises(DocumentError) as raised:
        read_document(root, document, stored, ctx=Context(EDGE_DS))
    at = Path(
        (FieldStep("segments"), ItemStep(""), FieldStep("ecmp"), FieldStep("override"))
    )
    assert (raised.value.rule, raised.value.path) == ("flag_contradicts", at)


def qos_edge(cos_mapping: Json) -> Json:
    return {"segments": [{"segment": {"name": ""}, "cosMapping": cos_mapping}]}


EDGE_QOS = Scope("edge", "QOS")
COS_AT = Path((FieldStep("segments"), ItemStep(""), FieldStep("cosMapping")))


def test_a_stated_false_flag_an_edge_value_turns_on_is_refused() -> None:
    root = schema_of(QosData)
    stored = qos_edge({"lsInputType": "weight", "override": False})
    document: Json = {
        "segments": [
            {
                "segment": {"name": ""},
                "cos_mapping": {"ls_input_type": "bandwidth", "override": False},
            }
        ]
    }
    with pytest.raises(DocumentError) as raised:
        read_document(root, document, stored, ctx=Context(EDGE_QOS))
    at = COS_AT.child(FieldStep("override"))
    assert (raised.value.rule, raised.value.path) == ("flag_contradicts", at)


def test_a_stated_false_flag_the_reading_leaves_false_is_no_change() -> None:
    root = schema_of(QosData)
    stored = qos_edge({"lsInputType": "weight", "override": False})
    document: Json = {"segments": {"": {"cos_mapping": {"override": False}}}}
    reading = read_document(root, document, stored, ctx=Context(EDGE_QOS))
    assert plan_edits(root, stored, reading, EDGE_QOS) == ()


def test_the_export_states_no_flag() -> None:
    root = schema_of(DeviceSettingsData)
    stored: Json = {
        "segments": [{"segment": {"name": ""}, "ecmp": {"override": False}}]
    }
    exported = named(root, stored, EDGE_DS)
    assert exported == {"segments": [{"segment": {"name": ""}, "ecmp": {}}]}


def test_an_edited_export_converges_after_one_apply() -> None:
    root = schema_of(QosData)
    stored = qos_edge({"lsInputType": "weight", "override": False})
    document = named(root, stored, EDGE_QOS)
    assert document == {
        "segments": [
            {"segment": {"name": ""}, "cos_mapping": {"ls_input_type": "weight"}}
        ]
    }
    assert is_dict(document)
    edited: Json = {
        "segments": [
            {"segment": {"name": ""}, "cos_mapping": {"ls_input_type": "bandwidth"}}
        ]
    }
    ctx = Context(EDGE_QOS)
    first = read_document(root, edited, stored, ctx=ctx)
    saved = apply(root, plan_edits(root, stored, first, EDGE_QOS), stored, EDGE_QOS)
    assert saved == qos_edge({"lsInputType": "bandwidth", "override": True})
    again = read_document(root, edited, saved, ctx=ctx)
    assert plan_edits(root, saved, again, EDGE_QOS) == ()


PROFILE_DS = Scope(layer="profile", module="deviceSettings")


def test_a_profile_change_turns_on_no_flag_the_profile_does_not_hold() -> None:
    obj, flag, sibling = routed_interface_fields()
    after: dict[str, Json] = {sibling.wire: True}
    assert turn_on_flags(obj, {sibling.wire: False}, after, PROFILE_DS) is after
    assert flag not in after


def test_a_profile_object_built_from_the_document_turns_its_flags_on() -> None:
    obj, flag, sibling = routed_interface_fields()
    after: dict[str, Json] = {sibling.wire: True}
    assert turn_on_flags(obj, ABSENT, after, PROFILE_DS)[flag] is True


def test_an_added_item_turns_on_no_flag() -> None:
    root = schema_of(DeviceSettingsData)
    document: Json = {
        "lan": {"networks": {"3": {"_op": "add", "name": "3", "segment_id": 0}}}
    }
    stored: Json = {"lan": {"networks": []}}
    scope = Scope(module="deviceSettings")
    value = read_document(root, document, stored, ctx=Context(scope)).value
    assert is_dict(value)
    lan = value["lan"]
    assert is_dict(lan)
    networks = lan["networks"]
    assert isinstance(networks, list)
    (network,) = networks
    assert is_dict(network)
    assert network.get("override") is not True


def test_null_inherits_an_edge_object_that_runs_by_its_presence() -> None:
    root = schema_of(QosData)
    stored = qos_edge({"lsInputType": "weight", "override": False})
    document: Json = {"segments": {'""': {"cos_mapping": None}}}
    value = read_document(root, document, stored, ctx=Context(EDGE_QOS)).value
    assert value == {"segments": [{"segment": {"name": ""}}]}


def test_an_object_a_field_builds_holds_the_defaults_its_layer_leaves_out() -> None:
    root = schema_of(DeviceSegment)
    bgp = root.field("bgp")
    is_edge = schema_of(SegmentBgp).field("is_edge")
    value = read_document(root, {"bgp": {"enabled": True}}, {}, ctx=Context(PROFILE_DS))
    assert is_dict(value.value)
    built = value.value[bgp.wire]
    assert is_dict(built)
    assert built[is_edge.wire] is True


@pytest.mark.parametrize("layer", ["edge", "profile"])
@pytest.mark.parametrize(
    "body", [{"enabled": True}, {"enabled": True, "override": False}], ids=str
)
def test_an_exact_object_equal_to_what_is_stored_with_its_flag_is_no_change(
    layer: Layer, body: Json
) -> None:
    root = schema_of(DeviceSettingsData)
    scope = Scope(layer=layer, module="deviceSettings")
    stored: Json = {"ntp": {"enabled": True, "override": False}}
    reading = read_document(root, {"ntp": {"_exact": body}}, stored, ctx=Context(scope))
    assert plan_edits(root, stored, reading, scope) == ()


@pytest.mark.parametrize("layer", ["edge", "profile"])
def test_an_exact_object_that_drops_a_governed_field_changes_it(layer: Layer) -> None:
    root = schema_of(DeviceSettingsData)
    scope = Scope(layer=layer, module="deviceSettings")
    stored: Json = {"ntp": {"enabled": True, "override": False}}
    doc: Json = {"ntp": {"_exact": {"enabled": False}}}
    reading = read_document(root, doc, stored, ctx=Context(scope))
    edits = plan_edits(root, stored, reading, scope)
    at = Path((FieldStep("ntp"), FieldStep("enabled")))
    assert any(e.path == at for e in edits)
