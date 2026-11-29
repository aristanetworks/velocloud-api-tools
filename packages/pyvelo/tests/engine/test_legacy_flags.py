from pyvelo.client.models.configuration import DeviceSettingsData, QosData
from pyvelo.client.models.configuration.device_settings.routed_interface import (
    RoutedInterfaceAddressing,
    RoutedInterfaceBase,
)
from pyvelo.engine.document import Context, changed, read_document, turn_on_flags
from pyvelo.engine.json import ABSENT, Json
from pyvelo.engine.legacy import flag_fields, is_edge_local
from pyvelo.engine.paths import FieldStep, ItemStep, Path
from pyvelo.engine.places import Scope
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


def test_a_stated_flag_the_change_turns_on_is_noted_as_not_idempotent() -> None:
    root = schema_of(DeviceSettingsData)
    document: Json = {
        "segments": {
            "": {"ecmp": {"override": False, "load_sharing": {"hash_params": {}}}}
        }
    }
    stored: Json = {"segments": []}
    reading = read_document(root, document, stored, ctx=Context(EDGE_DS))
    at = Path(
        (FieldStep("segments"), ItemStep(""), FieldStep("ecmp"), FieldStep("override"))
    )
    assert [(n.path, n.rule) for n in reading.notes] == [(at, "not_idempotent")]


def test_a_stated_false_flag_an_edge_value_turns_on_is_not_idempotent() -> None:
    root = schema_of(QosData)
    scope = Scope("edge", "QOS")
    stored: Json = {
        "segments": [
            {
                "segment": {"name": ""},
                "cosMapping": {"lsInputType": "weight", "override": False},
            }
        ]
    }
    document: Json = {
        "segments": [
            {
                "segment": {"name": ""},
                "cos_mapping": {"ls_input_type": "bandwidth", "override": False},
            }
        ]
    }
    reading = read_document(root, document, stored, ctx=Context(scope))
    at = Path((FieldStep("segments"), ItemStep(""), FieldStep("cosMapping")))
    assert [(n.path, n.rule) for n in reading.notes] == [(at, "not_idempotent")]
