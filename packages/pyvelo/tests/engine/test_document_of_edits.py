import pytest
from hypothesis import given
from pydantic import MISSING
from pydantic import Field as ModelField
from pyvelo.client.models.configuration.device_settings.routed_interface import (
    RoutedInterfaceSfpDsl,
)
from pyvelo.client.models.configuration.device_settings.segment import SegmentRoutes
from pyvelo.core import VcoModel
from pyvelo.engine.diff import diff
from pyvelo.engine.document import Context, DocumentError, document, nest, target
from pyvelo.engine.json import Json, copy_json, same_json
from pyvelo.engine.normalize import default_of
from pyvelo.engine.paths import AtStep, EntryStep, FieldStep, ItemStep, Path
from pyvelo.engine.places import Layer, Scope
from pyvelo.engine.schema import MODULE_ROOTS, Object, schema_of

from .document_support import PROFILE_QOS, QOS, RULES, built_rule, qos
from .strategies import PROPERTY_SETTINGS, cases_of_two, strip_secrets
from .test_target_lists import rule

UNSCOPED = Scope()


class _Hop(VcoModel):
    address: str = ""
    weight: int = 0


class _Hops(VcoModel):
    hops: list[_Hop] = ModelField(default_factory=list[_Hop])


class _Gamma(VcoModel):
    gamma: int = 0


class _Delta(VcoModel):
    delta: int = 0


class _Loose(VcoModel):
    note: str | None | MISSING = MISSING
    choice: _Gamma | _Delta | MISSING = MISSING
    hops: dict[str, _Hop] = ModelField(default_factory=dict[str, _Hop])


HOPS = schema_of(_Hops)
LOOSE = schema_of(_Loose)


class _Holder(VcoModel):
    loose: _Loose | MISSING = MISSING


HOLDER = schema_of(_Holder)


def written(root: Object, s: Json, t: Json, scope: Scope) -> Json:
    kept_s, kept_t = copy_json(s), copy_json(t)
    edits = diff(root, s, t, scope)
    doc = document(root, edits, s, scope)
    assert diff(root, t, target(root, doc, s, ctx=Context(scope)), scope) == ()
    assert same_json(s, kept_s)
    assert same_json(t, kept_t)
    return doc


def test_a_rename_under_the_same_alt_key_writes_the_new_name() -> None:
    s = qos(rule("Web", ruleLogicalId="a"), rule("Mail", ruleLogicalId="b"))
    t = qos(rule("Web2", ruleLogicalId="a"), rule("Mail", ruleLogicalId="b"))
    doc = written(QOS, s, t, PROFILE_QOS)
    assert doc == nest(RULES, {"Web": {"name": "Web2"}})


def test_an_add_after_a_named_item_writes_its_place() -> None:
    s = qos(rule("Web"), rule("Mail"))
    voice = built_rule(rule("Voice"))
    t = qos(rule("Web"), voice, rule("Mail"))
    doc = written(QOS, s, t, PROFILE_QOS)
    body = copy_json(voice)
    action = body["action"]
    assert isinstance(action, dict)
    scheduling = action.pop("QoS")
    assert isinstance(scheduling, dict)
    tx, rx = scheduling["txScheduler"], scheduling["rxScheduler"]
    assert isinstance(tx, dict)
    assert isinstance(rx, dict)
    del tx["priority"], rx["priority"], scheduling["type"]
    action["QoS"] = scheduling
    expected: Json = {
        **body,
        "priority": "low",
        "service_class": "transactional",
        "_position": {"after": "Web"},
    }
    assert doc == nest(RULES, {"Voice": expected})


def test_a_delete_writes_the_delete_op() -> None:
    s = qos(rule("Web"), rule("Mail"))
    t = qos(rule("Web"))
    doc = written(QOS, s, t, PROFILE_QOS)
    assert doc == nest(RULES, {"Mail": {"_op": "delete"}})


def test_a_move_to_first_writes_first() -> None:
    s = qos(rule("Web"), rule("Mail"), rule("Voice"))
    t = qos(rule("Voice"), rule("Web"), rule("Mail"))
    doc = written(QOS, s, t, PROFILE_QOS)
    assert doc == nest(RULES, {"Voice": {"_position": "first"}})


def test_a_change_of_kind_writes_the_new_object_whole() -> None:
    root = schema_of(RoutedInterfaceSfpDsl)
    adsl: Json = {
        "mode": "adsl2",
        "properties": {
            "pvc": "0",
            "vpi": "8",
            "vci": "35",
            "vlan": "",
            "vlanidtx": "",
            "vlanidrx": "",
            "vlanoptx": "",
            "vlanoprx": "",
        },
    }
    vdsl: Json = {"mode": "vdsl2", "properties": {"profile": "17a"}}
    port: Json = {"name": "SFP1", "sfpType": "dsl", "override": True}
    s: Json = {**port, "dslSettings": adsl}
    t: Json = {**port, "dslSettings": vdsl}
    doc = written(root, s, t, UNSCOPED)
    assert doc == {"dslSettings": vdsl}


def test_a_positional_list_edit_writes_the_list_value() -> None:
    s: Json = {"hops": [{"address": "a", "weight": 1}, {"address": "b", "weight": 2}]}
    t: Json = {"hops": [{"address": "a", "weight": 1}, {"address": "c", "weight": 2}]}
    doc = written(HOPS, s, t, UNSCOPED)
    assert doc == {"hops": [{}, {"address": "c"}]}


def test_a_removed_field_with_a_default_writes_the_default() -> None:
    s: Json = {"qoe": {"video": {"latency": {"yellow": 1, "red": 2}}}}
    t: Json = {"qoe": {}}
    doc = written(QOS, s, t, PROFILE_QOS)
    qoe = QOS.field("qoe").node
    assert isinstance(qoe, Object)
    assert doc == {"qoe": {"video": default_of(qoe.field("video"), PROFILE_QOS)}}


def test_a_required_secret_placeholder_lets_a_wireless_interface_be_added() -> None:
    root, scope = (
        schema_of(MODULE_ROOTS["deviceSettings"]),
        Scope("edge", "deviceSettings"),
    )
    wireless: Json = {"name": "WLAN1", "ssid": "guest", "passphrase": "hunter22"}
    s: Json = {"lan": {"interfaces": []}}
    t = strip_secrets(root, {"lan": {"interfaces": [wireless]}})
    assert t == {"lan": {"interfaces": [{**wireless, "passphrase": "placeholder"}]}}
    _ = written(root, s, t, scope)


def refusal(root: Object, s: Json, t: Json, scope: Scope) -> DocumentError:
    with pytest.raises(DocumentError) as raised:
        _ = document(root, diff(root, s, t, scope), s, scope)
    assert raised.value.rule == "not_expressible"
    return raised.value


def test_a_changed_server_owned_alt_key_is_not_expressible() -> None:
    s = qos(rule("Web", ruleLogicalId="a"))
    t = qos(rule("Web", ruleLogicalId="b"))
    assert refusal(QOS, s, t, PROFILE_QOS).path == RULES.child(ItemStep("Web"))


def test_removing_a_nullable_field_with_no_default_is_not_expressible() -> None:
    error = refusal(LOOSE, {"note": "kept"}, {}, UNSCOPED)
    assert error.path == Path((FieldStep("note"),))


def test_removing_a_nullable_field_with_no_default_writes_its_object_exactly() -> None:
    s: Json = {"loose": {"note": "kept", "hops": {}}}
    t: Json = {"loose": {"hops": {}}}
    assert written(HOLDER, s, t, UNSCOPED) == {"loose": {"_exact": {"hops": {}}}}


def test_an_object_holding_an_unmodeled_key_is_not_written_exactly() -> None:
    s: Json = {"loose": {"note": "kept", "legacy": 1}}
    error = refusal(HOLDER, s, {"loose": {"legacy": 3}}, UNSCOPED)
    assert error.path == Path((FieldStep("loose"), FieldStep("note")))


def test_removing_a_stored_unmodeled_key_is_not_expressible() -> None:
    error = refusal(LOOSE, {"note": "kept", "legacy": 1}, {"note": "kept"}, UNSCOPED)
    assert error.path == Path((FieldStep("legacy"),))


def test_a_change_of_variant_at_an_untagged_union_is_not_expressible() -> None:
    s: Json = {"choice": {"gamma": 1}}
    t: Json = {"choice": {"delta": 2}}
    assert refusal(LOOSE, s, t, UNSCOPED).path == Path((FieldStep("choice"),))


def test_a_change_of_variant_the_stored_keys_still_pick_is_not_expressible() -> None:
    root = schema_of(SegmentRoutes)
    s: Json = {"nsd": [{"name": "a", "nextHop": ["10.0.0.1"]}]}
    t: Json = {"nsd": [{"name": "a", "metric": 3}]}
    error = refusal(root, s, t, Scope("edge", "deviceSettings"))
    assert error.path == Path((FieldStep("nsd"), AtStep(0)))


def test_a_value_set_to_null_reads_back_as_null() -> None:
    assert written(LOOSE, {"note": "a"}, {"note": None}, UNSCOPED) == {"note": None}


def test_a_null_map_entry_is_not_expressible() -> None:
    s: Json = {"hops": {"a": {"address": "x"}}}
    t: Json = {"hops": {"a": {"address": "x"}, "b": None}}
    assert refusal(LOOSE, s, t, UNSCOPED).path == Path(
        (FieldStep("hops"), EntryStep("b"))
    )


PROFILE_DS = Scope("profile", "deviceSettings")
SEGMENT_AT = Path((FieldStep("segments"), ItemStep("")))


def test_an_added_item_holding_a_flag_is_written_as_a_list_value() -> None:
    root = schema_of(MODULE_ROOTS["deviceSettings"])
    s: Json = {"lan": {}, "segments": []}
    t: Json = {"lan": {}, "segments": [{"segment": {"name": ""}, "css": {"sites": []}}]}
    assert written(root, s, t, PROFILE_DS) == {"segments": t["segments"]}


def test_a_built_object_lacking_a_default_the_reading_fills() -> None:
    root = schema_of(MODULE_ROOTS["deviceSettings"])
    s: Json = {"lan": {}, "segments": [{"segment": {"name": ""}}]}
    t: Json = {"lan": {}, "segments": [{"segment": {"name": ""}, "css": {}}]}
    assert refusal(root, s, t, PROFILE_DS).path == SEGMENT_AT.child(FieldStep("css"))


@PROPERTY_SETTINGS
@given(cases_of_two())
def test_the_document_of_edits_reads_back_to_the_same_value(
    case: tuple[str, Layer, Json, Json],
) -> None:
    module, layer, s, t = case
    root, scope = schema_of(MODULE_ROOTS[module]), Scope(layer, module)
    s, t = strip_secrets(root, s), strip_secrets(root, t)
    doc = document(root, diff(root, s, t, scope), s, scope)
    assert diff(root, t, target(root, doc, s, ctx=Context(scope)), scope) == ()
