import pytest
from hypothesis import given
from pydantic import Field as ModelField
from pyvelo.client.models.configuration.device_settings.routed_interface import (
    RoutedInterfaceSfpDsl,
)
from pyvelo.core import VcoModel
from pyvelo.engine.diff import diff
from pyvelo.engine.document import Context, DocumentError, document, nest, target
from pyvelo.engine.json import Json, copy_json, same_json
from pyvelo.engine.normalize import default_of
from pyvelo.engine.paths import FieldStep, ItemStep
from pyvelo.engine.places import Layer, Scope
from pyvelo.engine.schema import MODULE_ROOTS, Object, schema_of

from .document_support import PROFILE_QOS, QOS, RULES, qos
from .strategies import PROPERTY_SETTINGS, cases_of_two, strip_secrets
from .test_target_lists import rule

UNSCOPED = Scope()


class _Hop(VcoModel):
    address: str = ""
    weight: int = 0


class _Hops(VcoModel):
    hops: list[_Hop] = ModelField(default_factory=list[_Hop])


HOPS = schema_of(_Hops)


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
    t = qos(rule("Web"), rule("Voice"), rule("Mail"))
    doc = written(QOS, s, t, PROFILE_QOS)
    assert doc == nest(
        RULES, {"Voice": {**rule("Voice"), "_position": {"after": "Web"}}}
    )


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


def test_a_changed_server_owned_alt_key_is_written_and_refused() -> None:
    s = qos(rule("Web", ruleLogicalId="a"))
    t = qos(rule("Web", ruleLogicalId="b"))
    doc = document(QOS, diff(QOS, s, t, PROFILE_QOS), s, PROFILE_QOS)
    assert doc == nest(RULES, [rule("Web", ruleLogicalId="b")])
    with pytest.raises(DocumentError) as raised:
        _ = target(QOS, doc, s, ctx=Context(PROFILE_QOS))
    assert raised.value.rule == "server_owned"
    assert raised.value.path == RULES.child(ItemStep("Web")).child(
        FieldStep("ruleLogicalId")
    )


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
