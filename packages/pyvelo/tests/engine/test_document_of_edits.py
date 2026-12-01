from collections.abc import Callable

import pytest
from hypothesis import event, given, reject
from hypothesis import strategies as st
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
from pyvelo.engine.schema import (
    MODULE_ROOTS,
    List,
    Map,
    Node,
    Object,
    Tuple,
    Union,
    schema_of,
)

from .document_support import PROFILE_QOS, QOS, RULES, built_rule, qos
from .strategies import (
    PROPERTY_SETTINGS,
    completed,
    documents,
    expected_refusal,
    fields_at,
    flat,
    reachable_edits,
    strip_secrets,
)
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


def nodes_at(root: Object, path: Path) -> list[Node]:
    nodes: list[Node] = [root]
    for step in path.steps:
        reached: list[Node] = []
        for node in flat(nodes):
            match node, step:
                case Object(), FieldStep(wire=wire) if (
                    found := node.by_key(wire)
                ) is not None:
                    reached.append(found.node)
                case List(), ItemStep() | AtStep():
                    reached.append(node.item)
                case Tuple(), AtStep(index=index) if index < len(node.items):
                    reached.append(node.items[index])
                case Map(), EntryStep():
                    reached.append(node.value)
                case _:
                    pass
        nodes = reached
    return nodes


def _last(path: Path) -> object:
    return path.steps[-1] if path.steps else None


def _is_object_field(root: Object, path: Path) -> bool:
    return any(isinstance(n, Object) for n in flat(nodes_at(root, path)))


def _unmodeled_key(root: Object, path: Path) -> bool:
    return isinstance(_last(path), FieldStep) and not fields_at(root, path)


def _null_entry(_: Object, path: Path) -> bool:
    return isinstance(_last(path), EntryStep)


def _variant_change(root: Object, path: Path) -> bool:
    return any(isinstance(n, Union) for n in nodes_at(root, path))


def _removed_field(root: Object, path: Path) -> bool:
    return (
        isinstance(_last(path), FieldStep)
        and bool(fields_at(root, path))
        and not _is_object_field(root, path)
    )


def _filled_object(root: Object, path: Path) -> bool:
    return isinstance(_last(path), FieldStep) and _is_object_field(root, path)


def _repaired_pairing(_: Object, path: Path) -> bool:
    return isinstance(_last(path), ItemStep | AtStep)


def _not_an_object(_: Object, path: Path) -> bool:
    return not path.steps


NOT_EXPRESSIBLE: dict[str, Callable[[Object, Path], bool]] = {
    "a_stored_key_the_model_does_not_know": _unmodeled_key,
    "a_map_entry_set_to_null": _null_entry,
    "a_change_of_variant_the_stored_keys_do_not_state": _variant_change,
    "a_removed_field_with_no_default_and_no_absent_reading": _removed_field,
    "a_built_object_that_lacks_a_default_the_reading_fills": _filled_object,
    "an_item_that_pairs_differently_once_server_owned_values_are_dropped": (
        _repaired_pairing
    ),
    "a_document_that_is_not_an_object": _not_an_object,
}


def not_expressible_kind(root: Object, error: DocumentError) -> str | None:
    return next(
        (kind for kind, holds in NOT_EXPRESSIBLE.items() if holds(root, error.path)),
        None,
    )


def listed_kind(root: Object, error: DocumentError) -> str:
    kind = not_expressible_kind(root, error)
    assert error.rule == "not_expressible", error
    assert kind is not None, f"an unlisted kind of refusal at {error.path.steps}"
    return kind


EXAMPLES: list[tuple[str, Object, Json, Json, Scope]] = [
    (
        "a_stored_key_the_model_does_not_know",
        LOOSE,
        {"note": "kept", "legacy": 1},
        {"note": "kept"},
        UNSCOPED,
    ),
    (
        "a_map_entry_set_to_null",
        LOOSE,
        {"hops": {"a": {"address": "x"}}},
        {"hops": {"a": {"address": "x"}, "b": None}},
        UNSCOPED,
    ),
    (
        "a_change_of_variant_the_stored_keys_do_not_state",
        LOOSE,
        {"choice": {"gamma": 1}},
        {"choice": {"delta": 2}},
        UNSCOPED,
    ),
    (
        "a_removed_field_with_no_default_and_no_absent_reading",
        LOOSE,
        {"note": "kept"},
        {},
        UNSCOPED,
    ),
    (
        "an_item_that_pairs_differently_once_server_owned_values_are_dropped",
        QOS,
        qos(rule("Web", ruleLogicalId="a")),
        qos(rule("Web", ruleLogicalId="b")),
        PROFILE_QOS,
    ),
]


@pytest.mark.parametrize(
    ("kind", "root", "s", "t", "scope"), EXAMPLES, ids=[e[0] for e in EXAMPLES]
)
def test_c9_each_not_expressible_kind_has_an_edit_that_is_refused_as_it(
    kind: str, root: Object, s: Json, t: Json, scope: Scope
) -> None:
    error = refusal(root, s, t, scope)
    assert not_expressible_kind(root, error) == kind


def test_c9_a_built_object_the_reading_fills_is_the_kind_listed_for_it() -> None:
    root = schema_of(MODULE_ROOTS["deviceSettings"])
    s: Json = {"lan": {}, "segments": [{"segment": {"name": ""}}]}
    t: Json = {"lan": {}, "segments": [{"segment": {"name": ""}, "css": {}}]}
    error = refusal(root, s, t, PROFILE_DS)
    assert (
        not_expressible_kind(root, error)
        == "a_built_object_that_lacks_a_default_the_reading_fills"
    )


@st.composite
def edits_to_state(draw: st.DrawFn) -> tuple[str, Layer, Json, Json]:
    module = draw(st.sampled_from(sorted(MODULE_ROOTS)))
    layer = draw(st.sampled_from(("edge", "profile")))
    root, scope = schema_of(MODULE_ROOTS[module]), Scope(layer, module)
    s = draw(documents(root))
    t = completed(root, draw(reachable_edits(root, s, scope)), scope, s)
    stripped_s, stripped_t = strip_secrets(root, s), strip_secrets(root, t)
    try:
        doc = document(
            root, diff(root, stripped_s, stripped_t, scope), stripped_s, scope
        )
    except DocumentError as error:
        event(f"not expressible: {listed_kind(root, error)}")
        reject()
    try:
        _ = target(root, doc, stripped_s, ctx=Context(scope))
    except DocumentError as error:
        if not expected_refusal(root, error, stripped_s, stripped_t, scope):
            raise
        event(f"outside the domain, refused on reading: {error.rule}")
        reject()
    event("document read")
    return module, layer, s, t


@PROPERTY_SETTINGS
@given(edits_to_state())
def test_c9_the_document_of_edits_reads_back_to_the_value_it_states(
    case: tuple[str, Layer, Json, Json],
) -> None:
    module, layer, s, t = case
    root, scope = schema_of(MODULE_ROOTS[module]), Scope(layer, module)
    s, t = strip_secrets(root, s), strip_secrets(root, t)
    doc = document(root, diff(root, s, t, scope), s, scope)
    assert diff(root, t, target(root, doc, s, ctx=Context(scope)), scope) == ()
