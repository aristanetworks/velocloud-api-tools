from typing import cast

import pytest
from hypothesis import event, given, reject
from hypothesis import strategies as st
from pydantic import MISSING
from pydantic import Field as ModelField
from pyvelo.client.models.configuration import DeviceSettingsData
from pyvelo.client.models.configuration.device_settings.routed_interface import (
    RoutedInterfaceSfpDsl,
)
from pyvelo.core import VcoModel
from pyvelo.engine import layers
from pyvelo.engine.diff import Edit, Locator, Remove, Set, diff, place_at
from pyvelo.engine.document import (
    Context,
    DocumentError,
    compose,
    document,
    nest,
    plan_edits,
    read_document,
    target,
)
from pyvelo.engine.json import ABSENT, Json, copy_json, is_dict, same_json
from pyvelo.engine.normalize import default_of
from pyvelo.engine.pairing import value_at
from pyvelo.engine.paths import AtStep, EntryStep, FieldStep, ItemStep, Path, Step
from pyvelo.engine.places import Layer, Place, Scope
from pyvelo.engine.reading import read_added
from pyvelo.engine.repairs import stored_repairs
from pyvelo.engine.schema import (
    MODULE_ROOTS,
    Object,
    schema_of,
)
from pyvelo.engine.stated import stated
from pyvelo.engine.text import key_text

from .document_support import (
    EDGE_QOS,
    PROFILE_QOS,
    QOS,
    RULES,
    anchors_an_inheriting_copy,
    built_rule,
    css_config,
    follows_item_take_over,
    qos,
    rules_of,
    rules_place,
    states_an_entry_a_take_over_resets,
)
from .laws import judged
from .strategies import (
    LAW_MODULES,
    PROPERTY_SETTINGS,
    completed,
    documents,
    expected_refusal,
    reachable,
    reachable_edits,
    strip_secrets,
)
from .test_ds_rules import _ds, _seg  # pyright: ignore[reportPrivateUsage]
from .test_target_lists import rule

UNSCOPED = Scope()
DEVICE = schema_of(DeviceSettingsData)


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


class _Both(VcoModel):
    delta: int = 0
    epsilon: int = 0


class _Ambiguous(VcoModel):
    choice: _Gamma | _Delta | _Both | MISSING = MISSING


HOPS = schema_of(_Hops)
LOOSE = schema_of(_Loose)
AMBIGUOUS = schema_of(_Ambiguous)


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
    del action["routeType"]
    center = action["edge2DataCenterRouteAction"]
    assert isinstance(center, dict)
    del center["routeCfg"]
    match = body["match"]
    assert isinstance(match, dict)
    match["destination"] = "any"
    expected: Json = {
        **body,
        "priority": "low",
        "service_class": "transactional",
        "_position": {"after": "Web"},
    }
    assert doc == nest(RULES, {"Voice": expected})


@pytest.mark.parametrize("scope", [EDGE_QOS, PROFILE_QOS])
def test_an_added_rule_stating_a_default_a_choice_sets_otherwise_reads_back_as_stated(
    scope: Scope,
) -> None:
    s = qos(rule("Web"))
    center: Json = {"routeCfg": {"backhaulEdgesAutoSelection": False}}
    body: Json = {"name": "Voice", "action": {"edge2DataCenterRouteAction": center}}
    added = read_added(rules_place(), AtStep(0), body, ABSENT, Context(scope))
    t = copy_json(s)
    rules_of(t).insert(0, added)
    doc = document(QOS, diff(QOS, s, t, scope), s, scope)
    assert target(QOS, doc, s, ctx=Context(scope)) == t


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


def test_a_generic_ike_key_added_to_an_ipsec_config_reads_back() -> None:
    scope = Scope("edge", "deviceSettings")
    s = css_config({"tunnelingProtocol": "IPSEC", "IKEPROP": {}})
    t = css_config({"tunnelingProtocol": "IPSEC", "IKEPROP": {"DHGroup": 2}})
    doc = document(DEVICE, diff(DEVICE, s, t, scope), s, scope)
    assert diff(DEVICE, t, target(DEVICE, doc, s, ctx=Context(scope)), scope) == ()


def test_a_built_css_config_with_a_generic_ike_key_reads_back() -> None:
    scope = Scope("profile", "deviceSettings")
    s = _ds(_seg(0, css={"override": False}))
    config = {"encryptionAlgorithm": "none", "IKEPROP": {"DHGroup": 2}}
    t = _ds(_seg(0, css={"override": False, "config": config}))
    doc = document(DEVICE, diff(DEVICE, s, t, scope), s, scope)
    assert diff(DEVICE, t, target(DEVICE, doc, s, ctx=Context(scope)), scope) == ()


def test_a_generic_css_config_made_zscaler_is_not_expressible() -> None:
    scope = Scope("edge", "deviceSettings")
    s = css_config(
        {"tunnelingProtocol": "IPSEC", "IKEPROP": {"DHGroup": 2}, "IPSECPROP": {}}
    )
    t = css_config({"tunnelingProtocol": "IPSEC", "IKEPROP": {"protocolVersion": 2}})
    error = refusal(DEVICE, s, t, scope)
    assert error.data == {"kind": "a_change_of_variant_the_stored_keys_do_not_state"}
    assert error.path == Path(
        (FieldStep("segments"), ItemStep("a"), FieldStep("css"), FieldStep("config"))
    )


def test_a_positional_list_edit_writes_each_item_whole() -> None:
    s: Json = {"hops": [{"address": "a", "weight": 1}, {"address": "b", "weight": 2}]}
    t: Json = {"hops": [{"address": "a", "weight": 1}, {"address": "c", "weight": 2}]}
    doc = written(HOPS, s, t, UNSCOPED)
    assert doc == t


def test_a_removed_field_with_a_default_writes_the_default() -> None:
    s: Json = {"qoe": {"video": {"latency": {"yellow": 1, "red": 2}}}}
    t: Json = {"qoe": {}}
    doc = written(QOS, s, t, PROFILE_QOS)
    qoe = QOS.field("qoe").node
    assert isinstance(qoe, Object)
    assert doc == {"qoe": {"video": default_of(qoe.field("video"), PROFILE_QOS)}}


def test_a_new_edge_radio_copy_is_written_whole() -> None:
    radio = default_of(
        DEVICE.field("radio_settings"), Scope("profile", "deviceSettings")
    )
    assert is_dict(radio)
    copy: Json = {**radio, "country": "US"}
    edge = Scope("edge", "deviceSettings")
    assert written(DEVICE, {}, {"radioSettings": copy}, edge) == {"radioSettings": copy}


def test_a_required_secret_placeholder_lets_a_wireless_interface_be_added() -> None:
    root, scope = (
        schema_of(MODULE_ROOTS["deviceSettings"]),
        Scope("edge", "deviceSettings"),
    )
    wireless: Json = {
        "name": "WLAN1",
        "ssid": "guest",
        "passphrase": "hunter22",
        "override": True,
    }
    s: Json = {"lan": {"interfaces": []}}
    t = strip_secrets(root, {"lan": {"interfaces": [wireless]}})
    assert t == {
        "lan": {"interfaces": [{**wireless, "passphrase": "{ENCRYPTED}placeholder"}]}
    }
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


def test_a_change_of_variant_at_an_untagged_union_writes_the_new_object() -> None:
    s: Json = {"choice": {"gamma": 1}}
    t: Json = {"choice": {"delta": 2}}
    assert written(LOOSE, s, t, UNSCOPED) == t


def test_an_untagged_variant_its_keys_do_not_tell_is_not_expressible() -> None:
    s: Json = {"choice": {"gamma": 1}}
    t: Json = {"choice": {"delta": 2}}
    assert refusal(AMBIGUOUS, s, t, UNSCOPED).path == Path((FieldStep("choice"),))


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


def test_a_built_object_a_layer_declares_no_default_for_is_written() -> None:
    root = schema_of(MODULE_ROOTS["deviceSettings"])
    s: Json = {"lan": {}, "segments": [{"segment": {"name": ""}}]}
    t: Json = {"lan": {}, "segments": [{"segment": {"name": ""}, "css": {}}]}
    assert written(root, s, t, PROFILE_DS) == {"segments": {'""': {"css": {}}}}


_NIL = "00000000-0000-0000-0000-000000000000"
_GRE_ADDRESSING: Json = {
    "internalRouterIp": "",
    "internalRouterMask": "",
    "internalZenIp": "",
    "internalZenMask": "",
}
_GRE_SITE: Json = {
    "data": {
        "linkInternalLogicalId": _NIL,
        "primaryAddressing": _GRE_ADDRESSING,
        "secondaryAddressing": _GRE_ADDRESSING,
    }
}


_SUB: Json = {"subinterfaceId": 1, "subinterfaceType": "SECONDARY_IP"}


def _routed(item: Json) -> Json:
    return {"models": {"virtual": {"routedInterfaces": [item]}}}


@pytest.mark.parametrize("value", [False, True])
@pytest.mark.parametrize(
    ("stored", "held"),
    [
        ({"name": "LAG3"}, {"name": "LAG3", "segmentId": 52}),
        (
            {"name": "GE4", "subinterfaces": [_SUB]},
            {"name": "GE4", "subinterfaces": [_SUB]},
        ),
    ],
    ids=["parent", "subinterface"],
)
def test_a_profile_routed_interface_override_is_refused_as_edge_only(
    stored: Json, held: Json, value: Json
) -> None:
    root = schema_of(MODULE_ROOTS["deviceSettings"])
    t = copy_json(held)
    assert is_dict(t)
    subs = t.get("subinterfaces")
    flagged = subs[0] if isinstance(subs, list) and is_dict(subs[0]) else t
    flagged["override"] = value
    s = _routed(stored)
    doc = document(root, diff(root, s, _routed(t), PROFILE_DS), s, PROFILE_DS)
    with pytest.raises(DocumentError) as raised:
        _ = target(root, doc, s, ctx=Context(PROFILE_DS))
    assert raised.value.rule == "layer"
    assert raised.value.path.steps[-1] == FieldStep("override")


def test_a_profile_routed_interface_keeps_and_may_drop_a_stored_override() -> None:
    root = schema_of(MODULE_ROOTS["deviceSettings"])
    s = _routed({"name": "LAG3", "override": False})
    kept = _routed({"name": "LAG3", "override": False, "segmentId": 52})
    assert written(root, s, kept, PROFILE_DS) == {
        "models": {"virtual": {"routedInterfaces": {"LAG3": {"segmentId": 52}}}}
    }
    _ = written(root, s, _routed({"name": "LAG3"}), PROFILE_DS)


def _sites(sites: list[Json]) -> Json:
    css: Json = {"override": True, "sites": sites}
    return {"segments": [{"segment": {"name": "a"}, "css": css}]}


@pytest.mark.parametrize("layer", ["edge", "profile"])
def test_a_list_value_of_another_kind_of_site_keeps_nothing_of_the_stored_sites(
    layer: Layer,
) -> None:
    root = schema_of(MODULE_ROOTS["deviceSettings"])
    s = _sites([{"logicalId": _NIL, "data": {"ikeId": "a"}}])
    t = _sites([_GRE_SITE])
    _ = written(root, s, t, Scope(layer, "deviceSettings"))


@pytest.mark.parametrize("layer", ["edge", "profile"])
def test_a_removed_site_keeps_the_stored_sites_the_list_value_leaves_unstated(
    layer: Layer,
) -> None:
    root = schema_of(MODULE_ROOTS["deviceSettings"])
    other: Json = {"logicalId": _NIL, **cast("dict[str, Json]", _GRE_SITE)}
    s = _sites([_GRE_SITE, other])
    t = _sites([_GRE_SITE])
    _ = written(root, s, t, Scope(layer, "deviceSettings"))


NOT_EXPRESSIBLE = (
    "a_stored_key_the_model_does_not_know",
    "a_map_entry_set_to_null",
    "a_change_of_variant_the_stored_keys_do_not_state",
    "a_removed_field_with_no_default_and_no_absent_reading",
    "a_built_object_that_lacks_a_default_the_reading_fills",
    "an_item_that_pairs_differently_once_server_owned_values_are_dropped",
    "a_document_that_is_not_an_object",
    "a_changed_value_fixed_once_stored",
)


def listed_kind(error: DocumentError) -> str:
    assert error.rule == "not_expressible", error
    kind = error.data.get("kind")
    assert kind in NOT_EXPRESSIBLE, f"an unlisted kind of refusal: {error}"
    return cast("str", kind)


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
        AMBIGUOUS,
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
    (
        "a_changed_value_fixed_once_stored",
        QOS,
        qos(),
        {"segments": [{"segment": {"segmentId": 0, "name": "Renamed"}, "rules": []}]},
        PROFILE_QOS,
    ),
]


@pytest.mark.parametrize(
    ("kind", "root", "s", "t", "scope"), EXAMPLES, ids=[e[0] for e in EXAMPLES]
)
def test_c9_each_not_expressible_kind_has_an_edit_that_is_refused_as_it(
    kind: str, root: Object, s: Json, t: Json, scope: Scope
) -> None:
    assert listed_kind(refusal(root, s, t, scope)) == kind


def test_c9_a_built_object_the_reading_fills_is_the_kind_listed_for_it() -> None:
    root = schema_of(MODULE_ROOTS["deviceSettings"])
    s: Json = {"lan": {}}
    t: Json = {"lan": {}, "ha": {"enabled": True}}
    error = refusal(root, s, t, Scope("edge", "deviceSettings"))
    assert listed_kind(error) == "a_built_object_that_lacks_a_default_the_reading_fills"
    assert error.path == Path((FieldStep("ha"),))


def test_c9_turning_on_atp_on_an_inheriting_edge_firewall_reads_back() -> None:
    root, scope = schema_of(MODULE_ROOTS["firewall"]), Scope("edge", "firewall")
    entry: Json = {
        "segment": {"segment_id": 0, "name": "Global Segment", "type_": "REGULAR"},
        "firewall_logging_enabled": None,
        "outbound": [],
    }
    s: Json = {"inbound": [], "inboundV6": [], "segments": [entry]}
    t = completed(root, {**s, "atp_enabled": True}, scope, s)
    assert is_dict(t)
    assert "securityFeatures" not in t
    doc = document(root, diff(root, s, t, scope), s, scope)
    ctx = Context(scope, profile={})
    assert diff(root, t, target(root, doc, s, ctx=ctx), scope) == ()


def test_c9_a_secret_edit_turns_on_no_hidden_marker_the_case_cannot_state() -> None:
    root = schema_of(MODULE_ROOTS["deviceSettings"])
    scope = Scope("edge", "deviceSettings")
    ntp: Json = {"override": False, "keys": [{"keyNumber": 0, "key": ""}]}
    stored: Json = {"lan": {}, "ntpServer": ntp, "segments": []}
    s = strip_secrets(root, stored)
    edited: Json = {
        **stored,
        "ntpServer": {**ntp, "keys": [{"keyNumber": 0, "key": "1"}]},
    }
    t = completed(
        root, reachable(root, s, strip_secrets(root, edited), scope), scope, s
    )
    assert t == s
    doc = document(root, diff(root, s, t, scope), s, scope)
    assert diff(root, t, target(root, doc, s, ctx=Context(scope)), scope) == ()


@st.composite
def edits_to_state(draw: st.DrawFn) -> tuple[str, Layer, Json, Json]:
    module = draw(st.sampled_from(LAW_MODULES))
    layer = draw(st.sampled_from(("edge", "profile")))
    root, scope = schema_of(MODULE_ROOTS[module]), Scope(layer, module)
    s = strip_secrets(root, draw(documents(root, layer)))
    t = completed(root, draw(reachable_edits(root, s, scope)), scope, s)
    try:
        doc = document(root, diff(root, s, t, scope), s, scope)
    except DocumentError as error:
        event(f"not expressible: {listed_kind(error)}")
        reject()
    try:
        _ = target(root, doc, s, ctx=Context(scope))
    except DocumentError as error:
        if anchors_an_inheriting_copy(root, error, s, Context(scope)):
            event("an edit anchored in an inheriting item it takes over, refused")
            reject()
        if states_an_entry_a_take_over_resets(root, error, s, Context(scope), doc):
            event("an entry stated in a list an item take-over resets, refused")
            reject()
        if not expected_refusal(root, error, s, t, scope):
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
    doc = document(root, diff(root, s, t, scope), s, scope)
    judged()
    read = target(root, doc, s, ctx=Context(scope))
    changes = diff(root, t, read, scope)
    if changes and all(_holds_a_repair(root, scope, t, e) for e in changes):
        event("the target holds a declared repair where it reads back otherwise")
        return
    if changes and all(_only_hidden_markers(root, scope, t, read, e) for e in changes):
        event("only hidden markers differ (a document cannot state them)")
        return
    if changes and all(
        _under_a_selector_neither_side_runs_local(root, scope, t, read, e)
        for e in changes
    ):
        event("under an inheriting selector neither side runs local (dead copy)")
        return
    before, after = Locator(root, s, scope), Locator(root, read, scope)
    said = stated(root, doc, s, scope)
    if changes and all(
        follows_item_take_over(e, before, after, Context(scope), said=said)
        for e in changes
    ):
        event("an inheriting item taken over moves its unstated fields to the Default")
        return
    assert changes == ()


def _under_a_selector_neither_side_runs_local(
    root: Object, scope: Scope, t: Json, read: Json, edit: Edit
) -> bool:
    if scope.layer != "edge":
        return False
    steps = edit.path.steps
    for count in range(1, len(steps) + 1):
        above = Path(steps[:count])
        place = place_at(root, t, above, scope) or place_at(root, read, above, scope)
        field = None if place is None else place.field
        if place is not None and _inheriting_item_takes(
            root, scope, (t, read), place, steps[count:]
        ):
            return True
        if (
            field is None
            or not layers.inherits_here(field, scope)
            or layers.flag_key(field) is None
        ):
            continue
        sides = (
            value_at(root, t, above, scope=scope),
            value_at(root, read, above, scope=scope),
        )
        if not any(layers.is_local(field, side) for side in sides):
            return True
    return False


def _inheriting_item_takes(
    root: Object,
    scope: Scope,
    values: tuple[Json, Json],
    place: Place,
    rest: tuple[Step, ...],
) -> bool:
    at, node = place.path, place.node
    if not isinstance(node, Object) or not rest or not isinstance(rest[0], FieldStep):
        return False
    shown = [f for f in layers.flag_fields(node) if not layers.is_marker(f)]
    if not shown or not isinstance(at.steps[-1], ItemStep):
        return False
    sides = [value_at(root, value, at, scope=scope) for value in values]
    if not all(layers.inherits_item(node, side) for side in sides):
        return False
    taken = {
        judged.field.wire
        for judged in layers.judged_fields(node)
        if not judged.kept and judged.only is None
    }
    return rest[0].wire in taken | {f.wire for f in shown}


def _only_hidden_markers(
    root: Object, scope: Scope, t: Json, read: Json, edit: object
) -> bool:
    if not isinstance(edit, Set) or not (edit.before is ABSENT or edit.after is ABSENT):
        return False
    held, side = (t, edit.before) if edit.after is ABSENT else (read, edit.after)
    place = place_at(root, held, edit.path, scope)
    if place is None:
        return False
    if place.field is not None and layers.is_marker(place.field):
        return True
    hidden = (
        {f.wire for f in place.node.fields if layers.is_marker(f)}
        if isinstance(place.node, Object)
        else set[str]()
    )
    return is_dict(side) and bool(side) and set(side) <= hidden


def _holds_a_repair(root: Object, scope: Scope, t: Json, edit: Edit) -> bool:
    return any(r.path == edit.path for r in stored_repairs(root, t, scope))


_V6_ROUTE: Json = {
    "destination": "2001:db8:1::",
    "netmask": "",
    "cidrPrefix": "64",
    "gateway": "",
    "wanInterface": "",
}


@pytest.mark.parametrize(
    ("held", "changed"),
    [
        ({}, {"wanInterface": "GE3"}),
        ({}, {"gateway": "2001:db8::fe"}),
        ({"destination": "2001:DB8:1:0::"}, {"wanInterface": "GE3"}),
        ({"destination": "2001:db8:1::/64"}, {"wanInterface": "GE3"}),
        (
            {"netmask": "-1", "cidrPrefix": "", "gateway": "66", "cost": 7},
            {"gateway": "a.b57"},
        ),
    ],
    ids=["interface", "gateway", "uncompressed", "with a prefix", "no prefix"],
)
def test_a_v6_static_route_given_another_key_part_reads_back(
    held: dict[str, Json], changed: dict[str, Json]
) -> None:
    root, scope = schema_of(DeviceSettingsData), Scope("edge", "deviceSettings")
    route = {**cast("dict[str, Json]", _V6_ROUTE), **held}
    s = _ds(_seg(0, routes={"staticV6": [route]}))
    t = _ds(_seg(0, routes={"staticV6": [{**route, **changed}]}))
    doc = document(root, diff(root, s, t, scope), s, scope)
    ctx = Context(scope)
    assert diff(root, t, target(root, doc, s, ctx=ctx), scope) == ()
    assert diff(root, t, target(root, compose(root, doc, {}), s, ctx=ctx), scope) == ()
    routes = _ds_at(doc, "segments", "S0", "routes", "staticV6")
    new = {**route, **changed}
    parts = tuple(
        new[k] for k in ("destination", "cidrPrefix", "gateway", "wanInterface")
    )
    assert routes[key_text(cast("tuple[str, ...]", parts))] == {
        **new,
        "_position": "first",
    }


def _ds_at(value: Json, *keys: str) -> dict[str, Json]:
    for key in keys:
        assert isinstance(value, dict)
        value = value[key]
    assert isinstance(value, dict)
    return value


WEB_MATCH = RULES.child(ItemStep("Web")).child(FieldStep("match"))


def test_a_pinned_place_with_an_edit_is_written_as_a_pin() -> None:
    s = qos(rule("Web", ruleLogicalId="a"))
    t = qos(rule("Web2", ruleLogicalId="a"))
    edits = diff(QOS, s, t, PROFILE_QOS)
    pin = edits[0].path
    doc = document(QOS, edits, s, PROFILE_QOS, [pin])
    assert doc == nest(pin, {"_pin": "Web2"})
    assert document(QOS, edits, s, PROFILE_QOS) == nest(pin, "Web2")


def test_a_pinned_place_no_edit_reaches_states_its_value_as_a_pin() -> None:
    s = qos(rule("Web"), rule("Mail"))
    held = RULES.child(ItemStep("Web")).child(FieldStep("name"))
    assert document(QOS, [], s, PROFILE_QOS, [held]) == nest(held, {"_pin": "Web"})
    unset = WEB_MATCH.child(FieldStep("sip"))
    assert document(QOS, [], s, PROFILE_QOS, [unset]) == nest(unset, {"_pin": "any"})


def test_a_pin_beside_an_edit_is_merged_into_the_same_document() -> None:
    s = qos(rule("Web"), rule("Mail"))
    t = qos(rule("Web"))
    unset = WEB_MATCH.child(FieldStep("sip"))
    doc = document(QOS, diff(QOS, s, t, PROFILE_QOS), s, PROFILE_QOS, [unset])
    assert doc == nest(
        RULES,
        {"Mail": {"_op": "delete"}, "Web": {"match": {"sip": {"_pin": "any"}}}},
    )


def test_c9_a_pinned_document_reads_back_to_its_edits_plus_the_pin() -> None:
    s = qos(rule("Web", ruleLogicalId="a"), rule("Mail", ruleLogicalId="b"))
    t = qos(rule("Web2", ruleLogicalId="a"), rule("Mail", ruleLogicalId="b"))
    edits = diff(QOS, s, t, PROFILE_QOS)
    unset = WEB_MATCH.child(FieldStep("sip"))
    pins = [edits[0].path, unset]
    doc = document(QOS, edits, s, PROFILE_QOS, pins)
    reading = read_document(QOS, doc, s, ctx=Context(PROFILE_QOS))
    pin_sets = (Set(unset, ABSENT, ABSENT),)
    assert plan_edits(QOS, s, reading, PROFILE_QOS) == (*edits, *pin_sets)


def test_a_pin_inside_a_pinned_place_is_left_to_the_pin_above_it() -> None:
    s = qos(rule("Web"), rule("Mail"))
    inside = WEB_MATCH.child(FieldStep("sip"))
    doc = document(QOS, [], s, PROFILE_QOS, [WEB_MATCH, inside])
    assert doc == nest(WEB_MATCH, {"_pin": {}})
    reading = read_document(QOS, doc, s, ctx=Context(PROFILE_QOS))
    assert reading.pins == (WEB_MATCH,)


def test_a_pin_inside_an_edited_pinned_place_is_left_to_the_pin_above_it() -> None:
    s = qos(rule("Web", ruleLogicalId="a"))
    t = qos(rule("Web2", ruleLogicalId="a"))
    edits = diff(QOS, s, t, PROFILE_QOS)
    name = edits[0].path
    inside = name.child(FieldStep("x"))
    assert document(QOS, edits, s, PROFILE_QOS, [name, inside]) == document(
        QOS, edits, s, PROFILE_QOS, [name]
    )


def test_a_pin_under_a_removed_item_is_dropped() -> None:
    s = qos(rule("Web"), rule("Mail"))
    t = qos(rule("Web"))
    edits = diff(QOS, s, t, PROFILE_QOS)
    assert isinstance(edits[0], Remove)
    mail = RULES.child(ItemStep("Mail"))
    pins = [mail, mail.child(FieldStep("name"))]
    doc = document(QOS, edits, s, PROFILE_QOS, pins)
    assert doc == nest(RULES, {"Mail": {"_op": "delete"}})
    reading = read_document(QOS, doc, s, ctx=Context(PROFILE_QOS))
    assert plan_edits(QOS, s, reading, PROFILE_QOS) == tuple(edits)


def test_a_pin_with_no_value_and_no_default_is_refused() -> None:
    s = qos(rule("Web"))
    nowhere = RULES.child(ItemStep("Nope")).child(FieldStep("name"))
    with pytest.raises(DocumentError) as raised:
        _ = document(QOS, [], s, PROFILE_QOS, [nowhere])
    assert raised.value.rule == "not_expressible"
    assert raised.value.path == nowhere


def test_c9_a_pinned_object_reads_back_pinned() -> None:
    s = qos(rule("Web"))
    ctx = Context(PROFILE_QOS)
    held = read_document(
        QOS, document(QOS, [], s, PROFILE_QOS, [WEB_MATCH]), s, ctx=ctx
    )
    assert held.pins == (WEB_MATCH,)
    assert plan_edits(QOS, s, held, PROFILE_QOS) == ()
    qoe = Path((FieldStep("qoe"),))
    del cast("dict[str, Json]", s)["qoe"]
    unset = read_document(QOS, document(QOS, [], s, PROFILE_QOS, [qoe]), s, ctx=ctx)
    fallback = default_of(QOS.field("qoe"), PROFILE_QOS)
    assert plan_edits(QOS, s, unset, PROFILE_QOS) == (Set(qoe, ABSENT, fallback),)


@pytest.mark.parametrize("scope", [EDGE_QOS, PROFILE_QOS])
def test_a_stated_full_mask_is_sent_as_stated(scope: Scope) -> None:
    s = qos(rule("Web", match={"ssm": "255.255.255.0"}))
    doc = nest(RULES, {"Web": {"match": {"ssm": "255.255.255.255"}}})
    t = target(QOS, doc, s, ctx=Context(scope))
    match = cast("dict[str, Json]", rules_of(t)[0])["match"]
    assert isinstance(match, dict)
    assert match["ssm"] == "255.255.255.255"


@pytest.mark.parametrize("scope", [EDGE_QOS, PROFILE_QOS])
def test_a_stated_full_mask_beside_a_stored_any_is_no_change(scope: Scope) -> None:
    s = qos(rule("Web", match={"ssm": "any"}))
    doc = nest(RULES, {"Web": {"match": {"ssm": "255.255.255.255"}}})
    reading = read_document(QOS, doc, s, ctx=Context(scope))
    assert not plan_edits(QOS, s, reading, scope)
