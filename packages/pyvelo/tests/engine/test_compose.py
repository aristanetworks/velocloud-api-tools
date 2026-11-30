import itertools
from collections.abc import Callable, Iterator

import pytest
from hypothesis import event, given, reject
from hypothesis import strategies as st
from pydantic import Field as ModelField
from pyvelo.client.models.configuration import DeviceSettingsData
from pyvelo.core import VcoModel
from pyvelo.engine import legacy
from pyvelo.engine.diff import Edit, Set, diff
from pyvelo.engine.document import (
    Context,
    DocumentError,
    compose,
    conflicts,
    document,
    nest,
    target,
)
from pyvelo.engine.json import Json
from pyvelo.engine.paths import AtStep, FieldStep, ItemStep, Path, render
from pyvelo.engine.places import Layer, Scope
from pyvelo.engine.schema import MODULE_ROOTS, Object, schema_of

from tests.target_parity import (  # pyright: ignore[reportImplicitRelativeImport]
    blank_new_ids,
    lasting_ids,
)

from .document_support import (
    EDGE_FW,
    FIREWALL,
    PROFILE_FW,
    PROFILE_QOS,
    QOS,
    RULES,
    qos,
    rules_of,
)
from .rows import at_stated_choices
from .strategies import (
    PROPERTY_SETTINGS,
    documents,
    expected_refusal,
    fields_at,
    patches,
    reachable_edits,
    strip_secrets,
)
from .test_target_lists import body, names_of, rule

_LAYERS: tuple[Layer, ...] = ("edge", "profile")


class _Inner(VcoModel):
    alpha: int = 0
    beta: int = 0


class _Pair(VcoModel):
    left: int = 0
    right: int = 0
    inner: _Inner = ModelField(default_factory=_Inner)


PAIR = schema_of(_Pair)
SERVICES = FIREWALL.field("services").wire
SYSLOG = FIREWALL.field("syslog_forwarding").wire
ATP = FIREWALL.field("atp_enabled").wire
FEATURES = FIREWALL.field("security_features").wire


def _rule_at(name: str) -> Path:
    return RULES.child(ItemStep(name))


def _sequential(root: Object, scope: Scope, s: Json, *docs: Json) -> Json:
    here = s
    for doc in docs:
        here = target(root, doc, here, ctx=Context(scope))
    return blank_new_ids(root, s, here)


def test_two_objects_merge() -> None:
    p: Json = {"left": 1, "inner": {"alpha": 1}}
    q: Json = {"right": 2, "inner": {"beta": 2}}
    assert compose(PAIR, p, q) == {
        "left": 1,
        "inner": {"alpha": 1, "beta": 2},
        "right": 2,
    }


def test_a_scalar_replaces() -> None:
    assert compose(PAIR, {"left": 1}, {"left": 2}) == {"left": 2}


def test_pin_then_a_value_pins_the_value() -> None:
    assert compose(PAIR, {"left": {"_pin": 1}}, {"left": 2}) == {"left": {"_pin": 2}}
    pinned = compose(PAIR, {"inner": {"_pin": {"alpha": 1}}}, {"inner": {"beta": 2}})
    assert pinned == {"inner": {"_pin": {"alpha": 1, "beta": 2}}}


def test_item_operations_apply_to_a_list_value() -> None:
    s = qos(rule("Web"), rule("Mail"))
    p = nest(RULES, [rule("Web"), rule("Mail"), rule("Voice")])
    q = nest(RULES, {"Mail": {"_op": "delete"}, "Voice": {"_position": "first"}})
    composed = compose(QOS, p, q)
    assert composed == nest(RULES, [rule("Voice"), rule("Web")])
    want = _sequential(QOS, PROFILE_QOS, s, p, q)
    assert (
        diff(QOS, want, _sequential(QOS, PROFILE_QOS, s, composed), PROFILE_QOS) == ()
    )


def test_a_rename_then_a_change_of_the_new_name_goes_to_the_rename() -> None:
    s = qos(rule("Mail"), rule("Web"))
    p = nest(RULES, {"Web": {"name": "Web2"}})
    q = nest(RULES, {"Web2": {"_position": "first"}})
    composed = compose(QOS, p, q)
    assert composed == nest(RULES, {"Web": {"name": "Web2", "_position": "first"}})
    want = _sequential(QOS, PROFILE_QOS, s, p, q)
    assert (
        diff(QOS, want, _sequential(QOS, PROFILE_QOS, s, composed), PROFILE_QOS) == ()
    )


def test_a_rename_into_a_name_the_first_deletes_composes() -> None:
    s = qos(rule("A"), rule("B"))
    p = nest(RULES, {"B": {"_op": "delete"}})
    q = nest(RULES, {"A": {"name": "B"}})
    composed = compose(QOS, p, q)
    want = _sequential(QOS, PROFILE_QOS, s, p, q)
    assert want == _sequential(QOS, PROFILE_QOS, s, composed)


def test_a_move_of_the_name_the_first_renames_into_composes() -> None:
    s = qos(rule("A"), rule("B"))
    p = nest(RULES, {"A": {"name": "B"}, "B": {"_op": "delete"}})
    q = nest(RULES, {"B": {"_position": "first"}})
    composed = compose(QOS, p, q)
    want = _sequential(QOS, PROFILE_QOS, s, p, q)
    assert want == _sequential(QOS, PROFILE_QOS, s, composed)


def test_an_object_into_an_inherited_null_is_refused() -> None:
    where = Path((FieldStep(SERVICES),))
    with pytest.raises(DocumentError) as raised:
        _ = compose(FIREWALL, {SERVICES: None}, {SERVICES: {"loggingEnabled": True}})
    assert raised.value.rule == "compose"
    assert raised.value.path == where
    assert raised.value.data == {"first": render(where, FIREWALL, "wire")}


def test_an_item_the_first_deletes_is_refused() -> None:
    p = nest(RULES, {"Web": {"_op": "delete"}})
    q = nest(RULES, {"Web": {"_position": "first"}})
    with pytest.raises(DocumentError) as raised:
        _ = compose(QOS, p, q)
    assert raised.value.rule == "compose"
    assert raised.value.path == _rule_at("Web")
    assert raised.value.data == {"first": render(_rule_at("Web"), QOS, "wire")}


DS = schema_of(DeviceSettingsData)
SEGMENTS = Path((FieldStep("segments"),))


def _refused_at(p: Json, q: Json) -> Path:
    with pytest.raises(DocumentError) as raised:
        _ = compose(DS, p, q)
    assert raised.value.rule == "compose"
    return raised.value.path


def test_a_list_value_over_an_item_the_first_may_create_below_a_flag() -> None:
    p: Json = {"segments": {'""': {"segment": {"name": ""}, "css": {}}}}
    q: Json = {"segments": [{"segment": {"name": ""}, "css": {"sites": []}}]}
    assert _refused_at(p, q) == SEGMENTS.child(AtStep(0))


def test_a_value_set_back_below_a_flag_is_refused() -> None:
    networks = Path((FieldStep("lan"), FieldStep("networks")))
    p: Json = {"lan": {"networks": [{"advertise": True, "name": "", "vlan_id": 0}]}}
    q: Json = {"lan": {"networks": [{"advertise": False, "name": "", "vlan_id": 0}]}}
    at = networks.child(AtStep(0)).child(FieldStep("advertise"))
    assert _refused_at(p, q) == at


def test_a_change_below_a_flag_inside_an_item_the_first_adds_is_refused() -> None:
    p: Json = {"segments": {'""': {"_op": "add", "segment": {"name": ""}}}}
    q: Json = {"segments": {'""': {"css": {"enabled": True}}}}
    assert _refused_at(p, q) == SEGMENTS.child(ItemStep("")).child(FieldStep("css"))


def test_a_governed_scalar_set_back_is_refused() -> None:
    at = Path((FieldStep("ntp"), FieldStep("enabled")))
    assert _refused_at({"ntp": {"enabled": True}}, {"ntp": {"enabled": False}}) == at


def _addressing(cidr: str) -> Json:
    return {"routedInterfaces": {"GE1": {"addressing": {"cidrIp": cidr}}}}


EDGE_DS = Scope("edge", "deviceSettings")


@pytest.mark.parametrize("stored_ip", ["10.0.0.1", "10.0.0.2", "10.0.0.3"])
def test_an_edge_local_change_below_a_flag_composes(stored_ip: str) -> None:
    p, q = _addressing("10.0.0.1"), _addressing("10.0.0.2")
    composed = compose(DS, p, q)
    assert composed == q
    s: Json = {
        "routedInterfaces": [
            {"name": "GE1", "override": False, "addressing": {"cidrIp": stored_ip}}
        ]
    }
    want = _sequential(DS, EDGE_DS, s, p, q)
    assert diff(DS, want, _sequential(DS, EDGE_DS, s, composed), EDGE_DS) == ()


def test_an_edge_local_change_inside_an_item_the_first_adds_composes() -> None:
    p: Json = {"routedInterfaces": {"GE9": {"_op": "add", "addressing": {}}}}
    q: Json = {"routedInterfaces": {"GE9": {"addressing": {"cidrIp": "10.0.0.2"}}}}
    want: Json = {"_op": "add", "addressing": {"cidrIp": "10.0.0.2"}}
    assert compose(DS, p, q) == {"routedInterfaces": {"GE9": want}}


def test_the_same_value_below_a_flag_composes() -> None:
    p: Json = {"ntp": {"enabled": True}}
    assert compose(DS, p, p) == p


def test_a_key_the_first_renames_away_is_refused() -> None:
    p = nest(RULES, {"Web": {"name": "Web2"}})
    q = nest(RULES, {"Web": {"_position": "first"}})
    with pytest.raises(DocumentError) as raised:
        _ = compose(QOS, p, q)
    assert raised.value.rule == "compose"
    assert raised.value.path == _rule_at("Web")
    assert raised.value.data == {"first": render(_rule_at("Web"), QOS, "wire")}


def _read_on(scope: Scope, profile: Json, s: Json, *docs: Json) -> Json:
    ctx = Context(scope, profile=profile) if scope.layer == "edge" else Context(scope)
    for doc in docs:
        s = target(FIREWALL, doc, s, ctx=ctx)
    return s


def _reads_in_order(
    composed: Json, *docs: Json, scopes: tuple[Scope, ...] = (EDGE_FW, PROFILE_FW)
) -> None:
    profiles: tuple[Json, ...] = ({SYSLOG: True}, {SYSLOG: False})
    for scope, profile in itertools.product(scopes, profiles):
        stored: tuple[Json, ...] = ({}, profile, {SYSLOG: profile != {SYSLOG: True}})
        for s in stored:
            want = _read_on(scope, profile, s, *docs)
            got = _read_on(scope, profile, s, composed)
            assert diff(FIREWALL, want, got, scope) == ()


def test_a_pin_beside_other_keys_is_refused_as_the_reader_refuses_it() -> None:
    bad: Json = {"left": {"_pin": 1, "alpha": 2}}
    plain: Json = {"left": 2}
    for p, q in ((bad, plain), (plain, bad)):
        with pytest.raises(DocumentError) as caught:
            _ = compose(PAIR, p, q)
        assert (caught.value.rule, caught.value.path) == (
            "directive",
            Path((FieldStep("left"),)),
        )


def test_a_changed_value_under_an_inheritable_field_is_pinned() -> None:
    p: Json = {SYSLOG: True}
    q: Json = {SYSLOG: False}
    composed = compose(FIREWALL, p, q)
    assert composed == {SYSLOG: {"_pin": False}}
    _reads_in_order(composed, p, q)
    assert compose(FIREWALL, p, p) == p


def test_a_changed_value_inside_an_inheritable_field_pins_the_field() -> None:
    p: Json = {SERVICES: {"loggingEnabled": True}}
    q: Json = {SERVICES: {"loggingEnabled": False, "ssh": {"enabled": True}}}
    composed = compose(FIREWALL, p, q)
    assert composed == {SERVICES: {"_pin": q[SERVICES]}}


def test_a_value_after_an_inherited_null_is_refused() -> None:
    with pytest.raises(DocumentError) as raised:
        _ = compose(FIREWALL, {SYSLOG: None}, {SYSLOG: True})
    assert raised.value.rule == "compose"
    assert raised.value.path == Path((FieldStep(SYSLOG),))
    p: Json = {SYSLOG: None}
    q: Json = {SYSLOG: {"_pin": True}}
    composed = compose(FIREWALL, p, q)
    assert composed == q
    _reads_in_order(composed, p, q, scopes=(EDGE_FW,))


def test_a_member_value_after_its_group_is_inherited_is_refused() -> None:
    with pytest.raises(DocumentError) as raised:
        _ = compose(FIREWALL, {ATP: None}, {FEATURES: {"idpsEnabled": True}})
    assert raised.value.rule == "compose"
    assert raised.value.path == Path((FieldStep(FEATURES),))


def test_a_member_inherited_after_a_change_inherits_the_whole_group() -> None:
    p: Json = {ATP: True, FEATURES: {"idpsEnabled": True}}
    assert compose(FIREWALL, p, {ATP: None}) == {ATP: None, FEATURES: None}


def test_a_rename_of_an_item_the_first_may_create_is_refused() -> None:
    p = nest(RULES, {"Voice": {**rule("Voice"), "_position": "first"}})
    q = nest(RULES, {"Voice": {"name": "Voice2"}})
    with pytest.raises(DocumentError) as raised:
        _ = compose(QOS, p, q)
    assert raised.value.rule == "compose"
    assert raised.value.path == _rule_at("Voice")


def test_a_rename_of_an_added_item_adds_the_new_name() -> None:
    s = qos(rule("Web"))
    p = nest(RULES, {"Voice": {"_op": "add", **rule("Voice")}})
    q = nest(RULES, {"Voice": {"name": "Voice2"}})
    composed = compose(QOS, p, q)
    assert composed == nest(RULES, {"Voice2": {"_op": "add", **rule("Voice2")}})
    want = _sequential(QOS, PROFILE_QOS, s, p, q)
    assert (
        diff(QOS, want, _sequential(QOS, PROFILE_QOS, s, composed), PROFILE_QOS) == ()
    )


def test_moving_an_item_the_first_places_another_by_is_refused() -> None:
    p = nest(
        RULES,
        {
            "Voice": {**rule("Voice"), "_position": "first"},
            "Mail": {"_position": {"after": "Voice"}},
        },
    )
    q = nest(RULES, {"Voice": {"_position": "last"}})
    with pytest.raises(DocumentError) as raised:
        _ = compose(QOS, p, q)
    assert raised.value.rule == "compose"
    assert raised.value.path == _rule_at("Voice")


def test_a_flag_turned_off_beside_a_change_is_refused() -> None:
    root = schema_of(DeviceSettingsData)
    p: Json = {"segments": {"": {"ecmp": {"loadSharing": {"hashParams": {}}}}}}
    q: Json = {"segments": {"": {"ecmp": {"override": False}}}}
    at = Path((FieldStep("segments"), ItemStep(""), FieldStep("ecmp")))
    for first, then in ((p, q), (q, p)):
        with pytest.raises(DocumentError) as raised:
            _ = compose(root, first, then)
        assert (raised.value.rule, raised.value.path) == ("compose", at)


def test_an_item_of_several_kinds_keeps_the_first_s_fields() -> None:
    root = schema_of(DeviceSettingsData)
    dsl: Json = {"mode": "vdsl2", "properties": {"profile": "17a"}}
    p: Json = {"routedInterfaces": {"SFP1": {"dslSettings": dsl}}}
    q: Json = {"routedInterfaces": {"SFP1": {"multicast": {"pimHelloTimerSeconds": 9}}}}
    composed = compose(root, p, q)
    assert composed == {
        "routedInterfaces": {
            "SFP1": {"dslSettings": dsl, "multicast": {"pimHelloTimerSeconds": 9}}
        }
    }


def test_a_list_value_after_an_object_is_refused() -> None:
    root = schema_of(DeviceSettingsData)
    at = Path(
        (
            FieldStep("segments"),
            ItemStep(""),
            FieldStep("dns"),
            FieldStep("backupProvider"),
        )
    )
    p = nest(at, {})
    q = nest(at, [{}])
    with pytest.raises(DocumentError) as raised:
        _ = compose(root, p, q)
    assert (raised.value.rule, raised.value.path) == ("compose", at)


def test_c5_a_conflict_is_reported() -> None:
    p: Json = {"left": 1, "right": 3}
    q: Json = {"left": 2, "right": 3}
    assert conflicts(PAIR, p, q) == (Path((FieldStep("left"),)),)


@st.composite
def _start(draw: st.DrawFn) -> tuple[Object, Scope, Json]:
    module = draw(st.sampled_from(sorted(MODULE_ROOTS)))
    layer = draw(st.sampled_from(_LAYERS))
    root, scope = schema_of(MODULE_ROOTS[module]), Scope(layer, module)
    return root, scope, strip_secrets(root, draw(documents(root)))


def _written(
    draw: st.DrawFn, root: Object, scope: Scope, s: Json, ids: Iterator[int]
) -> tuple[Json, Json]:
    t = strip_secrets(root, draw(reachable_edits(root, s, scope)))
    built = _read(root, _expressed(root, scope, s, t), s, t, _numbered(scope, ids))
    doc = _expressed(root, scope, s, built)
    return doc, _read(root, doc, s, built, Context(scope))


def _read(root: Object, doc: Json, s: Json, t: Json, ctx: Context) -> Json:
    try:
        return target(root, doc, s, ctx=ctx)
    except DocumentError as error:
        if not expected_refusal(root, error, s, t, ctx.scope):
            raise
        event(f"document refused: {error.rule}")
        return reject()


def _expressed(root: Object, scope: Scope, s: Json, t: Json) -> Json:
    try:
        return document(root, diff(root, s, t, scope), s, scope)
    except DocumentError as error:
        if error.rule != "not_expressible":
            raise
        event("not expressible")
        return reject()


def _patched(
    draw: st.DrawFn, root: Object, scope: Scope, s: Json, ids: Iterator[int]
) -> tuple[Json, Json]:
    doc = draw(patches(root, s, scope))
    try:
        after = target(root, doc, s, ctx=_numbered(scope, ids))
    except DocumentError as error:
        event(f"patch refused: {error.rule}")
        reject()
    return doc, after


def _numbered(scope: Scope, ids: Iterator[int]) -> Context:
    return Context(scope, new_id=lambda: f"00000000-0000-4000-9000-{next(ids):012d}")


type Case = tuple[Object, Scope, Json, tuple[Json, ...]]


type _Source = Callable[
    [st.DrawFn, Object, Scope, Json, Iterator[int]], tuple[Json, Json]
]

_SOURCES: tuple[_Source, ...] = (_written, _patched)


@st.composite
def successive(draw: st.DrawFn, count: int) -> Case:
    root, scope, s = draw(_start())
    source = draw(st.sampled_from(_SOURCES))
    docs: list[Json] = []
    here, ids = s, itertools.count()
    for _ in range(count):
        doc, here = source(draw, root, scope, here, ids)
        docs.append(doc)
    return root, scope, s, tuple(docs)


@st.composite
def side_by_side(draw: st.DrawFn) -> Case:
    root, scope, s = draw(_start())
    source = draw(st.sampled_from(_SOURCES))
    ids = itertools.count()
    first, _ = source(draw, root, scope, s, ids)
    second, _ = source(draw, root, scope, s, ids)
    return root, scope, s, (first, second)


def _composed(root: Object, p: Json, q: Json) -> Json | None:
    try:
        found = compose(root, p, q)
    except DocumentError as error:
        if error.rule != "compose":
            raise
        event("compose refused")
        return None
    event("compose answered")
    return found


@PROPERTY_SETTINGS
@given(successive(2))
def test_c5_composition_is_one_then_the_other(case: Case) -> None:
    root, scope, s, (p, q) = case
    composed = _composed(root, p, q)
    if composed is None:
        return
    want = _sequential(root, scope, s, p, q)
    got = _sequential(root, scope, s, composed)
    found = diff(root, want, got, scope)
    if found and all(_legacy_flag_turned_on(root, e) for e in found):
        event("a legacy flag only an object built whole turns on")
        return
    if found and at_stated_choices(root, (p, q), found):
        event("a stated choice composed once")
        return
    assert found == ()
    assert lasting_ids(root, s, got) == lasting_ids(root, s, want)


def _legacy_flag_turned_on(root: Object, edit: Edit) -> bool:
    if not isinstance(edit, Set) or edit.after is not True or not edit.path.steps:
        return False
    holders = fields_at(root, Path(edit.path.steps[:-1]))
    named = fields_at(root, edit.path)
    return any(
        f in legacy.flag_fields(h.node)
        for h in holders
        if isinstance(h.node, Object)
        for f in named
    )


@PROPERTY_SETTINGS
@given(successive(3))
def test_c5_composition_is_associative(case: Case) -> None:
    root, scope, s, (p, q, r) = case
    pq, qr = _composed(root, p, q), _composed(root, q, r)
    if pq is None or qr is None:
        return
    left, right = _composed(root, pq, r), _composed(root, p, qr)
    if left is None or right is None:
        return
    one, other = _sequential(root, scope, s, left), _sequential(root, scope, s, right)
    assert diff(root, one, other, scope) == ()
    assert lasting_ids(root, s, one) == lasting_ids(root, s, other)


@PROPERTY_SETTINGS
@given(side_by_side())
def test_c5_side_by_side_commute_or_conflict(case: Case) -> None:
    root, scope, s, (p, q) = case
    if conflicts(root, p, q):
        event("conflict")
        return
    event("no conflict")
    pq, qp = _composed(root, p, q), _composed(root, q, p)
    if pq is None or qp is None:
        return
    one, other = _sequential(root, scope, s, pq), _sequential(root, scope, s, qp)
    assert diff(root, one, other, scope) == ()
    assert lasting_ids(root, s, one) == lasting_ids(root, s, other)


def _segment(segment_id: int, **more: Json) -> dict[str, Json]:
    return {"segment": {"segmentId": segment_id, "name": ""}, **more}


def test_a_list_value_item_with_another_segment_id_is_a_new_item() -> None:
    root = schema_of(DeviceSettingsData)
    scope = Scope("edge", "deviceSettings")
    s: Json = {"segments": []}
    p: Json = {"segments": {'""': _segment(0, nat={})}}
    q: Json = {"segments": [_segment(1)]}
    composed = compose(root, p, q)
    assert composed == {"segments": [_segment(1)]}
    want = _sequential(root, scope, s, p, q)
    assert diff(root, want, _sequential(root, scope, s, composed), scope) == ()


def test_an_item_changed_by_name_before_a_list_value_with_a_segment_id_is_refused() -> (
    None
):
    root = schema_of(DeviceSettingsData)
    p: Json = {"segments": {'""': {"nat": {}}}}
    q: Json = {"segments": [_segment(1)]}
    with pytest.raises(DocumentError) as raised:
        _ = compose(root, p, q)
    assert raised.value.rule == "compose"


_WEB_ID = "11111111-1111-4111-8111-111111111111"
_MAIL_ID = "22222222-2222-4222-8222-222222222222"


def _stored_with_ids() -> Json:
    return qos(
        rule("Web", ruleLogicalId=_WEB_ID, __extra_0="kept"),
        rule("Mail", ruleLogicalId=_MAIL_ID),
    )


def _rules_read(s: Json, *docs: Json) -> list[dict[str, Json]]:
    here = s
    for doc in docs:
        here = target(QOS, doc, here, ctx=Context(PROFILE_QOS))
    return [r for r in rules_of(here) if isinstance(r, dict)]


def test_a_rename_after_a_list_value_is_refused() -> None:
    p = nest(RULES, [rule("Web"), rule("Mail")])
    q = nest(RULES, {"Web": {"name": "Web2"}})
    with pytest.raises(DocumentError) as raised:
        _ = compose(QOS, p, q)
    assert (raised.value.rule, raised.value.path) == ("compose", _rule_at("Web"))


def test_a_case_only_rename_after_a_list_value_is_refused() -> None:
    rule_a: Json = {"name": "a", "match": {}, "action": {"type": "port_forwarding"}}
    p: Json = {"inbound_v6": [rule_a]}
    q: Json = {"inboundV6": {"a": {"name": "A"}}}
    with pytest.raises(DocumentError) as raised:
        _ = compose(FIREWALL, p, q)
    at = Path((FieldStep("inboundV6"), ItemStep("a")))
    assert (raised.value.rule, raised.value.path) == ("compose", at)


def test_a_rename_after_a_list_value_that_states_the_rule_id_keeps_the_rule() -> None:
    s = _stored_with_ids()
    p = nest(RULES, [rule("Web", ruleLogicalId=_WEB_ID), rule("Mail")])
    q = nest(RULES, {"Web": {"name": "Web2"}})
    composed = compose(QOS, p, q)
    want = _rules_read(s, p, q)
    found = _rules_read(s, composed)
    assert found == want
    assert [(r["name"], r["ruleLogicalId"]) for r in found] == [
        ("Web2", _WEB_ID),
        ("Mail", _MAIL_ID),
    ]
    assert found[0]["__extra_0"] == "kept"


@PROPERTY_SETTINGS
@given(
    st.tuples(
        st.text(min_size=1).filter(lambda name: name not in {"Web", "Mail"}),
        st.booleans(),
    )
)
def test_any_rename_after_a_list_value_keeps_the_rule_or_is_refused(
    case: tuple[str, bool],
) -> None:
    name, states_id = case
    s = _stored_with_ids()
    web = rule("Web", ruleLogicalId=_WEB_ID) if states_id else rule("Web")
    p = nest(RULES, [web, rule("Mail")])
    q = nest(RULES, {"Web": {"name": name}})
    if not states_id:
        with pytest.raises(DocumentError) as raised:
            _ = compose(QOS, p, q)
        assert raised.value.rule == "compose"
        return
    want = _rules_read(s, p, q)
    assert _rules_read(s, compose(QOS, p, q)) == want
    assert want[0] == {**rule(name, ruleLogicalId=_WEB_ID), "__extra_0": "kept"}


@pytest.mark.parametrize("first_key", ["Ftp", "Web"])
def test_an_anchor_on_an_item_the_first_adds_and_the_second_moves_composes(
    first_key: str,
) -> None:
    s = qos(rule("Mail"))
    p = nest(RULES, {"Web": body()})
    moves: dict[str, Json] = {
        "Ftp": body(_position={"after": "Web"}),
        "Web": {"_position": "first"},
    }
    q = nest(RULES, {k: moves[k] for k in sorted(moves, key=lambda k: k != first_key)})
    want = _sequential(QOS, PROFILE_QOS, s, p, q)
    assert names_of(want) == ["Web", "Ftp", "Mail"]
    found = _sequential(QOS, PROFILE_QOS, s, compose(QOS, p, q))
    assert diff(QOS, want, found, PROFILE_QOS) == ()


def test_moves_onto_a_list_value_place_an_item_after_the_anchor_it_moves() -> None:
    s = qos(rule("Mail"))
    p = nest(RULES, [rule("A"), rule("Web"), rule("B"), rule("Mail")])
    q = nest(
        RULES, {"Mail": {"_position": {"after": "Web"}}, "Web": {"_position": "first"}}
    )
    composed = compose(QOS, p, q)
    assert composed == nest(RULES, [rule("Web"), rule("Mail"), rule("A"), rule("B")])
    want = _sequential(QOS, PROFILE_QOS, s, p, q)
    assert (
        diff(QOS, want, _sequential(QOS, PROFILE_QOS, s, composed), PROFILE_QOS) == ()
    )


def test_moving_a_stored_item_the_first_places_another_by_is_refused() -> None:
    p = nest(RULES, {"Mail": {"_position": {"after": "Web"}}})
    q = nest(RULES, {"Web": {"_position": "first"}})
    with pytest.raises(DocumentError) as raised:
        _ = compose(QOS, p, q)
    assert (raised.value.rule, raised.value.path) == ("compose", _rule_at("Web"))
