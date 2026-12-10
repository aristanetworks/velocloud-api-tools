import itertools
import os
import sys
import uuid
from collections.abc import Callable, Iterator
from typing import Annotated, Any, cast

import pytest
from hypothesis import event, example, given, reject
from hypothesis import strategies as st
from pydantic import MISSING
from pydantic import Field as ModelField
from pyvelo.client.models.configuration import DeviceSettingsData, FirewallData
from pyvelo.core import NewItemId, VcoModel
from pyvelo.engine import choices, layers
from pyvelo.engine.compose import compose_held
from pyvelo.engine.contracts import read_edits
from pyvelo.engine.diff import Add, Edit, Locator, Set, apply, diff
from pyvelo.engine.document import (
    Context,
    DocumentError,
    Reading,
    document,
    nest,
    read_document,
    target,
)
from pyvelo.engine.export import named
from pyvelo.engine.json import ABSENT, Absent, Json, Value, is_dict
from pyvelo.engine.pairing import key_of
from pyvelo.engine.paths import FieldStep, ItemStep, Path, render
from pyvelo.engine.places import Layer, Place, Scope, field_place, root_place
from pyvelo.engine.reading import NO_CONTEXT
from pyvelo.engine.records import Levels
from pyvelo.engine.schema import (
    MODULE_ROOTS,
    Object,
    node_objects,
    schema_of,
)
from pyvelo.engine.stated import StatedPlaces, stated

from tests import sequence_agreement  # pyright: ignore[reportImplicitRelativeImport]
from tests.sequence_agreement import (  # pyright: ignore[reportImplicitRelativeImport]
    blank_new_ids,
    lasting_ids,
)

from .backhaul_support import NSD_NAMES, Names
from .chooser import Chooser, chance
from .document_support import (
    EDGE_FW,
    EDGE_QOS,
    FIREWALL,
    PROFILE_FW,
    PROFILE_QOS,
    QOS,
    RULES,
    anchors_an_inheriting_copy,
    firewall_default,
    follows_item_take_over,
    qos,
    rules_of,
    states_an_entry_a_take_over_resets,
)
from .laws import judged
from .strategies import (
    KNOWN_FAILURE_SETTINGS,
    LAW_MODULES,
    PROPERTY_SETTINGS,
    choice_documents,
    completed,
    documents,
    expected_refusal,
    fills_its_layer_defaults,
    follows_section_transition,
    paired_profiles,
    patches,
    reachable_edits,
    strip_secrets,
)
from .test_choices import older_untagged
from .test_ds_rules import _ds, _seg  # pyright: ignore[reportPrivateUsage]
from .test_target_lists import body, names_of, rule

_LAYERS: tuple[Layer, ...] = ("edge", "profile")


def composed_held(
    root: Object,
    p: Json,
    q: Json,
    *,
    ctx: Context = NO_CONTEXT,
    stored: Json | None = None,
) -> Json:
    return compose_held(root, (p, q), ctx=ctx, stored=stored).document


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
SERVICES_DEFAULT: dict[str, Json] = firewall_default(SERVICES)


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
    assert composed_held(PAIR, p, q) == {
        "left": 1,
        "inner": {"alpha": 1, "beta": 2},
        "right": 2,
    }


def test_a_scalar_replaces() -> None:
    assert composed_held(PAIR, {"left": 1}, {"left": 2}) == {"left": 2}


def test_pin_then_a_value_pins_the_value() -> None:
    assert composed_held(PAIR, {"left": {"_pin": 1}}, {"left": 2}) == {
        "left": {"_pin": 2}
    }
    pinned = composed_held(
        PAIR, {"inner": {"_pin": {"alpha": 1}}}, {"inner": {"beta": 2}}
    )
    assert pinned == {"inner": {"_pin": {"alpha": 1, "beta": 2}}}


def test_item_operations_apply_to_a_list_value() -> None:
    s = qos(rule("Web"), rule("Mail"))
    p = nest(RULES, [rule("Web"), rule("Mail"), rule("Voice")])
    q = nest(RULES, {"Mail": {"_op": "delete"}, "Voice": {"_position": "first"}})
    composed = composed_held(QOS, p, q)
    assert composed == nest(RULES, [rule("Voice"), rule("Web")])
    want = _sequential(QOS, PROFILE_QOS, s, p, q)
    assert (
        diff(QOS, want, _sequential(QOS, PROFILE_QOS, s, composed), PROFILE_QOS) == ()
    )


def test_a_rename_then_a_change_of_the_new_name_goes_to_the_rename() -> None:
    s = qos(rule("Mail"), rule("Web"))
    p = nest(RULES, {"Web": {"name": "Web2"}})
    q = nest(RULES, {"Web2": {"_position": "first"}})
    composed = composed_held(QOS, p, q)
    assert composed == nest(RULES, {"Web": {"name": "Web2", "_position": "first"}})
    want = _sequential(QOS, PROFILE_QOS, s, p, q)
    assert (
        diff(QOS, want, _sequential(QOS, PROFILE_QOS, s, composed), PROFILE_QOS) == ()
    )


def test_a_rename_into_a_name_the_first_deletes_composes() -> None:
    s = qos(rule("A"), rule("B"))
    p = nest(RULES, {"B": {"_op": "delete"}})
    q = nest(RULES, {"A": {"name": "B"}})
    composed = composed_held(QOS, p, q)
    want = _sequential(QOS, PROFILE_QOS, s, p, q)
    assert want == _sequential(QOS, PROFILE_QOS, s, composed)


def test_a_move_of_the_name_the_first_renames_into_composes() -> None:
    s = qos(rule("A"), rule("B"))
    p = nest(RULES, {"A": {"name": "B"}, "B": {"_op": "delete"}})
    q = nest(RULES, {"B": {"_position": "first"}})
    composed = composed_held(QOS, p, q)
    want = _sequential(QOS, PROFILE_QOS, s, p, q)
    assert want == _sequential(QOS, PROFILE_QOS, s, composed)


class _Minted(VcoModel):
    id: Annotated[uuid.UUID | MISSING, NewItemId()] = MISSING
    dscp_tags: list[str]


class _MintedList(VcoModel):
    entries: list[_Minted] = ModelField(default_factory=list)


def test_two_levels_that_each_add_with_one_handle_compose_to_two_items() -> None:
    root = schema_of(_MintedList)
    cos = root.field("entries").wire
    add: Json = {cos: {"+": {"_op": "add", "dscpTags": []}}}
    composed = composed_held(root, add, add)
    assert composed == {
        cos: {
            "+": {"_op": "add", "dscpTags": []},
            "+~1": {"_op": "add", "dscpTags": [], "_position": "last"},
        }
    }
    ids = itertools.count(1)
    ctx = Context(new_id=lambda _: str(uuid.UUID(int=next(ids))))
    found = target(root, composed, {}, ctx=ctx)
    assert is_dict(found)
    assert found[cos] == [
        {"dscpTags": [], "id": str(uuid.UUID(int=1))},
        {"dscpTags": [], "id": str(uuid.UUID(int=2))},
    ]


def test_an_add_after_a_reorder_composes_to_an_add_placed_last() -> None:
    p = nest(RULES, {"Web": {"_position": "first"}})
    q = nest(RULES, {"Mail": {"_op": "add", **rule("Mail")}})
    composed = composed_held(QOS, p, q)
    assert composed == nest(
        RULES,
        {
            "Web": {"_position": "first"},
            "Mail": {"_op": "add", **rule("Mail"), "_position": "last"},
        },
    )


def test_an_object_after_a_null_with_no_profile_reads_as_in_turn() -> None:
    later: dict[str, Json] = {"loggingEnabled": True}
    held: Json = {SERVICES: {"loggingEnabled": False, "ssh": {"enabled": True}}}
    ctx = Context(EDGE_FW)
    between = target(FIREWALL, {SERVICES: None}, held, ctx=ctx)
    in_turn = target(FIREWALL, {SERVICES: later}, between, ctx=ctx)
    composed = composed_held(FIREWALL, {SERVICES: None}, {SERVICES: later}, ctx=ctx)
    found = target(FIREWALL, composed, held, ctx=ctx)
    assert found == in_turn == {SERVICES: {**SERVICES_DEFAULT, **later}}


def test_an_object_after_a_null_composes_to_the_exact_object() -> None:
    later: Json = {"loggingEnabled": True}
    ctx = Context(EDGE_FW, profile={})
    composed = composed_held(FIREWALL, {SERVICES: None}, {SERVICES: later}, ctx=ctx)
    assert composed == {SERVICES: {"_exact": later}}
    held: Json = {SERVICES: {"loggingEnabled": False, "ssh": {"enabled": True}}}
    found = target(FIREWALL, composed, held, ctx=ctx)
    in_turn = target(
        FIREWALL,
        {SERVICES: later},
        target(FIREWALL, {SERVICES: None}, held, ctx=ctx),
        ctx=ctx,
    )
    assert diff(FIREWALL, in_turn, found, EDGE_FW) == ()


def test_an_exact_object_absorbs_what_composes_after_it() -> None:
    p: Json = {SERVICES: {"_exact": {"loggingEnabled": True}}}
    q: Json = {SERVICES: {"ssh": {"enabled": True}}}
    both: Json = {"loggingEnabled": True, "ssh": {"enabled": True}}
    want: Json = {SERVICES: {"_exact": both}}
    assert composed_held(FIREWALL, p, q) == want
    assert composed_held(FIREWALL, q, p) == p
    assert composed_held(FIREWALL, p, {SERVICES: None}) == {SERVICES: None}


@pytest.mark.parametrize("later", [{"_position": "first"}, body()], ids=str)
def test_a_statement_after_a_delete_composes_to_a_replace(
    later: dict[str, Json],
) -> None:
    p = nest(RULES, {"Web": {"_op": "delete"}})
    q = nest(RULES, {"Web": later})
    assert composed_held(QOS, p, q) == nest(RULES, {"Web": {"_op": "replace", **later}})


def test_a_base_level_deleting_a_rule_and_a_site_stating_it_give_its_rule() -> None:
    held = qos(rule("Mail"), rule("Web", ruleLogicalId="a", match={"dscp": 5}))
    site = body(match={"sport_low": 80})
    p = nest(RULES, {"Web": {"_op": "delete"}})
    q = nest(RULES, {"Web": site})
    found = target(QOS, composed_held(QOS, p, q), held, ctx=Context(PROFILE_QOS))
    built = target(QOS, nest(RULES, {"Web": site}), qos(), ctx=Context(PROFILE_QOS))
    (want,) = rules_of(built)
    assert isinstance(want, dict)
    assert rules_of(found) == [rule("Mail"), {**want, "ruleLogicalId": "a"}]


_PF: Json = {"type": "port_forwarding"}
_V6 = Path((FieldStep("inboundV6"),))


def test_a_rename_then_a_delete_then_a_re_add_reads_as_saving_in_turn() -> None:
    stored: Json = {
        "inboundV6": [
            {"name": "b", "match": {}, "action": _PF, "ruleLogicalId": ""},
            {"name": "a1", "match": {}, "action": _PF},
        ]
    }
    p: Json = {"inboundV6": {"b": {"name": "a"}}}
    q: Json = {"inboundV6": {"a": {"_op": "delete"}}}
    added: Json = {"name": "a", "match": {}, "action": _PF, "_position": "first"}
    r: Json = {"inboundV6": {"a1": {"_op": "delete"}, "a": added}}
    left = composed_held(FIREWALL, composed_held(FIREWALL, p, q), r)
    found = target(FIREWALL, left, stored, ctx=Context(PROFILE_FW))
    in_turn = _sequential(FIREWALL, PROFILE_FW, stored, p, q, r)
    assert (
        diff(FIREWALL, in_turn, blank_new_ids(FIREWALL, stored, found), PROFILE_FW)
        == ()
    )
    assert lasting_ids(FIREWALL, stored, found) == {}
    with pytest.raises(DocumentError) as raised:
        _ = composed_held(FIREWALL, p, composed_held(FIREWALL, q, r))
    assert (raised.value.rule, raised.value.path) == (
        "compose",
        _V6.child(ItemStep("a")),
    )


def test_a_replace_of_a_renamed_rule_is_a_composition_refusal() -> None:
    p: Json = {"inboundV6": {"b": {"name": "a"}}}
    q: Json = {"inboundV6": {"a": {"_op": "replace", "match": {}, "action": _PF}}}
    with pytest.raises(DocumentError) as raised:
        _ = composed_held(FIREWALL, p, q)
    assert (raised.value.rule, raised.value.path) == (
        "compose",
        _V6.child(ItemStep("a")),
    )


DS = schema_of(DeviceSettingsData)
SEGMENTS = Path((FieldStep("segments"),))


_HUB = "00000000-0000-0000-0000-000000000000"
_HELD_HUB = "00000000-0000-0000-0000-000000000001"


def _hub(logical_id: str) -> dict[str, Json]:
    return {"name": "", "type": "edgeHub", "logicalId": logical_id}


_HELD_ONE: Json = {
    "segment": {"name": "1"},
    "vpn": {"edgeToEdgeHub": {"vpnHubs": [_hub(_HELD_HUB)]}},
}


_GONE: Json = {"vpn_hubs": {"Gone": {"_op": "delete"}}}
_DROP_HELD: Json = {"vpnHubs": {_HELD_HUB: {"_op": "delete"}}}
_PLACE: Json = {"vpnHubs": {_HUB: {**_hub(_HUB), "_position": "first"}}}


@pytest.mark.parametrize(
    ("hubs", "held", "expected"),
    [
        (_GONE, [], []),
        (_DROP_HELD, [], []),
        (_PLACE, [], [_HUB]),
        (_GONE, [_HELD_ONE], [_HELD_HUB]),
        (_DROP_HELD, [_HELD_ONE], []),
        (_PLACE, [_HELD_ONE], [_HUB, _HELD_HUB]),
    ],
    ids=[
        "built-delete",
        "built-delete_held",
        "built-placed",
        "held-delete",
        "held-delete_held",
        "held-placed",
    ],
)
def test_an_item_operation_inside_an_item_a_list_value_states_composes(
    hubs: Json, held: list[Json], expected: list[str]
) -> None:
    s: Json = {"segments": [{"segment": {"name": "a"}}, *held]}
    p: Json = {"segments": [{"segment": {"name": "a"}}, {"segment": {"name": "1"}}]}
    q: Json = {"segments": {'"1"': {"vpn": {"edgeToEdgeHub": hubs}}}}
    scope = Scope("profile", "deviceSettings")
    want = _sequential(DS, scope, s, p, q)
    found = _sequential(DS, scope, s, composed_held(DS, p, q))
    assert diff(DS, want, found, scope) == ()
    segment = cast("dict[str, Any]", found)["segments"][1]
    hub_list = segment["vpn"]["edgeToEdgeHub"]["vpnHubs"]
    assert [hub["logicalId"] for hub in hub_list] == expected


def test_a_list_value_over_an_item_the_first_may_create_below_a_flag() -> None:
    p: Json = {"segments": {'""': {"segment": {"name": ""}, "css": {}}}}
    q: Json = {"segments": [{"segment": {"name": ""}, "css": {"sites": []}}]}
    assert composed_held(DS, p, q) == q


def test_a_value_set_back_below_a_flag_is_the_later_value() -> None:
    p: Json = {"lan": {"networks": [{"advertise": True, "name": "", "vlan_id": 0}]}}
    q: Json = {"lan": {"networks": [{"advertise": False, "name": "", "vlan_id": 0}]}}
    assert composed_held(DS, p, q) == q


def test_a_change_below_a_flag_inside_an_item_the_first_adds_joins_the_add() -> None:
    p: Json = {"segments": {'""': {"_op": "add", "segment": {"name": ""}}}}
    q: Json = {"segments": {'""': {"css": {"enabled": True}}}}
    added = {"_op": "add", "segment": {"name": ""}, "css": {"enabled": True}}
    assert composed_held(DS, p, q) == {"segments": {'""': added}}


@pytest.mark.parametrize("layer", _LAYERS)
@pytest.mark.parametrize("stored", [True, False])
def test_a_site_level_over_a_base_ntp_enabled_is_the_site_value(
    layer: Layer, *, stored: bool
) -> None:
    p: Json = {"ntp": {"enabled": True}}
    q: Json = {"ntp": {"enabled": False}}
    composed = composed_held(DS, p, q)
    assert composed == q
    scope = Scope(layer, "deviceSettings")
    s: Json = {"ntp": {"enabled": stored, "override": False}}
    assert _sequential(DS, scope, s, composed) == _sequential(DS, scope, s, q)


def _addressing(cidr: str) -> Json:
    return {"routedInterfaces": {"GE1": {"addressing": {"cidrIp": cidr}}}}


EDGE_DS = Scope("edge", "deviceSettings")


@pytest.mark.parametrize("stored_ip", ["10.0.0.1", "10.0.0.2", "10.0.0.3"])
def test_an_edge_local_change_below_a_flag_composes(stored_ip: str) -> None:
    p, q = _addressing("10.0.0.1"), _addressing("10.0.0.2")
    composed = composed_held(DS, p, q)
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
    assert composed_held(DS, p, q) == {"routedInterfaces": {"GE9": want}}


def test_the_same_value_below_a_flag_composes() -> None:
    p: Json = {"ntp": {"enabled": True}}
    assert composed_held(DS, p, p) == p


@pytest.mark.parametrize("position", [{}, {"_position": "first"}])
def test_an_item_keyed_in_another_case_composed_with_itself_is_itself(
    position: dict[str, Json],
) -> None:
    added: Json = {"macAddress": "A78", "lanIp": "10.0.0.7", **position}
    fixed: Json = {"ab81": {"_op": "delete"}, "A78": added}
    p: Json = {"lan": {"networks": {"922": {"fixedIp": fixed}}}}
    assert composed_held(DS, p, p) == p


def test_a_key_the_first_renames_away_is_refused() -> None:
    p = nest(RULES, {"Web": {"name": "Web2"}})
    q = nest(RULES, {"Web": {"_position": "first"}})
    with pytest.raises(DocumentError) as raised:
        _ = composed_held(QOS, p, q)
    assert raised.value.rule == "compose"
    assert raised.value.path == _rule_at("Web")
    assert raised.value.data == {"first": render(_rule_at("Web"), QOS, "wire")}


def test_a_pin_beside_other_keys_is_refused_as_the_reader_refuses_it() -> None:
    bad: Json = {"left": {"_pin": 1, "alpha": 2}}
    plain: Json = {"left": 2}
    for p, q in ((bad, plain), (plain, bad)):
        with pytest.raises(DocumentError) as caught:
            _ = composed_held(PAIR, p, q)
        assert (caught.value.rule, caught.value.path) == (
            "directive",
            Path((FieldStep("left"),)),
        )


@pytest.mark.parametrize("stored", [{}, {SYSLOG: None}, {SYSLOG: False}])
def test_levels_that_disagree_on_an_inheritable_field_compose_to_the_later_value(
    stored: Json,
) -> None:
    composed = composed_held(FIREWALL, {SYSLOG: True}, {SYSLOG: False})
    assert composed == {SYSLOG: False}
    ctx = Context(EDGE_FW, profile={SYSLOG: False})
    reading = read_document(FIREWALL, composed, stored, ctx=ctx)
    assert reading.value == {SYSLOG: False}


def test_a_changed_value_inside_an_inheritable_field_is_the_later_value() -> None:
    p: Json = {SERVICES: {"loggingEnabled": True}}
    q: Json = {SERVICES: {"loggingEnabled": False, "ssh": {"enabled": True}}}
    assert composed_held(FIREWALL, p, q) == q


_PROFILE_SERVICES: Json = {
    SERVICES: {"loggingEnabled": False, "ssh": {"enabled": True}}
}


def _edge_fw(doc: Json, s: Json) -> dict[str, Json]:
    found = target(FIREWALL, doc, s, ctx=Context(EDGE_FW, profile=_PROFILE_SERVICES))
    assert is_dict(found)
    return found


@pytest.mark.parametrize("s", [{}, {SERVICES: {"ssh": {"enabled": False}}}], ids=str)
def test_an_object_after_an_inherited_null_reads_over_the_default(s: Json) -> None:
    p: Json = {SERVICES: None}
    q: Json = {SERVICES: {"loggingEnabled": True}}
    composed = composed_held(FIREWALL, p, q)
    assert composed == {SERVICES: {"_exact": {"loggingEnabled": True}}}
    t = _edge_fw(composed, s)
    assert t[SERVICES] == {**SERVICES_DEFAULT, "loggingEnabled": True}
    assert diff(FIREWALL, _edge_fw(q, _edge_fw(p, s)), t, EDGE_FW) == ()


def test_an_empty_object_after_an_inherited_null_is_the_default() -> None:
    s: Json = {SERVICES: {"loggingEnabled": True, "ssh": {"enabled": False}}}
    composed = composed_held(FIREWALL, {SERVICES: None}, {SERVICES: {}})
    assert composed == {SERVICES: {"_exact": {}}}
    in_turn = _edge_fw({SERVICES: {}}, _edge_fw({SERVICES: None}, s))
    assert _edge_fw(composed, s)[SERVICES] == in_turn[SERVICES] == SERVICES_DEFAULT


@pytest.mark.parametrize("later", [True, {"_pin": True}], ids=str)
def test_a_value_after_an_inherited_null_is_the_value(later: Json) -> None:
    assert composed_held(FIREWALL, {SYSLOG: None}, {SYSLOG: later}) == {SYSLOG: later}


def test_a_firewall_key_after_another_is_inherited_composes_beside_it() -> None:
    later: Json = {ATP: True}
    assert composed_held(FIREWALL, {FEATURES: None}, later) == {
        FEATURES: None,
        ATP: True,
    }
    stated_later: Json = {FEATURES: {"idpsEnabled": True}}
    assert composed_held(FIREWALL, {FEATURES: None}, stated_later) == {
        FEATURES: {"_exact": {"idpsEnabled": True}}
    }


def test_a_firewall_key_inherited_after_a_change_leaves_the_others() -> None:
    p: Json = {ATP: True, FEATURES: {"idpsEnabled": True}}
    assert composed_held(FIREWALL, p, {ATP: None}) == {
        ATP: None,
        FEATURES: {"idpsEnabled": True},
    }


def test_a_rename_of_an_item_the_first_may_create_is_refused() -> None:
    p = nest(RULES, {"Voice": {**rule("Voice"), "_position": "first"}})
    q = nest(RULES, {"Voice": {"name": "Voice2"}})
    with pytest.raises(DocumentError) as raised:
        _ = composed_held(QOS, p, q)
    assert raised.value.rule == "compose"
    assert raised.value.path == _rule_at("Voice")


def test_a_rename_of_an_added_item_adds_the_new_name() -> None:
    s = qos(rule("Web"))
    p = nest(RULES, {"Voice": {"_op": "add", **rule("Voice")}})
    q = nest(RULES, {"Voice": {"name": "Voice2"}})
    composed = composed_held(QOS, p, q)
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
        _ = composed_held(QOS, p, q)
    assert raised.value.rule == "compose"
    assert raised.value.path == _rule_at("Voice")


def test_a_flag_turned_off_beside_a_change_is_refused() -> None:
    root = schema_of(DeviceSettingsData)
    p: Json = {"segments": {"": {"ecmp": {"loadSharing": {"hashParams": {}}}}}}
    q: Json = {"segments": {"": {"ecmp": {"override": False}}}}
    at = Path((FieldStep("segments"), ItemStep(""), FieldStep("ecmp")))
    with pytest.raises(DocumentError) as raised:
        _ = composed_held(root, p, q)
    assert (raised.value.rule, raised.value.path) == ("compose", at)


def _visibility(**fields: Json) -> Json:
    return {"lan": {"visibility": {"mode": "IP", **fields}}}


_VISIBILITY_LEVELS: list[Json] = [
    _visibility(override=False),
    {"lan": {"visibility": {"override": False}}},
    _visibility(),
    {"lan": {"visibility": {"mode": "MAC"}}},
    {"lan": {"visibility": {"mode": "MAC", "override": False}}},
    _visibility(override=True),
    {"lan": {"visibility": {"override": True}}},
]


@pytest.mark.parametrize(
    "profile",
    [ABSENT, _visibility(), {"lan": {"visibility": {"mode": "MAC"}}}],
    ids=["no profile", "profile IP", "profile MAC"],
)
@pytest.mark.parametrize(
    ("s", "local"),
    [
        (_visibility(override=True), True),
        (_visibility(override=False), False),
        ({"lan": {"visibility": {"mode": "MAC", "override": False}}}, False),
    ],
    ids=str,
)
def test_a_later_restatement_after_a_flag_turned_off_reads_as_the_levels_in_turn(
    profile: Value, s: Json, *, local: bool
) -> None:
    root = schema_of(DeviceSettingsData)
    ctx = Context(EDGE_DS, profile=profile)
    pairs = [(p, q) for p in _VISIBILITY_LEVELS[:2] for q in _VISIBILITY_LEVELS]
    if local:
        pairs += [(_visibility(), _VISIBILITY_LEVELS[0])]
    for p, q in pairs:
        try:
            want = target(root, q, target(root, p, s, ctx=ctx), ctx=ctx)
        except DocumentError:
            with pytest.raises(DocumentError):
                _ = target(root, composed_held(root, p, q, ctx=ctx), s, ctx=ctx)
            continue
        got = target(root, composed_held(root, p, q, ctx=ctx), s, ctx=ctx)
        assert diff(root, want, got, EDGE_DS) == (), (p, q)


def test_a_lan_visibility_level_stating_its_flag_off_beside_values_composes_with_itself() -> (  # noqa: E501 (a test's name)
    None
):
    root = schema_of(DeviceSettingsData)
    visibility: Json = {"mode": "MAC", "override": False}
    level: Json = {"lan": {"visibility": visibility}}
    assert composed_held(root, level, level) == {
        "lan": {"visibility": {"_exact": visibility}}
    }
    with pytest.raises(DocumentError):
        _ = composed_held(root, level, {"lan": {"visibility": {"override": True}}})


def test_an_item_of_several_kinds_keeps_the_first_s_fields() -> None:
    root = schema_of(DeviceSettingsData)
    dsl: Json = {"mode": "vdsl2", "properties": {"profile": "17a"}}
    p: Json = {"routedInterfaces": {"SFP1": {"dslSettings": dsl}}}
    q: Json = {"routedInterfaces": {"SFP1": {"multicast": {"pimHelloTimerSeconds": 9}}}}
    composed = composed_held(root, p, q)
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
        _ = composed_held(root, p, q)
    assert (raised.value.rule, raised.value.path) == ("compose", at)


@st.composite
def _start(draw: st.DrawFn) -> tuple[Object, Scope, Json, Value]:
    module = draw(st.sampled_from(LAW_MODULES))
    layer = draw(st.sampled_from(_LAYERS))
    root, scope = schema_of(MODULE_ROOTS[module]), Scope(layer, module)
    profile: Value = ABSENT
    if layer == "edge" and draw(st.booleans()):
        profile = draw(paired_profiles(root))
    s = strip_secrets(root, draw(documents(root, layer, profile=profile)))
    return root, scope, s, profile


def _written(
    draw: st.DrawFn, root: Object, scope: Scope, s: Json, ids: Iterator[int]
) -> tuple[Json, Json]:
    t = completed(
        root, strip_secrets(root, draw(reachable_edits(root, s, scope))), scope, s
    )
    built = _read(root, _expressed(root, scope, s, t), s, t, _numbered(scope, ids))
    doc = _expressed(root, scope, s, built)
    return doc, _read(root, doc, s, built, Context(scope))


def _read(root: Object, doc: Json, s: Json, t: Json, ctx: Context) -> Json:
    try:
        return target(root, doc, s, ctx=ctx)
    except DocumentError as error:
        if anchors_an_inheriting_copy(root, error, s, ctx):
            event("an edit anchored in an inheriting item it takes over, refused")
            return reject()
        if states_an_entry_a_take_over_resets(root, error, s, ctx, doc):
            event("an entry stated in a list an item take-over resets, refused")
            return reject()
        if error.rule != "names" and not expected_refusal(root, error, s, t, ctx.scope):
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
    return Context(scope, new_id=lambda _: f"00000000-0000-4000-9000-{next(ids):012d}")


type Case = tuple[Object, Scope, Json, tuple[Json, ...], Value]


type _Source = Callable[
    [st.DrawFn, Object, Scope, Json, Iterator[int]], tuple[Json, Json]
]

_SOURCES: tuple[_Source, ...] = (_written, _patched)


@st.composite
def successive(draw: st.DrawFn, count: int) -> Case:
    root, scope, s, profile = draw(_start())
    source = draw(st.sampled_from(_SOURCES))
    docs: list[Json] = []
    here, ids = s, itertools.count()
    for _ in range(count):
        doc, here = source(draw, root, scope, here, ids)
        docs.append(doc)
    rng = draw(st.randoms(use_true_random=False))
    for at in reversed(range(count - 1)):
        docs[at] = _null_before(root, scope, docs[at], docs[at + 1], rng)
    return root, scope, s, tuple(docs), profile


def _inheritable_objects(
    place: Place, scope: Scope, doc: Json, at: tuple[str, ...]
) -> Iterator[tuple[str, ...]]:
    obj = place.node
    if not isinstance(obj, Object) or not is_dict(doc):
        return
    for key, value in doc.items():
        named = obj.by_key(key)
        if (
            named is None
            or not isinstance(named.node, Object)
            or not is_dict(value)
            or any(k.startswith("_") for k in value)
        ):
            continue
        if layers.inherits_here(named, scope):
            yield (*at, key)
        yield from _inheritable_objects(
            field_place(place, named), scope, value, (*at, key)
        )


def _set_null(doc: Json, at: tuple[str, ...]) -> Json | None:
    if not is_dict(doc) or any(k.startswith("_") for k in doc):
        return None
    if len(at) == 1:
        return {**doc, at[0]: None}
    below = _set_null(doc.get(at[0], {}), at[1:])
    return None if below is None else {**doc, at[0]: below}


def _null_before(root: Object, scope: Scope, p: Json, q: Json, rng: Chooser) -> Json:
    found = list(_inheritable_objects(root_place(root), scope, q, ()))
    if not found or not chance(rng, 0.25):
        return p
    nulled = _set_null(p, rng.choice(found))
    if nulled is None:
        return p
    event("null before an object")
    return nulled


@st.composite
def side_by_side(draw: st.DrawFn) -> Case:
    root, scope, s, profile = draw(_start())
    source = draw(st.sampled_from(_SOURCES))
    ids = itertools.count()
    first, _ = source(draw, root, scope, s, ids)
    second, _ = source(draw, root, scope, s, ids)
    return root, scope, s, (first, second), profile


def _composed(root: Object, p: Json, q: Json, ctx: Context, s: Json) -> Json | None:
    try:
        found = compose_held(root, (p, q), ctx=ctx, stored=s).document
    except DocumentError as error:
        event(f"compose refused: {error.rule}")
        return None
    event("compose answered")
    return found


_PORT: dict[str, Json] = {"match": {}, "action": {"type": "port_forwarding"}}


def _rule_names(doc: Json) -> list[Json]:
    rules = cast("list[dict[str, Json]]", cast("dict[str, Json]", doc)["inbound"])
    return [rule["name"] for rule in rules]


def test_two_added_rules_with_no_position_are_placed_in_document_order() -> None:
    root, scope = schema_of(FirewallData), Scope("edge", "firewall")
    stored: Json = {"inbound": [{"name": "Web", **_PORT}]}
    p: Json = {"inbound": {"Zed": _PORT}}
    q: Json = {"inbound": {"Amy": _PORT}}
    for first, second, names in (
        (p, q, ["Web", "Zed", "Amy"]),
        (q, p, ["Web", "Amy", "Zed"]),
    ):
        composed = target(
            root, composed_held(root, first, second), stored, ctx=Context(scope)
        )
        in_turn = _sequential(root, scope, stored, first, second)
        assert _rule_names(composed) == names
        assert _rule_names(in_turn) == names


def test_a_replaced_stored_rule_and_an_added_rule_follow_document_order() -> None:
    root, scope = schema_of(FirewallData), Scope("edge", "firewall")
    stored: Json = {"inbound": [{"name": "", **_PORT}]}
    p: Json = {
        "firewall_enabled": True,
        "inbound": {"__fresh_0": {"_op": "delete"}, "__fresh_1": _PORT},
    }
    q: Json = {"inbound": {"a": {"name": "a", **_PORT, "match": {"dip": "a"}}}}
    for first, second in ((p, q), (q, p)):
        composed = target(
            root, composed_held(root, first, second), stored, ctx=Context(scope)
        )
        in_turn = _sequential(root, scope, stored, first, second)
        edits = diff(root, blank_new_ids(root, stored, composed), in_turn, scope)
        assert edits == ()


def _segment(segment_id: int, **more: Json) -> dict[str, Json]:
    return {"segment": {"segmentId": segment_id, "name": ""}, **more}


def test_a_list_value_item_with_another_segment_id_is_a_new_item() -> None:
    root = schema_of(DeviceSettingsData)
    scope = Scope("edge", "deviceSettings")
    s: Json = {"segments": []}
    p: Json = {"segments": {'""': _segment(0, nat={})}}
    q: Json = {"segments": [_segment(1)]}
    composed = composed_held(root, p, q)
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
        _ = composed_held(root, p, q)
    assert raised.value.rule == "compose"


_WEB_ID = "11111111-1111-4111-8111-111111111111"
_MAIL_ID = "22222222-2222-4222-8222-222222222222"


def _stored_with_ids() -> Json:
    return qos(
        rule("Web", ruleLogicalId=_WEB_ID, extra_0="kept"),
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
        _ = composed_held(QOS, p, q)
    assert (raised.value.rule, raised.value.path) == ("compose", _rule_at("Web"))


def test_a_case_only_rename_after_a_list_value_is_refused() -> None:
    rule_a: Json = {"name": "a", "match": {}, "action": {"type": "port_forwarding"}}
    p: Json = {"inbound_v6": [rule_a]}
    q: Json = {"inboundV6": {"a": {"name": "A"}}}
    with pytest.raises(DocumentError) as raised:
        _ = composed_held(FIREWALL, p, q)
    at = Path((FieldStep("inboundV6"), ItemStep("a")))
    assert (raised.value.rule, raised.value.path) == ("compose", at)


def test_a_rename_after_a_list_value_that_states_the_rule_id_keeps_the_rule() -> None:
    s = _stored_with_ids()
    p = nest(RULES, [rule("Web", ruleLogicalId=_WEB_ID), rule("Mail")])
    q = nest(RULES, {"Web": {"name": "Web2"}})
    composed = composed_held(QOS, p, q)
    want = _rules_read(s, p, q)
    found = _rules_read(s, composed)
    assert found == want
    assert [(r["name"], r["ruleLogicalId"]) for r in found] == [
        ("Web2", _WEB_ID),
        ("Mail", _MAIL_ID),
    ]
    assert found[0]["extra_0"] == "kept"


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
            _ = composed_held(QOS, p, q)
        assert raised.value.rule == "compose"
        return
    want = _rules_read(s, p, q)
    assert _rules_read(s, composed_held(QOS, p, q)) == want
    assert want[0] == {**rule(name, ruleLogicalId=_WEB_ID), "extra_0": "kept"}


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
    found = _sequential(QOS, PROFILE_QOS, s, composed_held(QOS, p, q))
    assert diff(QOS, want, found, PROFILE_QOS) == ()


def test_moves_onto_a_list_value_place_an_item_after_the_anchor_it_moves() -> None:
    s = qos(rule("Mail"))
    p = nest(RULES, [rule("A"), rule("Web"), rule("B"), rule("Mail")])
    q = nest(
        RULES, {"Mail": {"_position": {"after": "Web"}}, "Web": {"_position": "first"}}
    )
    composed = composed_held(QOS, p, q)
    assert composed == nest(RULES, [rule("Web"), rule("Mail"), rule("A"), rule("B")])
    want = _sequential(QOS, PROFILE_QOS, s, p, q)
    assert (
        diff(QOS, want, _sequential(QOS, PROFILE_QOS, s, composed), PROFILE_QOS) == ()
    )


def test_moving_a_stored_item_the_first_places_another_by_is_refused() -> None:
    p = nest(RULES, {"Mail": {"_position": {"after": "Web"}}})
    q = nest(RULES, {"Web": {"_position": "first"}})
    with pytest.raises(DocumentError) as raised:
        _ = composed_held(QOS, p, q)
    assert (raised.value.rule, raised.value.path) == ("compose", _rule_at("Web"))


def _under_web(*wires: str) -> Path:
    return Path((*_rule_at("Web").steps, *(FieldStep(w) for w in wires)))


@pytest.mark.parametrize(
    ("earlier", "later", "at"),
    [
        (
            {"network_service": "direct"},
            {"action": {"edge2CloudRouteAction": {"routePolicy": "gateway"}}},
            ("action", "edge2CloudRouteAction", "routePolicy"),
        ),
        (
            {"conditional_backhaul": True},
            {"action": {"allowConditionalBh": False}},
            ("action", "allowConditionalBh"),
        ),
        (
            {"priority": "high"},
            {"action": {"QoS": {"txScheduler": {"priority": "low"}}}},
            ("action", "QoS", "txScheduler", "priority"),
        ),
        (
            {"service_class": "bulk"},
            {"action": {"QoS": {"type": "realtime"}}},
            ("action", "QoS", "type"),
        ),
        (
            {"match": {"destination": "internet"}},
            {"action": {"routeType": "edge2Any"}},
            ("action", "routeType"),
        ),
        ({"network_service": "direct"}, {"action": None}, ("action",)),
    ],
)
def test_a_later_raw_field_of_an_earlier_choice_row_is_a_composition_refusal(
    earlier: dict[str, Json], later: dict[str, Json], at: tuple[str, ...]
) -> None:
    p, q = nest(RULES, {"Web": earlier}), nest(RULES, {"Web": later})
    with pytest.raises(DocumentError) as raised:
        _ = composed_held(QOS, p, q)
    assert (raised.value.rule, raised.value.path) == ("compose", _under_web(*at))
    choice = "destination" if "match" in earlier else next(iter(earlier))
    assert raised.value.data["choice"] == choice


def test_a_fill_of_an_earlier_choice_is_not_a_row_field() -> None:
    p = nest(RULES, {"Web": {"network_service": "multipath"}})
    tag: Json = {"action": {"edge2CloudRouteAction": {"linkOuterDscpTag": "CS3"}}}
    q = nest(RULES, {"Web": tag})
    assert composed_held(QOS, p, q) == nest(
        RULES, {"Web": {"network_service": "multipath", **tag}}
    )


def test_a_later_choice_clears_the_earlier_fields_of_its_row() -> None:
    route: Json = {"edge2CloudRouteAction": {"routePolicy": "gateway"}}
    p = nest(RULES, {"Web": {"action": route}})
    q = nest(RULES, {"Web": {"network_service": "direct"}})
    assert composed_held(QOS, p, q) == q


def test_a_choice_then_a_raw_row_field_then_a_choice_again_is_refused_both_ways() -> (
    None
):
    p = nest(RULES, {"Web": {"network_service": "direct"}})
    route: Json = {"edge2CloudRouteAction": {"routePolicy": "backhaul"}}
    q = nest(RULES, {"Web": {"conditional_backhaul": False, "action": route}})
    r = nest(RULES, {"Web": {"conditional_backhaul": False}})
    at = _under_web("action", "edge2CloudRouteAction", "routePolicy")
    for composing in (
        lambda: composed_held(QOS, composed_held(QOS, p, q), r),
        lambda: composed_held(QOS, p, composed_held(QOS, q, r)),
    ):
        with pytest.raises(DocumentError) as raised:
            _ = composing()
        assert (raised.value.rule, raised.value.path) == ("compose", at)


def test_conditional_backhaul_then_a_field_then_hubs_refuses_on_the_field() -> None:
    p = nest(
        RULES, {"Web": {"network_service": "direct", "conditional_backhaul": False}}
    )
    route: Json = {"edge2CloudRouteAction": {"routePolicy": "direct"}}
    q = nest(RULES, {"Web": {"action": route}})
    r = nest(RULES, {"Web": {"network_service": {"backhaul": {"hubs": ["h1"]}}}})
    with pytest.raises(DocumentError) as raised:
        _ = composed_held(QOS, composed_held(QOS, p, q), r)
    at = _under_web("action", "edge2CloudRouteAction", "routePolicy")
    assert (raised.value.rule, raised.value.path) == ("compose", at)
    assert composed_held(QOS, p, composed_held(QOS, q, r)) == composed_held(QOS, p, r)


type Pair = tuple[Object, Context, Json, tuple[Json, ...]]


@st.composite
def _choice_pairs(draw: st.DrawFn, count: int) -> Case:
    profile: Value = ABSENT
    if draw(st.booleans()):
        profile = draw(paired_profiles(QOS))
    scope, s, docs = draw(choice_documents(count, profile=profile))
    return QOS, scope, s, docs, profile if scope.layer == "edge" else ABSENT


def _mixes_a_group(obj: Object, doc: Json) -> bool:
    if not is_dict(doc):
        return False
    for group in obj.groups:
        wires = {obj.field(attr).wire for attr in group.members}
        held = [
            value
            for key, value in doc.items()
            if (named := obj.by_key(key)) is not None and named.wire in wires
        ]
        if any(v is None for v in held) and any(v is not None for v in held):
            return True
    for key, value in doc.items():
        named = obj.by_key(key)
        inner = [] if named is None else node_objects(named.node)
        if len(inner) == 1 and _mixes_a_group(inner[0], value):
            return True
    return False


@st.composite
def _profiled(
    draw: st.DrawFn, cases: st.SearchStrategy[Case], names: Names | None = None
) -> Pair:
    root, scope, s, docs, profile = draw(cases)
    if scope.layer == "edge" and any(_mixes_a_group(root, d) for d in docs):
        event("a group stated half null (a pinned defect)")
        reject()
    if not isinstance(profile, Absent):
        event("edge with a profile")
    return root, Context(scope, profile=profile, names=names), s, docs


def pairs() -> st.SearchStrategy[Pair]:
    return st.one_of(
        _profiled(successive(2)),
        _profiled(side_by_side()),
        _profiled(_choice_pairs(2), NSD_NAMES),
    )


def triples() -> st.SearchStrategy[Pair]:
    return st.one_of(_profiled(successive(3)), _profiled(_choice_pairs(3)))


def _reading(root: Object, ctx: Context, doc: Json, s: Json) -> Reading | None:
    try:
        return read_document(root, doc, s, ctx=ctx)
    except DocumentError as error:
        event(f"read refused: {error.rule}")
        return None


def _idempotent(reading: Reading) -> bool:
    return not any(note.rule == "not_idempotent" for note in reading.notes)


def _alike(root: Object, ctx: Context, s: Json, one: Json, other: Json) -> None:
    first, second = _reading(root, ctx, one, s), _reading(root, ctx, other, s)
    judged()
    assert (first is None) == (second is None)
    if first is None or second is None:
        return
    a, b = blank_new_ids(root, s, first.value), blank_new_ids(root, s, second.value)
    assert diff(root, a, b, ctx.scope) == ()
    assert lasting_ids(root, s, a) == lasting_ids(root, s, b)


_OFF_BESIDE: Json = {"lan": {"visibility": {"mode": "MAC", "override": False}}}
_OFF_BESIDE_STORED: list[tuple[Layer, Json]] = [
    ("edge", {"lan": {"visibility": {"mode": "IP", "override": True}}}),
    ("profile", {"lan": {"visibility": {"mode": "IP"}}}),
]
_OFF_BESIDE_LATER: list[tuple[Json, Json]] = [
    ({"lan": {"visibility": {"override": False}}}, _visibility(override=True)),
    ({"lan": {"visibility": {"override": False}}}, {"lan": {"visibility": None}}),
    ({"lan": {"visibility": {"mode": "IP"}}}, {"lan": {"visibility": None}}),
]


_GLOBAL_LOGICAL_ID = "00000000-0000-4000-8000-000000000001"


def _complete_take_over(stated: str) -> Pair:
    return (
        FIREWALL,
        Context(EDGE_FW),
        {
            "inbound": [],
            "inboundV6": [],
            "segments": [
                {
                    "segment": {
                        "segmentId": 0,
                        "name": "Global Segment",
                        "type": "REGULAR",
                        "segmentLogicalId": _GLOBAL_LOGICAL_ID,
                    },
                    "firewall_logging_enabled": None,
                    "outbound": [],
                }
            ],
        },
        (
            {
                "_form": "complete",
                "segments": [
                    {
                        "segment": {
                            "name": "Global Segment",
                            "segment_logical_id": _GLOBAL_LOGICAL_ID,
                        }
                    }
                ],
                stated: True,
            },
            {"segments": {'"Global Segment"': {"segment": {"type": "CDE"}}}},
            {"segments": {'"Global Segment"': {"segment": {"type": "REGULAR"}}}},
        ),
    )


_COMPLETE_TAKE_OVER = _complete_take_over("atp_enabled")


def _off_beside_pinned[F: Callable[..., None]](test: F) -> F:
    root = schema_of(DeviceSettingsData)
    for layer, s in _OFF_BESIDE_STORED:
        ctx = Context(Scope(layer, "deviceSettings"))
        for q, r in _OFF_BESIDE_LATER:
            test = example(case=(root, ctx, s, (_OFF_BESIDE, q, r)))(test)
    return test


@_off_beside_pinned
@example(case=_COMPLETE_TAKE_OVER)
@example(case=_complete_take_over("stateful_firewall_enabled"))
@example(
    case=(
        QOS,
        Context(EDGE_QOS),
        {},
        (
            {"_form": "complete"},
            {"qoe": None},
            {"qoe": {"voice": {"latency": {"yellow": 0, "red": 0}}}},
        ),
    )
)
@PROPERTY_SETTINGS
@given(triples())
def test_c8a_both_bracketings_read_alike_and_refuse_alike(case: Pair) -> None:
    root, ctx, s, (p, q, r) = case
    left = _bracketed(
        lambda: composed_held(
            root, composed_held(root, p, q, ctx=ctx, stored=s), r, ctx=ctx, stored=s
        )
    )
    right = _bracketed(
        lambda: composed_held(
            root, p, composed_held(root, q, r, ctx=ctx, stored=s), ctx=ctx, stored=s
        )
    )
    if isinstance(left, DocumentError) and isinstance(right, DocumentError):
        rules = sorted({left.rule, right.rule})
        _bracketings(ctx.scope, f"both refused: {' and '.join(rules)}")
        return
    if isinstance(left, DocumentError) or isinstance(right, DocumentError):
        refused = left if isinstance(left, DocumentError) else right
        judged()
        assert isinstance(refused, DocumentError)
        assert refused.rule == "compose", refused
        _bracketings(ctx.scope, "one refused: compose")
        return
    _bracketings(ctx.scope, "both answered")
    _alike(root, ctx, s, left, right)


def _bracketings(scope: Scope, outcome: str) -> None:
    event(f"bracketings: {outcome}")
    sequence_agreement.bracketing(scope, outcome)


def _bracketed(composing: Callable[[], Json]) -> Json | DocumentError:
    try:
        return composing()
    except DocumentError as error:
        return error


@PROPERTY_SETTINGS
@given(pairs())
def test_c8a_the_empty_document_is_the_identity(case: Pair) -> None:
    root, ctx, s, (p, _) = case
    _alike(root, ctx, s, composed_held(root, p, {}, ctx=ctx, stored=s), p)
    _alike(root, ctx, s, composed_held(root, {}, p, ctx=ctx, stored=s), p)


@PROPERTY_SETTINGS
@given(pairs())
def test_c8a_a_document_composed_with_itself_reads_as_itself(case: Pair) -> None:
    root, ctx, s, (p, _) = case
    reading = _reading(root, ctx, p, s)
    if reading is None or not _idempotent(reading):
        return
    composed = _composed(root, p, p, ctx, s)
    assert composed is not None
    _alike(root, ctx, s, composed, p)


def _repeats(root: Object, ctx: Context, doc: Json, s: Json) -> bool:
    once = _reading(root, ctx, doc, s)
    twice = None if once is None else _reading(root, ctx, doc, once.value)
    return (
        once is not None
        and twice is not None
        and _idempotent(twice)
        and diff(root, once.value, twice.value, ctx.scope) == ()
    )


def _levels_target(case: Pair) -> Json | None:
    root, ctx, s, levels = case
    try:
        edits = read_edits(root, s, Levels(levels), ctx, None)
    except DocumentError as error:
        event(f"levels refused: {error.rule}")
        return None
    event("levels answered")
    return apply(root, edits, s, ctx.scope)


@PROPERTY_SETTINGS
@given(pairs())
def test_c8b_the_later_level_holds(case: Pair) -> None:
    root, ctx, s, (p, q) = case
    t = _levels_target(case)
    if t is None:
        return
    earlier = _reading(root, ctx, p, s)
    starts = (s,) if earlier is None else (s, earlier.value)
    if not all(_repeats(root, ctx, q, start) for start in starts):
        event("the later level is not idempotent")
        return
    judged()
    assert c8b_changes(root, ctx, q, t) == ()


def c8b_changes(root: Object, ctx: Context, q: Json, t: Json) -> tuple[Edit, ...]:
    reading = _reading(root, ctx, q, t)
    assert reading is not None
    return diff(root, t, reading.value, ctx.scope)


@PROPERTY_SETTINGS
@given(pairs())
def test_c8c_the_earlier_level_holds_outside_the_later(case: Pair) -> None:
    root, ctx, s, (p, q) = case
    t = _levels_target(case)
    if t is None:
        return
    reading = _reading(root, ctx, p, t)
    if reading is None:
        event("the earlier level refused on the composition")
        return
    if not _idempotent(reading):
        event("the earlier level is not idempotent")
        return
    if _complete(q):
        event("the later level is complete, so it owns every place")
    earlier = _reading(root, ctx, p, s)
    between = None if earlier is None else earlier.value
    judged()
    outside = c8c_outside(root, ctx.scope, (p, q), (t, reading.value), between)
    assert outside == []


_GLOBAL = '"Global Segment"'
_ADDED_RULE: Json = {
    "segments": {
        _GLOBAL: {
            "_op": "replace",
            "cos_mapping": {},
            "rules": {
                "__fresh_1": {
                    "match": {"sAddressGroup": "00000000-0000-0000-0000-000000000000"},
                    "action": {
                        "routePolicy": "",
                        "edge2EdgeRouteAction": {},
                        "edge2DataCenterRouteAction": {},
                        "edge2CloudRouteAction": {},
                        "QoS": {},
                    },
                }
            },
        }
    }
}


@pytest.mark.parametrize(
    "route", ["edge2DataCenterRouteAction", "edge2CloudRouteAction"]
)
def test_c8c_a_later_empty_backhaul_list_is_the_later_s(route: str) -> None:
    s: Json = {
        "segments": [
            {
                "segment": {
                    "segmentId": 0,
                    "name": "Global Segment",
                    "type": "REGULAR",
                },
                "rules": [],
            }
        ]
    }
    backhaul: Json = {"routeCfg": {"backhaulEdges": []}}
    q: Json = {
        "segments": {_GLOBAL: {"rules": {"__fresh_1": {"action": {route: backhaul}}}}}
    }
    ctx = Context(EDGE_QOS)
    t = target(QOS, composed_held(QOS, _ADDED_RULE, q), s, ctx=ctx)
    assert t == target(QOS, q, target(QOS, _ADDED_RULE, s, ctx=ctx), ctx=ctx)
    again = read_document(QOS, _ADDED_RULE, t, ctx=ctx).value
    assert c8c_outside(QOS, EDGE_QOS, (_ADDED_RULE, q), (t, again)) == []


def test_c8c_the_masks_a_later_family_takes_are_the_later_s() -> None:
    s = qos(rule("Web"))
    p = nest(RULES, {"Web": {"match": {"ipVersion": "IPv4"}}})
    q = nest(RULES, {"Web": {"match": {"ipVersion": "IPv6"}}})
    t = _read_in(PROFILE_QOS, composed_held(QOS, p, q), s)
    between = _read_in(PROFILE_QOS, p, s)
    assert t == _read_in(PROFILE_QOS, q, between)
    again = _read_in(PROFILE_QOS, p, t)
    assert c8c_outside(QOS, PROFILE_QOS, (p, q), (t, again), between) == []


_FW_PROFILE: Json = {
    "firewall_enabled": False,
    "syslog_forwarding": False,
    "firewall_logging_enabled": False,
    "atp_enabled": False,
    "stateful_firewall_enabled": False,
    "securityFeatures": {},
    "etm": {"etmSecurityProfileName": "1"},
    "services": {},
    "networkProtectionSettings": {},
    "networkProtectionSettingsV6": {},
    "statefulFirewallSettings": {},
    "statefulFirewallSettingsV6": {},
}
_CDE_LOGICAL_ID = "00000000-0000-4000-8000-0000000000a1"
_CDE_SEGMENTS: Json = [
    {
        "segment": {
            "name": "Global Segment",
            "type_": "CDE",
            "segment_logical_id": _CDE_LOGICAL_ID,
        }
    }
]
_FW_STORED: Json = {
    "inbound": [],
    "inboundV6": [],
    "segments": [
        {
            "segment": {
                "segmentId": 0,
                "name": "Global Segment",
                "type": "REGULAR",
                "segmentLogicalId": _CDE_LOGICAL_ID,
            },
            "firewall_logging_enabled": None,
            "outbound": [],
        }
    ],
}
_AFTER_COMPLETE: list[Json] = [
    {"firewall_enabled": True, "stateful_firewall_settings": {}},
    {"etm": {"etm_security_profile": "1"}},
    {"services": {"ssh": {"enabled": True}}},
]


def _after_complete_pinned[F: Callable[..., None]](test: F) -> F:
    ctx = Context(EDGE_FW, profile=_FW_PROFILE)
    p: Json = {"_form": "complete", "segments": _CDE_SEGMENTS}
    for later in _AFTER_COMPLETE:
        q: Json = {"segments": _CDE_SEGMENTS, **cast("dict[str, Json]", later)}
        test = example(case=(FIREWALL, ctx, _FW_STORED, (p, q)))(test)
    return test


@_after_complete_pinned
@PROPERTY_SETTINGS
@given(pairs())
def test_c8d_nothing_else_changes(case: Pair) -> None:
    root, ctx, s, (p, q) = case
    t = _levels_target(case)
    if t is None:
        return
    earlier = _reading(root, ctx, p, s)
    between = None if earlier is None else earlier.value
    if _complete(q):
        event("the later level is complete, so it owns every place")
    judged()
    held = stated(root, p, s, ctx.scope) | stated(root, q, s, ctx.scope)
    outside = c8d_outside(root, ctx.scope, (p, q), (s, between, t))
    built = [e for e in outside if fills_its_layer_defaults(root, held, e, ctx.scope)]
    if built:
        event("a built object given its fixed ref and the defaults its layer fills")
    left = [e for e in outside if e not in built]
    before = Locator(root, s, ctx.scope)
    after = Locator(root, t, ctx.scope)
    remaining = [
        e for e in left if not follows_section_transition(held, e, before, after, ctx)
    ]
    if len(remaining) < len(left):
        event("a declared transition between edge settings and the profile")
    left = remaining
    remaining = [
        e
        for e in left
        if not follows_item_take_over(e, before, after, ctx, said=held, held=held)
    ]
    if len(remaining) < len(left):
        event("an inheriting item taken over from its Default")
    left = remaining
    assert left == []


@pytest.mark.xfail(
    strict=False,
    reason=(
        "open: a composed document, which no plan reads, can read unlike its "
        "levels in turn or answer where they refuse"
    ),
)
@KNOWN_FAILURE_SETTINGS
@given(pairs())
def test_c8f_a_composition_reads_as_its_levels_in_turn(case: Pair) -> None:
    root, ctx, s, (p, q) = case
    composed = _composed(root, p, q, ctx, s)
    if composed is None:
        return
    reading, in_turn = _reading(root, ctx, composed, s), _turn(root, ctx, s, p, q)
    judged()
    assert (reading is None) == (in_turn is None)
    if reading is None or in_turn is None:
        return
    found = blank_new_ids(root, s, reading.value)
    assert diff(root, found, blank_new_ids(root, s, in_turn), ctx.scope) == ()


@pytest.mark.skipif(
    "HYPOTHESIS_MAX_EXAMPLES" not in os.environ, reason="the deep run only"
)
@PROPERTY_SETTINGS
@given(pairs())
def test_sequence_agreement_report(case: Pair) -> None:
    root, ctx, s, (p, q) = case
    sequence_agreement.record(root, ctx, s, p, q)


def c8c_outside(
    root: Object,
    scope: Scope,
    docs: tuple[Json, Json],
    reads: tuple[Json, Json],
    between: Json | None = None,
) -> list[Edit]:
    (p, q), (t, again) = docs, reads
    if _complete(q):
        return []
    later = stated(root, q, t, scope)
    earlier = stated(root, p, t, scope)
    taken = replaced_rows(earlier, later)
    if _complete(p):
        taken |= rows_a_raw_edit_takes(earlier, later)
    held = later | StatedPlaces(places=taken)
    in_turn = None if between is None else stated(root, q, between, scope)
    if in_turn is not None:
        held |= StatedPlaces(consequences=in_turn.consequences)
    return [
        e
        for e in held.unheld(diff(root, t, again, scope))
        if not _above(e, later.places | later.items | later.merged | later.list_values)
        and not _readds_a_removed_item(e, later)
        and not (in_turn is not None and _readds_a_removed_item(e, in_turn))
    ]


def _readds_a_removed_item(edit: Edit, later: StatedPlaces) -> bool:
    place = later.keyed.get(edit.path) if isinstance(edit, Add) else None
    if place is None or not isinstance(edit, Add):
        return False
    key = key_of(place, edit.item, later.scope)
    return key is not None and any(
        edit.path.child(ItemStep(k)) in later.removed for k in (key, str(key))
    )


def _above(edit: Edit, places: frozenset[Path]) -> bool:
    size = len(edit.path.steps)
    return not isinstance(edit, Add) and any(
        place.steps[:size] == edit.path.steps for place in places
    )


def rows_a_raw_edit_takes(
    earlier: StatedPlaces, later: StatedPlaces
) -> frozenset[Path]:
    taken: set[Path] = set()
    for was in earlier.chosen:
        reach = choices.reach(was.place, later.scope, was.fields, was.held)
        rows = frozenset(reach.places | reach.fills.keys() | reach.emptied)
        if any(_near(place, rows) for place in later.places):
            taken |= rows
    return frozenset(taken)


def replaced_rows(earlier: StatedPlaces, later: StatedPlaces) -> frozenset[Path]:
    before = {c.place.path: c for c in earlier.chosen}
    return frozenset(
        path
        for now in later.chosen
        if (was := before.get(now.place.path)) is not None
        for path in choices.replaced(
            now.place, later.scope, was.fields, now.fields, now.held
        )
    )


def c8d_outside(
    root: Object,
    scope: Scope,
    docs: tuple[Json, Json],
    reads: tuple[Json, Json | None, Json],
) -> list[Edit]:
    (p, q), (s, between, t) = docs, reads
    if _complete(q):
        return []
    earlier = stated(root, p, s, scope)
    places = earlier | stated(root, q, s, scope)
    if between is not None:
        places |= renamed_back(stated(root, q, between, scope), earlier)
    owned = frozenset[Path]()
    if _complete(p) and between is not None:
        owned = frozenset(e.path for e in diff(root, s, between, scope))
        for new, old in stated(root, q, between, scope).renames:
            owned |= _moved(owned, old, new)
    return [
        e for e in places.unheld(diff(root, s, t, scope)) if not _near(e.path, owned)
    ]


def _complete(document: Json) -> bool:
    return is_dict(document) and document.get("_form") == "complete"


def _near(path: Path, owned: frozenset[Path]) -> bool:
    return any(
        path.steps[: len(o.steps)] == o.steps
        or o.steps[: len(path.steps)] == path.steps
        for o in owned
    )


def _moved(paths: frozenset[Path], new: Path, old: Path) -> frozenset[Path]:
    size = len(new.steps)
    return frozenset(
        Path((*old.steps, *path.steps[size:]))
        for path in paths
        if path.steps[:size] == new.steps
    )


def renamed_back(later: StatedPlaces, earlier: StatedPlaces) -> StatedPlaces:
    found = StatedPlaces()
    moves = [*earlier.renames, *((gone, gone) for gone in earlier.removed)]
    for new, old in moves:
        found |= StatedPlaces(
            places=_moved(later.places, new, old),
            items=_moved(later.items, new, old),
            lists=_moved(later.lists, new, old),
            orders={
                path: later.orders[stored]
                for stored in later.orders
                for path in _moved(frozenset({stored}), new, old)
            },
            positioned=_moved(later.positioned, new, old),
            created=_moved(later.created, new, old),
            consequences=_moved(later.consequences, new, old),
            removed=_moved(later.removed, new, old),
            fills={
                path: later.fills[stored]
                for stored in later.fills
                for path in _moved(frozenset({stored}), new, old)
            },
            emptied=_moved(later.emptied, new, old),
            false_flags=_moved(later.false_flags, new, old),
        )
    return found


def _probe() -> tuple[Json, Json, Json]:
    s = qos(rule("Web"), rule("Mail"))
    p = nest(RULES, {"New": body()})
    q = nest(RULES, {"Web": {"match": {"dscp": 5}}})
    return s, p, q


def _read_in(scope: Scope, doc: Json, s: Json) -> Json:
    return target(QOS, doc, s, ctx=Context(scope))


def test_c8c_finds_a_composer_that_drops_the_earlier_levels_added_rule() -> None:
    s, p, q = _probe()
    for composed, dropped in ((composed_held(QOS, p, q), False), (q, True)):
        t = _read_in(PROFILE_QOS, composed, s)
        again = _read_in(PROFILE_QOS, p, t)
        found = c8c_outside(QOS, PROFILE_QOS, (p, q), (t, again))
        assert bool(found) is dropped, found


def test_c8c_an_item_the_later_level_deletes_may_come_back_from_the_earlier() -> None:
    def area(n: int) -> Json:
        return {"id": n, "name": f"Area {n}"}

    def areas(value: Json) -> Json:
        return {"segments": {'"Global Segment"': {"ospf": {"areas": value}}}}

    entry: Json = {"segmentId": 0, "name": "Global Segment"}
    ospf: Json = {"enabled": True, "areas": [area(30)]}
    s: Json = {"segments": [{"segment": entry, "ospf": ospf}]}
    p, q = areas([area(39), area(30)]), areas({"39": {"_op": "delete"}})
    ds, scope = schema_of(DeviceSettingsData), Scope("profile", "deviceSettings")
    t = target(ds, composed_held(ds, p, q), s, ctx=Context(scope))
    again = target(ds, p, t, ctx=Context(scope))
    assert diff(ds, t, again, scope) != ()
    assert c8c_outside(ds, scope, (p, q), (t, again)) == []


def test_c8b_finds_a_composer_that_lets_the_earlier_level_win() -> None:
    s = qos(rule("Web"))
    p = nest(RULES, {"Web": {"match": {"dscp": 5}}})
    q = nest(RULES, {"Web": {"match": {"dscp": 7}}})
    for composed, lost in ((composed_held(QOS, p, q), False), (p, True)):
        t = _read_in(PROFILE_QOS, composed, s)
        found = c8b_changes(QOS, Context(PROFILE_QOS), q, t)
        assert bool(found) is lost, found


def test_c8d_holds_an_earlier_choice_that_is_refused_alone() -> None:
    s = qos(rule("Web"))
    p = nest(RULES, {"Web": {"conditional_backhaul": False}})
    q = nest(RULES, {"Web": {"network_service": "direct"}})
    t = _read_in(PROFILE_QOS, composed_held(QOS, p, q), s)
    assert c8d_outside(QOS, PROFILE_QOS, (p, q), (s, None, t)) == []


def test_c8d_holds_what_a_complete_level_resets_in_an_item_a_later_level_renames() -> (
    None
):
    port: Json = {"type": "port_forwarding"}
    s: Json = {
        "inbound": [
            {"name": "a", "match": {"dip": ""}, "action": port, "ruleLogicalId": "1"}
        ]
    }
    p: Json = {
        "_form": "complete",
        "inbound": [{"name": "a", "match": {}, "action": {"type_": "port_forwarding"}}],
    }
    q: Json = {"inbound": {"a": {"name": "a1"}}}
    ctx = Context(EDGE_FW)
    invented: Json = {"inbound": {"a1": {"match": {"dscp": 7}}}}
    between = target(FIREWALL, p, s, ctx=ctx)
    composed = compose_held(FIREWALL, (p, q), ctx=ctx, stored=s).document
    for level, extra in ((composed, False), (invented, True)):
        t = target(FIREWALL, level, target(FIREWALL, composed, s, ctx=ctx), ctx=ctx)
        found = c8d_outside(FIREWALL, EDGE_FW, (p, q), (s, between, t))
        assert bool(found) is extra, found


def test_c8d_finds_a_composer_that_invents_a_delete() -> None:
    s, p, q = _probe()
    invented = nest(RULES, {"New": body(), "Mail": {"_op": "delete"}})
    for composed, extra in ((composed_held(QOS, p, q), False), (invented, True)):
        t = _read_in(PROFILE_QOS, composed, s)
        between = _read_in(PROFILE_QOS, p, s)
        found = c8d_outside(QOS, PROFILE_QOS, (p, q), (s, between, t))
        assert bool(found) is extra, found


def test_c8d_finds_a_composer_that_invents_an_edit_inside_a_list_value_item() -> None:
    s = qos(rule("Web"), rule("Mail"))
    p = nest(RULES, [{"name": "Web"}, {"name": "Mail"}])
    q = nest(RULES, {"Mail": {"match": {"dscp": 7}}})
    invented = nest(
        RULES,
        [
            {"name": "Web", "match": {"dscp": 5}},
            {"name": "Mail", "match": {"dscp": 7}},
        ],
    )
    for composed, extra in ((composed_held(QOS, p, q), False), (invented, True)):
        t = _read_in(PROFILE_QOS, composed, s)
        between = _read_in(PROFILE_QOS, p, s)
        found = c8d_outside(QOS, PROFILE_QOS, (p, q), (s, between, t))
        assert bool(found) is extra, found


def test_c8d_a_vpn_section_a_later_document_builds_adds_only_its_fixed_ref() -> None:
    scope = Scope("profile", "deviceSettings")
    ctx = Context(scope)
    stored = _ds(_seg(0), _seg(1))
    del stored["segments"][1]["vpn"]
    p: Json = {"segments": {"S1": {"ospf": {"defaultPrefixes": False}}}}
    detail: Json = {"edgeToEdgeDetail": {"encryptionProtocol": "AES_128_GCM"}}
    q: Json = {"segments": {"S1": {"vpn": detail}}}
    t = target(DS, composed_held(DS, p, q), stored, ctx=ctx)
    between = target(DS, p, stored, ctx=ctx)
    outside = c8d_outside(DS, scope, (p, q), (stored, between, t))
    vpn = Path((FieldStep("segments"), ItemStep("S1"), FieldStep("vpn")))
    built = {**detail, "ref": "deviceSettings:vpn:dataCenter"}
    assert outside == [Set(vpn, ABSENT, built)]
    held = stated(DS, p, stored, scope) | stated(DS, q, stored, scope)
    assert fills_its_layer_defaults(DS, held, outside[0], scope)


@pytest.mark.parametrize("scope", [PROFILE_QOS, EDGE_QOS], ids=str)
def test_c8c_a_fill_under_a_replaced_item_is_stated_by_the_document(
    scope: Scope,
) -> None:
    held = target(
        QOS,
        nest(RULES, {"Web": {"_op": "add", "network_service": "direct"}}),
        qos(),
        ctx=Context(scope),
    )
    p = nest(RULES, {"Web": {"_op": "replace", "network_service": "multipath"}})
    q = nest(RULES, {"Web": {"network_service": "direct"}})
    composed = composed_held(QOS, p, q)
    assert composed == nest(
        RULES, {"Web": {"_op": "replace", "network_service": "direct"}}
    )
    t = _read_in(scope, composed, held)
    again = _read_in(scope, p, t)
    assert c8c_outside(QOS, scope, (p, q), (t, again)) == []


def test_c8a_v4_stated_beside_v6_null_composes_as_it_reads() -> None:
    root = schema_of(MODULE_ROOTS["firewall"])
    ctx = Context(Scope("edge", "firewall"))
    p: Json = {
        "statefulFirewallSettings": {"establishedTcpFlowTimeout": 7440},
        "statefulFirewallSettingsV6": None,
    }
    read = read_document(root, p, {}, ctx=ctx).value
    composed = composed_held(root, {}, p)
    assert read_document(root, composed, {}, ctx=ctx).value == read


def test_a_written_level_hands_a_group_back_whole_when_its_anchor_is_removed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = schema_of(DeviceSettingsData)
    s: Json = {"ntp": {}, "ntpServer": {"enabled": False}}
    drawn: Json = {"ntpServer": {"enabled": True, "override": True}}
    monkeypatch.setattr(sys.modules[__name__], "reachable_edits", lambda *_: drawn)
    draw = cast("st.DrawFn", lambda found: found)
    doc, built = _written(draw, root, EDGE_DS, s, itertools.count())
    assert doc == {"ntp": None, "ntpServer": None}
    assert built == {}


def test_a_rename_then_an_empty_replace_then_an_anchor_refuse_alike() -> None:
    root = schema_of(FirewallData)
    p: Json = {"segments": {"A": {"segment": {"name": "a"}}}}
    q: Json = {"segments": {"a": {"_op": "replace"}}}
    r: Json = {
        "segments": {"b": {"segment": {"name": "b"}, "_position": {"after": "a"}}}
    }
    at = Path((FieldStep("segments"), ItemStep("a")))
    for composing in (
        lambda: composed_held(root, composed_held(root, p, q), r),
        lambda: composed_held(root, p, composed_held(root, q, r)),
    ):
        with pytest.raises(DocumentError) as raised:
            _ = composing()
        assert (raised.value.rule, raised.value.path) == ("compose", at)


def test_a_later_item_of_another_untagged_kind_is_a_composition_refusal() -> None:
    root = schema_of(DeviceSettingsData)
    route: Json = {
        "cidrIp": "10.0.0.0",
        "cidrPrefix": "24",
        "netMask": "255.255.255.0",
        "destination": "d",
        "nsdLogicalId": "00000000-0000-0000-0000-000000000060",
        "cost": 4,
    }
    p: Json = {"segments": {'"70"': {"routes": {"nsdV6": [{**route, "nextHop": []}]}}}}
    q: Json = {"segments": {'"70"': {"routes": {"nsdV6": [{**route, "metric": 4}]}}}}
    with pytest.raises(DocumentError) as raised:
        _ = composed_held(root, p, q)
    assert raised.value.rule == "compose"
    assert composed_held(root, p, p) == p


def test_a_later_complete_level_holds_over_an_earlier_complete_one() -> None:
    s: Json = {"serviceRateLimit": {"inputType": "percent"}}
    p: Json = {"_form": "complete", "service_rate_limit": {"input_type": "rate"}}
    q: Json = {"_form": "complete"}
    composed = composed_held(QOS, p, q)
    assert composed == q
    t = _read_in(PROFILE_QOS, composed, s)
    assert t == _read_in(PROFILE_QOS, q, _read_in(PROFILE_QOS, p, s))


def test_a_patch_over_a_complete_level_is_read_over_it_and_exported_complete() -> None:
    s: Json = {"serviceRateLimit": {"inputType": "rate"}}
    p: Json = {"_form": "complete", "service_rate_limit": {"input_type": "rate"}}
    q: Json = {"service_rate_limit": {"input_type": "percent"}}
    ctx = Context(PROFILE_QOS)
    composed = composed_held(QOS, p, q, ctx=ctx)
    assert composed == {"_form": "complete"}
    in_turn = _read_in(PROFILE_QOS, q, _read_in(PROFILE_QOS, p, s))
    assert _read_in(PROFILE_QOS, composed, s) == in_turn
    assert composed_held(QOS, q, p, ctx=ctx) == p


@st.composite
def _patch_after_a_complete_level(draw: st.DrawFn) -> Pair:
    module = draw(st.sampled_from(LAW_MODULES))
    root, scope = schema_of(MODULE_ROOTS[module]), Scope("profile", module)
    s = strip_secrets(root, draw(documents(root, "profile")))
    t = completed(
        root, strip_secrets(root, draw(reachable_edits(root, s, scope))), scope, s
    )
    p = named(root, t, scope)
    ctx = Context(scope)
    between = _reading(root, ctx, p, s)
    if between is None:
        reject()
    q = draw(patches(root, between.value, scope, complete=False))
    return root, ctx, s, (p, q)


@pytest.mark.xfail(
    strict=False,
    reason=(
        "open: a profile composition after a complete level can read "
        "differently over empty and over stored"
    ),
)
@_after_complete_pinned
@KNOWN_FAILURE_SETTINGS
@given(_patch_after_a_complete_level())
def test_a_profile_composition_after_a_complete_level_reads_alike_over_empty_or_stored(
    case: Pair,
) -> None:
    root, ctx, s, (p, q) = case
    if not _complete(p) or _complete(q):
        return
    over_empty = _bracketed(lambda: compose_held(root, (p, q), ctx=ctx).document)
    over_stored = _bracketed(
        lambda: compose_held(root, (p, q), ctx=ctx, stored=s).document
    )
    if isinstance(over_empty, DocumentError) or isinstance(over_stored, DocumentError):
        event("skipped: a level refused over empty or stored, as flag_contradicts")
        return
    if ctx.scope.layer == "edge":
        event("skipped: an edge reads left-out inheriting fields and empty copies")
        return
    empty: Json = {}
    turns = (_turn(root, ctx, empty, p, q), _turn(root, ctx, s, p, q))
    if turns[0] is None or turns[1] is None:
        event("skipped: the levels in turn are refused over empty or stored")
        return
    judged()
    for start, composed, in_turn in (
        (empty, over_empty, turns[0]),
        (s, over_stored, turns[1]),
    ):
        reading = _reading(root, ctx, composed, start)
        assert reading is not None
        found = blank_new_ids(root, start, reading.value)
        want = blank_new_ids(root, start, in_turn)
        assert diff(root, found, want, ctx.scope) == ()
    held = stated(root, p, s, ctx.scope) | stated(root, q, s, ctx.scope)
    start_bound = [
        e
        for e in diff(
            root,
            blank_new_ids(root, s, turns[0]),
            blank_new_ids(root, s, turns[1]),
            ctx.scope,
        )
        if held.holds(e)
    ]
    if start_bound:
        event("skipped: the levels in turn read differently over empty and stored")
        return
    if over_empty != over_stored:
        event("the texts differ: a stored key the model lacks is kept")
    _alike(root, ctx, s, over_empty, over_stored)


def _turn(root: Object, ctx: Context, start: Json, p: Json, q: Json) -> Json | None:
    first = _reading(root, ctx, p, start)
    second = None if first is None else _reading(root, ctx, q, first.value)
    return None if second is None else second.value


def test_a_value_a_later_level_states_is_kept_over_a_start_without_it() -> None:
    s: Json = {"services": {"ssh": {"enabled": False}}}
    p: Json = {"_form": "complete", "services": {"ssh": {"enabled": False}}}
    q: Json = {"services": {"ssh": {"allowSelectedIp": []}}}
    ctx = Context(PROFILE_FW)
    over_empty = compose_held(FIREWALL, (p, q), ctx=ctx).document
    in_turn = _turn(FIREWALL, ctx, s, p, q)
    found = target(FIREWALL, over_empty, s, ctx=ctx)
    assert in_turn is not None
    assert diff(FIREWALL, found, in_turn, PROFILE_FW) == ()


def test_a_later_field_under_an_older_form_choice_reads_as_in_turn_per_start() -> None:
    held = older_untagged(PROFILE_QOS, ("gateway", "gateway", "gateway"), ABSENT)
    s = qos(held)
    complete = cast("dict[str, Json]", named(QOS, s, PROFILE_QOS))
    p: Json = {"_form": "complete", **complete}
    (added,) = cast("list[dict[str, Json]]", rules_of(p))
    route: Json = {"routeCfg": {"logicalId": "00000000-0000-0000-0000-000000000042"}}
    q: Json = {
        "segments": {
            '"Global Segment"': {
                "rules": {
                    str(added["name"]): {"action": {"edge2CloudRouteAction": route}}
                }
            }
        }
    }
    ctx = Context(PROFILE_QOS)
    composed = compose_held(QOS, (p, q), ctx=ctx).document
    over_stored = compose_held(QOS, (p, q), ctx=ctx, stored=s).document
    for start, level in (({}, composed), (s, over_stored)):
        in_turn = _read_in(PROFILE_QOS, q, _read_in(PROFILE_QOS, p, start))
        found = _read_in(PROFILE_QOS, level, start)
        assert (
            diff(
                QOS,
                blank_new_ids(QOS, start, found),
                blank_new_ids(QOS, start, in_turn),
                PROFILE_QOS,
            )
            == ()
        )
    differing = diff(
        QOS,
        blank_new_ids(QOS, s, _read_in(PROFILE_QOS, composed, s)),
        blank_new_ids(QOS, s, _read_in(PROFILE_QOS, over_stored, s)),
        PROFILE_QOS,
    )
    assert differing != ()


@pytest.mark.parametrize(
    ("stored_form", "later"),
    [
        (("gateway", "gateway", "gateway"), ("edge2DataCenterRouteAction", "auto")),
        (("gateway", "auto", "gateway"), ("edge2DataCenterRouteAction", "gateway")),
        (("gateway", "gateway", "gateway"), ("edge2EdgeRouteAction", "auto")),
    ],
)
def test_a_later_level_moving_an_older_form_to_another_holds_over_stored(
    stored_form: tuple[str, str, str], later: tuple[str, str]
) -> None:
    s = qos(older_untagged(PROFILE_QOS, stored_form, ABSENT))
    p: Json = named(QOS, s, PROFILE_QOS)
    (added,) = cast("list[dict[str, Json]]", rules_of(p))
    action, policy = later
    q: Json = {
        "segments": {
            '"Global Segment"': {
                "rules": {
                    str(added["name"]): {"action": {action: {"routePolicy": policy}}}
                }
            }
        }
    }
    ctx = Context(PROFILE_QOS)
    composed = compose_held(QOS, (p, q), ctx=ctx, stored=s).document
    t = _read_in(PROFILE_QOS, composed, s)
    assert c8b_changes(QOS, ctx, q, t) == ()
    in_turn = _read_in(PROFILE_QOS, q, _read_in(PROFILE_QOS, p, s))
    assert diff(QOS, t, in_turn, PROFILE_QOS) == ()


def test_a_composition_after_a_complete_level_reads_a_replaced_item_as_in_turn() -> (
    None
):
    s = qos(rule("a"))
    p = named(QOS, s, PROFILE_QOS)
    q: Json = {"segments": {'"Global Segment"': {"rules": {"a": {"_op": "replace"}}}}}
    in_turn = _read_in(PROFILE_QOS, q, _read_in(PROFILE_QOS, p, s))
    for stored in (None, s):
        composed = compose_held(QOS, (p, q), ctx=Context(PROFILE_QOS), stored=stored)
        reading = _read_in(PROFILE_QOS, composed.document, s)
        assert diff(QOS, reading, in_turn, PROFILE_QOS) == ()


def test_a_composition_reads_alike_over_empty_or_stored_when_a_level_renames() -> None:
    port: Json = {"match": {}, "action": {"type": "port_forwarding"}}
    s: Json = {
        "inbound": [{"name": "1", **port}, {"name": "a", **port, "ruleLogicalId": "2"}]
    }
    p: Json = {
        "_form": "complete",
        "inbound": [
            {"name": "1", "action": {"type_": "port_forwarding"}},
            {"name": "a", "action": {"type_": "port_forwarding"}},
        ],
    }
    q: Json = {"inbound": {"a": {"name": "a1"}}}
    ctx = Context(PROFILE_FW)
    over_empty = compose_held(FIREWALL, (p, q), ctx=ctx).document
    over_stored = compose_held(FIREWALL, (p, q), ctx=ctx, stored=s).document
    _alike(FIREWALL, ctx, s, over_empty, over_stored)


def test_a_composition_reads_alike_over_empty_or_stored_over_two_renames() -> None:
    port: Json = {"match": {}, "action": {"type": "port_forwarding"}}
    s: Json = {
        "inbound": [{"name": "1", **port}, {"name": "a", **port, "ruleLogicalId": "2"}]
    }
    p: Json = {
        "_form": "complete",
        "inbound": [
            {"name": "1", "action": {"type_": "port_forwarding"}},
            {"name": "a", "action": {"type_": "port_forwarding"}},
        ],
    }
    q: Json = {"inbound": {"a": {"name": "a1"}}}
    r: Json = {"inbound": {"a1": {"name": "a2"}}}
    ctx = Context(PROFILE_FW)
    over_empty = compose_held(FIREWALL, (p, q, r), ctx=ctx).document
    over_stored = compose_held(FIREWALL, (p, q, r), ctx=ctx, stored=s).document
    _alike(FIREWALL, ctx, s, over_empty, over_stored)


def test_a_composition_states_a_changed_value_of_a_renamed_item_under_its_new_name(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: list[frozenset[Path]] = []

    def spy(*args: Any, **kwargs: Any) -> Json:
        seen.append(kwargs["internal"].whole)
        return named(*args, **kwargs)

    monkeypatch.setattr("pyvelo.engine.compose.named", spy)
    s = qos(rule("Web", ruleLogicalId="web-id"))
    p: Json = {"_form": "complete", **_dict(nest(RULES, [rule("Web")]))}
    q = nest(RULES, {"Web": {"name": "Mail"}})
    compose_held(QOS, (p, q), ctx=Context(PROFILE_QOS), stored=s)
    renamed = RULES.child(ItemStep("Mail")).child(FieldStep("name"))
    assert renamed in seen[-1]


def test_a_composition_names_the_level_that_last_stated_each_place() -> None:
    ctx = Context(EDGE_FW, profile=_FW_PROFILE)
    p: Json = {"_form": "complete", "segments": _CDE_SEGMENTS}
    q: Json = {"etm": {"etm_security_profile": "1"}}
    found = compose_held(FIREWALL, (p, q), ctx=ctx)
    etm = Path((FieldStep("etm"),))
    segment = Path((FieldStep("segments"), ItemStep("Global Segment")))
    assert found.provenance[etm] == 1
    assert found.provenance[etm.child(FieldStep("etmSecurityProfile"))] == 1
    assert found.provenance[etm.child(FieldStep("etmSecurityProfileName"))] == 0
    assert found.provenance[segment] == 0
    assert found.provenance[segment.child(FieldStep("segment"))] == 0


def test_a_partial_composition_names_the_later_level_where_both_state_a_place() -> None:
    p: Json = {"left": 1, "inner": {"alpha": 1}}
    q: Json = {"right": 2, "inner": {"beta": 2}}
    found = compose_held(PAIR, (p, q))
    inner = Path((FieldStep("inner"),))
    assert found.document == composed_held(PAIR, p, q)
    assert dict(found.provenance) == {
        Path((FieldStep("left"),)): 0,
        inner: 1,
        inner.child(FieldStep("alpha")): 0,
        inner.child(FieldStep("beta")): 1,
        Path((FieldStep("right"),)): 1,
    }


def test_a_refusal_reading_a_level_after_a_complete_one_names_the_level() -> None:
    ctx = Context(PROFILE_QOS)
    p: Json = {"_form": "complete"}
    q: Json = {"service_rate_limit": {"input_type": "neither"}}
    with pytest.raises(DocumentError) as raised:
        _ = read_document(QOS, q, {}, ctx=ctx)
    alone = raised.value
    with pytest.raises(DocumentError) as raised:
        _ = composed_held(QOS, p, q, ctx=ctx)
    found = raised.value
    assert (found.rule, found.path) == (alone.rule, alone.path)
    assert found.data == {**alone.data, "level": 1}


def test_a_complete_document_composed_with_itself_is_itself() -> None:
    p: Json = {"_form": "complete", "service_rate_limit": {"input_type": "rate"}}
    assert composed_held(QOS, p, p) == p


@pytest.mark.parametrize("over_stored", [True, False])
def test_item_operations_after_a_complete_level_keep_the_stored_item_s_identity(
    *, over_stored: bool
) -> None:
    root = schema_of(DeviceSettingsData)
    scope = Scope("profile", "deviceSettings")
    filters: list[Json] = [
        {"id": f"00000000-0000-4000-9000-00000000000{n}", "name": f"F{n}", "rules": []}
        for n in range(2)
    ]
    segment: Json = {"segmentId": 0, "name": "Global Segment", "type": "REGULAR"}
    bgp: Json = {"enabled": False, "filters": filters}
    s: Json = {"segments": [{"segment": segment, "bgp": bgp}]}
    p: Json = {"_form": "complete", "segments": {"Global Segment": {}}}
    q: Json = {
        "segments": {"Global Segment": {"bgp": {"filters": {"F0": {"rules": []}}}}}
    }
    ctx = Context(scope)
    in_turn = target(root, q, target(root, p, s, ctx=ctx), ctx=ctx)
    held = s if over_stored else None
    composed = target(
        root, compose_held(root, (p, q), ctx=ctx, stored=held).document, s, ctx=ctx
    )

    def kept(value: Json) -> list[Json]:
        found = cast("dict[str, Any]", value)["segments"][0]["bgp"]["filters"]
        return [item["id"] for item in found]

    assert kept(composed) == ["00000000-0000-4000-9000-000000000000"]
    assert kept(in_turn) != kept(composed)
    a, b = (
        blank_new_ids(root, composed, in_turn),
        blank_new_ids(root, in_turn, composed),
    )
    assert diff(root, a, b, scope) == ()


def test_a_rename_after_a_complete_level_keeps_the_rule() -> None:
    s = qos(rule("Web", ruleLogicalId="web-id"))
    rules = cast("dict[str, Json]", nest(RULES, [rule("Web")]))
    p: Json = {"_form": "complete", **rules}
    q = nest(RULES, {"Web": {"name": "a"}})
    ctx = Context(PROFILE_QOS)
    in_turn = target(QOS, q, target(QOS, p, s, ctx=ctx), ctx=ctx)
    composed = compose_held(QOS, (p, q), ctx=ctx, stored=s).document
    assert diff(QOS, in_turn, target(QOS, composed, s, ctx=ctx), PROFILE_QOS) == ()


_NEIGHBOR_ID = "11111111-1111-4111-8111-111111111111"


@pytest.mark.parametrize("over_stored", [True, False])
def test_a_composition_states_no_id_reading_minted(*, over_stored: bool) -> None:
    root = schema_of(DeviceSettingsData)
    ctx = Context(Scope("profile", "deviceSettings"))
    neighbor: Json = {
        "neighborIp": "10.0.0.1",
        "neighborAS": "65001",
        "id": _NEIGHBOR_ID,
    }
    segment: Json = {"segmentId": 0, "name": "Global Segment", "type": "REGULAR"}
    bgp: Json = {"enabled": True, "ASN": "65000", "neighbors": [neighbor]}
    s: Json = {"segments": [{"segment": segment, "bgp": bgp}]}
    stated: Json = {"neighbor_ip": "10.0.0.1", "neighbor_as": "65001"}
    p: Json = {
        "_form": "complete",
        "segments": {
            "Global Segment": {
                "bgp": {"enabled": True, "asn": "65000", "neighbors": [stated]}
            }
        },
    }
    q: Json = {"segments": {"Global Segment": {"bgp": {"enabled": True}}}}
    composed = composed_held(root, p, q, ctx=ctx, stored=s if over_stored else None)
    segments = cast(
        "list[dict[str, Any]]", cast("dict[str, Json]", composed)["segments"]
    )
    neighbors = segments[0]["bgp"]["neighbors"]
    held = {**stated, "id_": _NEIGHBOR_ID} if over_stored else stated
    assert neighbors == [held]
    in_turn = target(root, q, target(root, p, s, ctx=ctx), ctx=ctx)
    assert target(root, composed, s, ctx=ctx) == in_turn


def test_a_rename_after_a_complete_level_states_the_former_name_in_order() -> None:
    s = qos(rule("Web", ruleLogicalId="web-id"), rule("Mail", ruleLogicalId="mail-id"))
    rules = cast("dict[str, Json]", nest(RULES, [rule("Mail"), rule("Web")]))
    p: Json = {"_form": "complete", **rules}
    q = nest(RULES, {"Web": {"name": "a"}})
    ctx = Context(PROFILE_QOS)
    composed = compose_held(QOS, (p, q), ctx=ctx, stored=s).document
    segments = cast(
        "list[dict[str, Any]]", cast("dict[str, Json]", composed)["segments"]
    )
    stated = segments[0]["rules"]
    assert list(stated) == ["Mail", "a"]
    assert stated["a"]["_was"] == ["Web"]
    assert "_was" not in stated["Mail"]
    in_turn = target(QOS, q, target(QOS, p, s, ctx=ctx), ctx=ctx)
    assert diff(QOS, in_turn, target(QOS, composed, s, ctx=ctx), PROFILE_QOS) == ()
    assert "_was" not in str(named(QOS, in_turn, PROFILE_QOS))


def _dict(value: Json) -> dict[str, Json]:
    return cast("dict[str, Json]", value)


def _wlan_profile(*interfaces: Json) -> Json:
    return {"models": {"edge710": {"lan": {"interfaces": list(interfaces)}}}}


def _passphrases(value: Json) -> list[Json]:
    found = cast("dict[str, Any]", value)["models"]["edge710"]["lan"]["interfaces"]
    return [item.get("passphrase") for item in found]


_WLAN: dict[str, Json] = {"name": "WLAN1", "ssid": "guest"}


def test_a_secret_a_level_after_a_complete_one_states_is_composed_as_stated() -> None:
    root = schema_of(DeviceSettingsData)
    ctx = Context(Scope("profile", "deviceSettings"))
    s = _wlan_profile({**_WLAN, "passphrase": "{ENCRYPTED}old"})
    p: Json = {
        "_form": "complete",
        **_dict(_wlan_profile({**_WLAN, "passphrase": "***"})),
    }
    q = nest(
        Path((FieldStep("models"),)),
        {
            "edge710": {
                "lan": {"interfaces": {"WLAN1": {"passphrase": "{ENCRYPTED}new"}}}
            }
        },
    )
    in_turn = target(root, q, target(root, p, s, ctx=ctx), ctx=ctx)
    composed = composed_held(root, p, q, ctx=ctx, stored=s)
    assert _passphrases(in_turn) == ["{ENCRYPTED}new"]
    assert _passphrases(target(root, composed, s, ctx=ctx)) == ["{ENCRYPTED}new"]


def test_a_secret_of_an_item_a_complete_level_adds_is_composed_as_stated() -> None:
    root = schema_of(DeviceSettingsData)
    ctx = Context(Scope("profile", "deviceSettings"))
    s = _wlan_profile()
    p: Json = {
        "_form": "complete",
        **_dict(_wlan_profile({**_WLAN, "passphrase": "{ENCRYPTED}a"})),
    }
    q = nest(
        Path((FieldStep("models"),)),
        {"edge710": {"lan": {"interfaces": {"WLAN1": {"ssid": "staff"}}}}},
    )
    in_turn = target(root, q, target(root, p, s, ctx=ctx), ctx=ctx)
    composed = composed_held(root, p, q, ctx=ctx, stored=s)
    assert target(root, composed, s, ctx=ctx) == in_turn
    assert _passphrases(in_turn) == ["{ENCRYPTED}a"]


def test_a_plain_export_still_masks_a_secret() -> None:
    root = schema_of(DeviceSettingsData)
    value = _wlan_profile({**_WLAN, "passphrase": "{ENCRYPTED}a"})
    exported = named(root, value, Scope("profile", "deviceSettings"))
    assert _passphrases(exported) == ["***"]


_LATENCY: Json = {"yellow": 0, "red": 0}


@pytest.mark.parametrize(
    "q",
    [
        {"qoe": {"_exact": {"voice": {"latency": _LATENCY}}}},
        {"qoe": {"transactional": {"_exact": {"latency": {"yellow": 50, "red": 80}}}}},
    ],
    ids=["exact_qoe", "exact_section_at_its_default"],
)
def test_an_exact_section_after_a_complete_level_drops_a_key_the_model_lacks(
    q: Json,
) -> None:
    latency = _LATENCY
    s: Json = {"qoe": {"trans": {"latency": {**_dict(latency), "extra_0": None}}}}
    p: Json = {"_form": "complete", "qoe": {"transactional": {"latency": latency}}}
    ctx = Context(EDGE_QOS)
    in_turn = target(QOS, q, target(QOS, p, s, ctx=ctx), ctx=ctx)
    composed = composed_held(QOS, p, q, ctx=ctx, stored=s)
    assert target(QOS, composed, s, ctx=ctx) == in_turn


def test_a_composition_credits_a_renamed_item_s_name_to_the_level_that_renamed_it() -> (
    None
):
    s = qos(rule("Web", ruleLogicalId="web-id"))
    p: Json = {"_form": "complete", **_dict(nest(RULES, [rule("Web")]))}
    q = nest(RULES, {"Web": {"name": "a"}})
    found = compose_held(QOS, (p, q), ctx=Context(PROFILE_QOS), stored=s)
    renamed = RULES.child(ItemStep("a"))
    assert found.provenance[renamed] == 1
    assert found.provenance[renamed.child(FieldStep("name"))] == 1


def test_a_composition_credits_places_through_chained_renames() -> None:
    s = qos(rule("Web", ruleLogicalId="web-id"))
    p: Json = {"_form": "complete", **_dict(nest(RULES, [rule("Web")]))}
    first = nest(RULES, {"Web": {"name": "a", "match": {"dscp": 5}}})
    second = nest(RULES, {"a": {"name": "b"}})
    found = compose_held(QOS, (p, first, second), ctx=Context(PROFILE_QOS), stored=s)
    renamed = RULES.child(ItemStep("b"))
    assert found.provenance[renamed] == 2
    assert found.provenance[renamed.child(FieldStep("name"))] == 2
    assert (
        found.provenance[renamed.child(FieldStep("match")).child(FieldStep("dscp"))]
        == 1
    )


def test_a_rename_after_a_complete_level_onto_a_name_it_removed_keeps_the_rule() -> (
    None
):
    s = qos(rule("Web", ruleLogicalId="web-id"), rule("Mail", ruleLogicalId="mail-id"))
    p: Json = {"_form": "complete", **_dict(nest(RULES, [rule("Web")]))}
    q = nest(RULES, {"Web": {"name": "Mail"}})
    ctx = Context(PROFILE_QOS)
    in_turn = target(QOS, q, target(QOS, p, s, ctx=ctx), ctx=ctx)
    composed = compose_held(QOS, (p, q), ctx=ctx, stored=s).document
    assert rules_of(in_turn) == [{**rule("Mail"), "ruleLogicalId": "web-id"}]
    assert diff(QOS, in_turn, target(QOS, composed, s, ctx=ctx), PROFILE_QOS) == ()


def test_c8c_a_complete_level_re_adding_a_name_the_later_renamed_is_held() -> None:
    s = qos(rule("Web", ruleLogicalId="web-id"), rule("Mail", ruleLogicalId="mail-id"))
    p: Json = {"_form": "complete", **_dict(nest(RULES, [rule("Web"), rule("Mail")]))}
    q = nest(RULES, {"Web": {"name": "a"}})
    ctx = Context(PROFILE_QOS)
    t = target(QOS, composed_held(QOS, p, q, ctx=ctx, stored=s), s, ctx=ctx)
    again = target(QOS, p, t, ctx=ctx)
    between = target(QOS, p, s, ctx=ctx)
    assert diff(QOS, t, again, PROFILE_QOS) != ()
    assert c8c_outside(QOS, PROFILE_QOS, (p, q), (t, again), between) == []


def test_c8b_a_new_edge_segment_s_default_cos_mapping_stays_local() -> None:
    s: Json = {"segments": [{"segment": {"name": "1"}, "cosMapping": {}}]}
    p: Json = {"_form": "complete"}
    q: Json = {"segments": {"New": {"cos_mapping": {"ls_input_type": "weight"}}}}
    ctx = Context(EDGE_QOS, profile={})
    t = target(QOS, composed_held(QOS, p, q, ctx=ctx, stored=s), s, ctx=ctx)
    assert c8b_changes(QOS, ctx, q, t) == ()


def test_c8b_a_list_a_later_level_states_in_a_switched_off_service_holds() -> None:
    s: Json = {"services": {"ssh": {"enabled": False, "ruleLogicalId": "ssh-id"}}}
    p: Json = {"_form": "complete", "services": {"ssh": {"enabled": False}}}
    q: Json = {"services": {"ssh": {"allowSelectedIp": []}}}
    ctx = Context(PROFILE_FW)
    in_turn = target(FIREWALL, q, target(FIREWALL, p, s, ctx=ctx), ctx=ctx)
    t = target(FIREWALL, composed_held(FIREWALL, p, q, ctx=ctx, stored=s), s, ctx=ctx)
    assert diff(FIREWALL, t, in_turn, PROFILE_FW) == ()
    assert c8b_changes(FIREWALL, ctx, q, t) == ()


def test_c8b_a_value_a_later_level_sets_inside_a_list_item_holds() -> None:
    s: Json = {"routedInterfaces": [{"name": "USB1", "pingResponse": False}]}
    p: Json = {"_form": "complete", "routed_interfaces": [{"name": "USB1"}]}
    q: Json = {"routedInterfaces": {"USB1": {"pingResponse": True}}}
    ctx = Context(EDGE_DS)
    t = target(DS, composed_held(DS, p, q, ctx=ctx, stored=s), s, ctx=ctx)
    assert c8b_changes(DS, ctx, q, t) == ()


def test_c8b_a_later_level_replacing_a_stored_segment_row_holds() -> None:
    logical = "00000000-0000-4000-8000-0000000000a1"
    descriptor: Json = {
        "segmentId": 0,
        "name": "Global Segment",
        "type": "REGULAR",
        "segmentLogicalId": logical,
    }
    s: Json = {"segments": [{"segment": descriptor, "outbound": []}]}
    p: Json = {
        "_form": "complete",
        "segments": [
            {
                "segment": {
                    "name": "Global Segment",
                    "type_": "CDE",
                    "segment_logical_id": logical,
                }
            }
        ],
    }
    q: Json = {"segments": {'"Global Segment"': {"_op": "replace"}}}
    ctx = Context(Scope("edge", "firewall"))
    t = target(FIREWALL, composed_held(FIREWALL, p, q, ctx=ctx, stored=s), s, ctx=ctx)
    assert c8b_changes(FIREWALL, ctx, q, t) == ()


def test_c8b_a_new_edge_segment_s_cos_mapping_with_no_profile_refuses_alike() -> None:
    s: Json = {"segments": [{"segment": {"name": "1"}, "cosMapping": {}}]}
    p: Json = {"_form": "complete"}
    q: Json = {"segments": {"New": {"cos_mapping": {"ls_input_type": "weight"}}}}
    ctx = Context(EDGE_QOS)
    in_turn = _bracketed(lambda: target(QOS, q, target(QOS, p, s, ctx=ctx), ctx=ctx))
    composed = _bracketed(
        lambda: target(QOS, composed_held(QOS, p, q, ctx=ctx, stored=s), s, ctx=ctx)
    )
    if isinstance(in_turn, DocumentError) or isinstance(composed, DocumentError):
        assert isinstance(in_turn, DocumentError)
        assert isinstance(composed, DocumentError)
    else:
        assert diff(QOS, in_turn, composed, EDGE_QOS) == ()


def test_c8c_a_raw_edit_off_a_complete_level_s_choice_rows_takes_none() -> None:
    route: Json = {"routeCfg": {}, "routePolicy": "gateway"}
    action: Json = {
        "routePolicy": "auto",
        "edge2EdgeRouteAction": route,
        "edge2DataCenterRouteAction": route,
        "edge2CloudRouteAction": {"routeCfg": {}, "routePolicy": "direct"},
        "QoS": {"txScheduler": {"bandwidthCapPct": 10}},
    }
    s = qos(rule("Media", ruleLogicalId="media-id", action=action))
    chosen: Json = {
        "name": "Media",
        "match": {"application_class_id": 12},
        "action": {"route_policy": "auto"},
        "network_service": "direct",
        "conditional_backhaul": True,
        "priority": "low",
        "service_class": "transactional",
    }
    p: Json = {"_form": "complete", **_dict(nest(RULES, [chosen]))}
    q = nest(
        RULES, {"Media": {"action": {"QoS": {"txScheduler": {"bandwidthCapPct": 40}}}}}
    )
    ctx = Context(PROFILE_QOS)
    t = target(QOS, composed_held(QOS, p, q, ctx=ctx, stored=s), s, ctx=ctx)
    between = target(QOS, p, s, ctx=ctx)
    assert diff(QOS, t, target(QOS, q, between, ctx=ctx), PROFILE_QOS) == ()
    earlier = stated(QOS, p, t, PROFILE_QOS)
    later = stated(QOS, q, t, PROFILE_QOS)
    assert earlier.chosen
    assert rows_a_raw_edit_takes(earlier, later) == frozenset()
    again = target(QOS, p, t, ctx=ctx)
    assert c8c_outside(QOS, PROFILE_QOS, (p, q), (t, again), between) == []


def test_c8c_a_raw_edit_beside_a_complete_level_s_choice_takes_its_rows() -> None:
    route: Json = {"routeCfg": {}, "routePolicy": "gateway"}
    action: Json = {
        "routePolicy": "auto",
        "edge2EdgeRouteAction": route,
        "edge2DataCenterRouteAction": route,
        "edge2CloudRouteAction": {"routeCfg": {}, "routePolicy": "direct"},
    }
    s = qos(rule("Media", ruleLogicalId="media-id", action=action))
    chosen: Json = {
        "name": "Media",
        "match": {"application_class_id": 12},
        "action": {"route_policy": "auto"},
        "network_service": "direct",
        "conditional_backhaul": True,
        "priority": "low",
        "service_class": "transactional",
    }
    p: Json = {"_form": "complete", **_dict(nest(RULES, [chosen]))}
    q = nest(
        RULES,
        {
            "Media": {
                "action": {"edge2EdgeRouteAction": {"routeCfg": {"type": "dataCenter"}}}
            }
        },
    )
    ctx = Context(PROFILE_QOS)
    t = target(QOS, composed_held(QOS, p, q, ctx=ctx, stored=s), s, ctx=ctx)
    between = target(QOS, p, s, ctx=ctx)
    assert diff(QOS, t, target(QOS, q, between, ctx=ctx), PROFILE_QOS) == ()
    again = target(QOS, p, t, ctx=ctx)
    assert diff(QOS, t, again, PROFILE_QOS) != ()
    assert c8c_outside(QOS, PROFILE_QOS, (p, q), (t, again), between) == []


@pytest.mark.parametrize(
    ("stated", "later"),
    [
        ("atp_enabled", {}),
        ("stateful_firewall_enabled", {}),
        (
            "atp_enabled",
            {"atp_enabled": True, "security_features": {"idps_enabled": True}},
        ),
    ],
)
def test_c8a_a_composed_take_over_of_an_inheriting_section_reads_as_in_turn(
    stated: str, later: Json
) -> None:
    root, ctx, s, (p, q, _) = _complete_take_over(stated)
    q = {**cast("dict[str, Json]", q), **cast("dict[str, Json]", later)}
    composed = composed_held(root, p, q, ctx=ctx, stored=s)
    assert target(root, composed, s, ctx=ctx) == _sequential(root, ctx.scope, s, p, q)


def _composed_reads_as_in_turn(
    root: Object, scope: Scope, s: Json, p: Json, q: Json
) -> None:
    ctx = Context(scope)
    empty: Json = {}
    for start, stored in ((empty, None), (s, s)):
        composed = compose_held(root, (p, q), ctx=ctx, stored=stored).document
        in_turn = _turn(root, ctx, start, p, q)
        reading = _reading(root, ctx, composed, start)
        assert in_turn is not None
        assert reading is not None
        found = blank_new_ids(root, start, reading.value)
        want = blank_new_ids(root, start, in_turn)
        assert diff(root, found, want, scope) == ()


def test_a_key_a_later_level_changes_in_a_list_without_renames_is_a_new_item() -> None:
    p: Json = {
        "_form": "complete",
        "segments": [
            {
                "segment": {"name": "Global Segment"},
                "defaults": [{"name": "Default-Internet-UDP"}],
            }
        ],
    }
    q: Json = {
        "segments": {
            _GLOBAL: {"defaults": {"Default-Internet-UDP": {"name": "Renamed"}}}
        }
    }
    _composed_reads_as_in_turn(QOS, PROFILE_QOS, {}, p, q)


def test_a_required_section_a_later_level_adds_is_kept_over_a_start_lacking_it() -> (
    None
):
    s: Json = {"lan": {}}
    p: Json = {"_form": "complete"}
    q: Json = {"lan": {"networks": []}}
    _composed_reads_as_in_turn(DS, Scope("profile", "deviceSettings"), s, p, q)


def test_a_new_item_keeps_a_stated_section_that_holds_less_than_its_template() -> None:
    p: Json = {
        "_form": "complete",
        "models": {"edge6X0": {"lan": {"interfaces": []}, "routed_interfaces": []}},
    }
    q: Json = {
        "models": {
            "edge6X0": {
                "routedInterfaces": [{"name": "GE3", "v6Detail": {"dhcpServer": {}}}]
            }
        }
    }
    _composed_reads_as_in_turn(DS, Scope("profile", "deviceSettings"), {}, p, q)


def test_a_whole_restatement_states_no_record_id_a_level_left_to_a_default() -> None:
    s: Json = {"segments": [{"segment": {"segmentId": 0, "name": "Global Segment"}}]}
    p: Json = {"_form": "complete", "segments": [{"segment": {"name": "Ab93"}}]}
    q: Json = {"segments": {"Ab93": {"_op": "replace"}}}
    _composed_reads_as_in_turn(QOS, PROFILE_QOS, s, p, q)
    composed = compose_held(QOS, (p, q), ctx=Context(PROFILE_QOS), stored=s).document
    segments = cast("dict[str, list[dict[str, Json]]]", composed)["segments"]
    assert segments[0]["segment"] == {
        "name": "Ab93",
        "type_": "REGULAR",
        "segment_logical_id": None,
    }


def test_a_new_item_keeps_a_section_stated_empty_that_leaving_out_would_fill() -> None:
    s: Json = {"models": {"": {"routedInterfaces": [], "lan": {"interfaces": []}}}}
    p: Json = {
        "_form": "complete",
        "models": {"": {"routed_interfaces": [], "lan": {"interfaces": []}}},
    }
    q: Json = {
        "models": {
            "1": {
                "routedInterfaces": [{"name": "1", "v6Detail": {}}],
                "lan": {"interfaces": []},
            }
        }
    }
    _composed_reads_as_in_turn(DS, Scope("profile", "deviceSettings"), s, p, q)


def test_a_new_item_reads_the_markers_of_a_stated_section_as_when_left_out() -> None:
    p: Json = {"_form": "complete", "lan": {"networks": [{"name": "a", "vlan_id": 34}]}}
    q: Json = {
        "lan": {
            "networks": {
                "34": {
                    "v6Detail": {"dhcpServer": {"prefixDelegation": {"enabled": False}}}
                }
            }
        }
    }
    _composed_reads_as_in_turn(DS, Scope("profile", "deviceSettings"), {}, p, q)


def test_a_new_item_of_a_patch_after_a_complete_level_reads_its_markers_alike() -> None:
    s: Json = {"lan": {"networks": []}}
    p: Json = {"_form": "complete"}
    q: Json = {
        "lan": {"networks": [{"name": "38", "vlan_id": 38, "ospf": {"enabled": True}}]}
    }
    _composed_reads_as_in_turn(DS, Scope("profile", "deviceSettings"), s, p, q)


def test_a_composition_states_a_value_the_vco_readds_when_the_start_lacks_it() -> None:
    p: Json = {"_form": "complete", "fips": {"enabled": True}}
    q: Json = {"segments": {}}
    _composed_reads_as_in_turn(DS, Scope("profile", "deviceSettings"), {}, p, q)


def test_a_new_rule_states_what_a_stated_choice_needs_that_its_baseline_holds() -> None:
    action: Json = {"edge_to_cloud_route_action": {"route_policy": "gateway"}}
    rule: Json = {"name": "Audio/Video", "action": action, "conditional_backhaul": True}
    p: Json = {
        "_form": "complete",
        "segments": [{"segment": {"name": "Global Segment"}, "rules": [rule]}],
    }
    q: Json = {"segments": {}}
    _composed_reads_as_in_turn(QOS, Scope("profile", "QOS"), {}, p, q)
