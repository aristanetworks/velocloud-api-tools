from collections.abc import Iterator

import pytest
import pyvelo.engine.layers as layers_module
from pyvelo.client.models.configuration import QosData
from pyvelo.engine.annotations import Flag, Layering, Presence
from pyvelo.engine.document import DocumentError, parse_owned
from pyvelo.engine.json import ABSENT, Absent, Json, Value, is_dict, same_json
from pyvelo.engine.layers import (
    group_of,
    inherit,
    inherits_here,
    is_local,
    kind,
    localize_base,
    make_local,
    profile_counterpart,
    runs_with,
    writable,
)
from pyvelo.engine.normalize import strip_owned
from pyvelo.engine.paths import AtStep, EntryStep, FieldStep, ItemStep
from pyvelo.engine.places import Place, Scope, field_place, item_place, root_place
from pyvelo.engine.schema import (
    ROOTS,
    Field,
    List,
    Map,
    Object,
    Tuple,
    Union,
    schema_of,
)

from .document_support import EDGE_FW, EDGE_QOS, FIREWALL, QOS


def _places(place: Place, seen: frozenset[type]) -> Iterator[Place]:
    match place.node:
        case Object(cls) as obj if cls not in seen:
            for field in obj.fields:
                below = field_place(place, field)
                yield below
                yield from _places(below, seen | {cls})
        case List():
            yield from _places(item_place(place, AtStep(0)), seen)
        case Map(_, value) | Tuple((value, *_)):
            yield from _places(Place(place.path, value, None), seen)
        case Union(variants):
            for choice in variants:
                yield from _places(Place(place.path, choice, place.field), seen)
        case _:
            pass


def _all_places() -> Iterator[Place]:
    for root in ROOTS:
        yield from _places(root_place(schema_of(root)), frozenset())


def _layering(field: Field | None) -> Layering | None:
    return None if field is None else field.annotation(Layering)


def _inheritable(root: Object, encoding: type) -> Place:
    for place in _places(root_place(root), frozenset()):
        found = _layering(place.field)
        if found is not None and isinstance(found.encoding, encoding):
            return place
    raise LookupError(encoding)


def _field(place: Place) -> Field:
    assert place.field is not None
    return place.field


ENCODINGS = [
    pytest.param(FIREWALL, Presence, EDGE_FW, id="firewall-presence"),
    pytest.param(QOS, Flag, EDGE_QOS, id="qos-flag"),
]


def _without_flag(field: Field, value: Value) -> Value:
    found = _layering(field)
    if found is None or not isinstance(found.encoding, Flag) or not is_dict(value):
        return value
    return {k: v for k, v in value.items() if k != found.encoding.flag}


@pytest.mark.parametrize(("root", "encoding", "scope"), ENCODINGS)
def test_local_and_inherited_values_read_by_the_encoding(
    root: Object, encoding: type, scope: Scope
) -> None:
    assert scope.layer == "edge"
    field = _field(_inheritable(root, encoding))
    local = make_local(field, {"marker": "edge"})
    assert not is_local(field, ABSENT)
    assert is_local(field, local)
    assert not is_local(field, inherit(field, local, ABSENT))


@pytest.mark.parametrize(("root", "encoding", "scope"), ENCODINGS)
def test_runs_with_the_profile_when_inherited_and_the_edge_when_local(
    root: Object, encoding: type, scope: Scope
) -> None:
    field = _field(_inheritable(root, encoding))
    local = make_local(field, {"marker": "edge"})
    profile: Json = {"marker": "profile"}
    assert same_json(runs_with(field, local, profile, scope), {"marker": "edge"})
    assert same_json(
        runs_with(field, inherit(field, local, profile), profile, scope),
        {"marker": "profile"},
    )


@pytest.mark.parametrize(("root", "encoding", "scope"), ENCODINGS)
def test_runs_with_the_display_default_when_the_profile_stores_nothing(
    root: Object, encoding: type, scope: Scope
) -> None:
    field = _field(_inheritable(root, encoding))
    shown = runs_with(field, ABSENT, ABSENT, scope)
    assert shown is not ABSENT
    assert same_json(shown, _without_flag(field, shown))


@pytest.mark.parametrize(("root", "encoding", "scope"), ENCODINGS)
def test_a_localize_base_holds_no_server_owned_key(
    root: Object, encoding: type, scope: Scope
) -> None:
    place = _inheritable(root, encoding)
    profiles: tuple[Value, ...] = (ABSENT, {"marker": "profile"})
    for profile in profiles:
        base = localize_base(place, ABSENT, profile, scope)
        assert not isinstance(base, Absent)
        assert same_json(strip_owned(place, base, scope), base)


def test_a_localize_base_leaves_out_the_profile_s_rule_ids() -> None:
    place = field_place(root_place(FIREWALL), FIREWALL.field("services"))
    profile: Json = {"ssh": {"enabled": True, "ruleLogicalId": "x"}}
    assert localize_base(place, ABSENT, profile, EDGE_FW) == {"ssh": {"enabled": True}}
    assert profile == {"ssh": {"enabled": True, "ruleLogicalId": "x"}}


def test_strip_owned_leaves_out_owned_places_at_every_depth() -> None:
    place = field_place(root_place(FIREWALL), FIREWALL.field("inbound"))
    value: Json = [{"name": "a", "ruleLogicalId": "x"}, {"name": "b"}]
    assert strip_owned(place, value, EDGE_FW) == [{"name": "a"}, {"name": "b"}]


def test_a_localize_base_from_a_profile_null_is_absent() -> None:
    place = field_place(root_place(FIREWALL), FIREWALL.field("services"))
    assert localize_base(place, ABSENT, None, EDGE_FW) is ABSENT


def test_a_localize_base_with_no_default_is_empty() -> None:
    place = field_place(root_place(FIREWALL), FIREWALL.field("services"))
    unscoped = Place(place.path, place.node, None)
    assert localize_base(unscoped, ABSENT, ABSENT, EDGE_FW) == {}


def _cos_place() -> Place:
    return _inheritable(QOS, Flag)


def test_a_flag_off_object_on_a_presence_wins_field_is_run_with_and_kept() -> None:
    place = _cos_place()
    field = _field(place)
    stored: Json = {"lsInputType": "bandwidth", "override": False}
    assert not is_local(field, stored)
    assert runs_with(field, stored, {"lsInputType": "weight"}, EDGE_QOS) == {
        "lsInputType": "bandwidth"
    }
    assert localize_base(place, stored, {"lsInputType": "weight"}, EDGE_QOS) == stored
    assert inherit(field, stored, ABSENT) is ABSENT


def test_make_local_turns_the_flag_on() -> None:
    field = _field(_cos_place())
    assert make_local(field, {"lsInputType": "weight", "override": False}) == {
        "lsInputType": "weight",
        "override": True,
    }


def test_inherit_as_is_what_an_inherit_writes() -> None:
    reset: Json = {"override": False, "affinity": []}
    field = Field(
        attr="x",
        wire="x",
        keys=("x",),
        node=Object(QosData),
        required=False,
        nullable=False,
        annotations=(Layering("inheritable", Flag("override", inherit_as=reset)),),
    )
    assert inherit(field, {"override": True}, ABSENT) == reset


def test_a_presence_null_is_not_local() -> None:
    field = _field(_inheritable(FIREWALL, Presence))
    assert not is_local(field, None)
    assert is_local(field, edge=False)
    assert is_local(field, {})


def _with_kind(name: str) -> Field:
    for place in _all_places():
        found = _layering(place.field)
        if found is not None and found.kind == name:
            return _field(place)
    raise LookupError(name)


def test_writable_refuses_a_field_on_the_wrong_layer() -> None:
    profile_only = _with_kind("profile_only")
    assert not writable(profile_only, "edge")
    assert writable(profile_only, "profile")
    assert writable(profile_only, None)
    unconverted = _with_kind("unconverted")
    assert not writable(unconverted, "edge")
    assert not writable(unconverted, "profile")
    assert writable(unconverted, None)
    inheritable = _with_kind("inheritable")
    assert writable(inheritable, "edge")
    assert writable(inheritable, "profile")


def test_kind_is_structural_without_layering() -> None:
    assert kind(None) == "structural"
    segment = QOS.field("segments")
    assert kind(segment) == "structural"
    inheritable = _with_kind("inheritable")
    assert kind(inheritable) == "inheritable"
    assert inherits_here(inheritable, Scope(layer="edge"))
    assert not inherits_here(inheritable, Scope(layer="profile"))
    assert not inherits_here(segment, Scope(layer="edge"))


def _first_grouped() -> Object:
    for place in _all_places():
        if isinstance(place.node, Object) and place.node.groups:
            return place.node
    for root in ROOTS:
        obj = schema_of(root)
        if obj.groups:
            return obj
    raise LookupError


def test_a_group_member_names_its_group() -> None:
    obj = _first_grouped()
    for group in obj.groups:
        for member in group.members:
            assert group_of(obj, obj.field(member)) == group
    members = {m for g in obj.groups for m in g.members}
    others = [f for f in obj.fields if f.attr not in members]
    assert all(group_of(obj, f) is None for f in others)


def _segment(name: str, segment_id: int, **more: Json) -> dict[str, Json]:
    return {"segment": {"segmentId": segment_id, "name": name}, **more}


def _named(name: str, **more: Json) -> dict[str, Json]:
    return {"segment": {"name": name}, **more}


def _segments() -> Place:
    return field_place(root_place(QOS), QOS.field("segments"))


def test_a_profile_counterpart_pairs_an_item_by_its_key() -> None:
    profile: Json = [_named("Guest", rules=[]), _named("Global Segment")]
    found = profile_counterpart(
        _segments(), profile, ItemStep("Guest"), _named("Guest"), EDGE_QOS
    )
    assert found == profile[0]
    missing = _named("Other")
    assert (
        profile_counterpart(_segments(), profile, ItemStep("Other"), missing, EDGE_QOS)
        is ABSENT
    )


def test_a_profile_counterpart_with_a_repeated_key_is_the_first_in_order() -> None:
    profile: Json = [_named("Guest", rules=[]), _named("Guest")]
    found = profile_counterpart(
        _segments(), profile, AtStep(1), _named("Guest"), EDGE_QOS
    )
    assert found == profile[0]


def test_an_item_named_by_alt_key_never_pairs_one_named_by_key() -> None:
    by_alt: Json = [_segment("Guest", 1)]
    by_key: Json = [_named("Guest")]
    assert (
        profile_counterpart(_segments(), by_alt, AtStep(0), _named("Guest"), EDGE_QOS)
        is ABSENT
    )
    assert (
        profile_counterpart(
            _segments(), by_key, AtStep(0), _segment("Guest", 1), EDGE_QOS
        )
        is ABSENT
    )
    assert (
        profile_counterpart(
            _segments(), by_alt, AtStep(0), _segment("Guest", 7), EDGE_QOS
        )
        is ABSENT
    )


def test_a_profile_counterpart_pairs_an_item_by_its_alt_key_first() -> None:
    segments = field_place(root_place(QOS), QOS.field("segments"))
    profile: Json = [_segment("Guest", 1), _segment("Renamed", 3)]
    edge_item = _segment("Old name", 3)
    assert (
        profile_counterpart(segments, profile, AtStep(0), edge_item, EDGE_QOS)
        == profile[1]
    )


def test_an_edge_item_pairs_with_the_first_profile_item_of_its_name() -> None:
    profile: Json = [
        _named("Guest", rules=["first"]),
        _named("Guest", rules=["second"]),
    ]
    edge: Json = [_named("Guest", rules=["mine"])]
    seen: list[object] = []

    def record(*args: object) -> None:
        seen.append(args[2])

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(layers_module, "_lay_kept", record)
        layers_module._lay_items(_segments(), edge, profile, (), None)  # pyright: ignore[reportPrivateUsage] (the pairing is the case)
    assert seen == [profile[0]]


def test_laying_an_edge_list_names_each_profile_item_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    profile: Json = [_named(f"n{i}") for i in range(50)]
    edge: Json = [_named(f"n{i}") for i in range(50)]
    calls: list[int] = []
    named_by = layers_module._named_by  # pyright: ignore[reportPrivateUsage] (counted)

    def counted(*args: object) -> object:
        calls.append(1)
        return named_by(*args)  # pyright: ignore[reportArgumentType] (forwarded)

    monkeypatch.setattr(layers_module, "_named_by", counted)
    layers_module._lay_items(_segments(), edge, profile, (), None)  # pyright: ignore[reportPrivateUsage] (the pairing is the case)
    assert len(calls) <= 100


def test_a_profile_counterpart_reads_a_field_or_entry_step() -> None:
    root = root_place(FIREWALL)
    profile: Json = {"services": {"ssh": {"enabled": True}}}
    found = profile_counterpart(root, profile, FieldStep("services"), None, EDGE_FW)
    assert found == {"ssh": {"enabled": True}}
    assert profile_counterpart(root, profile, FieldStep("x"), None, EDGE_FW) is ABSENT
    assert profile_counterpart(root, ABSENT, FieldStep("x"), None, EDGE_FW) is ABSENT
    entry = profile_counterpart(root, {"1": 5}, EntryStep(1), None, EDGE_FW)
    assert entry == 5


def test_an_owned_pattern_may_end_at_an_inheritable_field_or_a_group_member() -> None:
    assert parse_owned("segments[*].cosMapping", QOS).steps[-1] == FieldStep(
        "cosMapping"
    )
    assert parse_owned("stateful_firewall_enabled", FIREWALL)
    with pytest.raises(DocumentError) as raised:
        parse_owned("segments[*].segment", QOS)
    assert raised.value.rule == "owns_place"


def test_the_layer_readers_do_not_change_their_inputs() -> None:
    field = _field(_cos_place())
    stored: dict[str, Json] = {"lsInputType": "weight", "override": True}
    _ = make_local(field, stored)
    _ = inherit(field, stored, ABSENT)
    _ = runs_with(field, stored, ABSENT, EDGE_QOS)
    assert stored == {"lsInputType": "weight", "override": True}
