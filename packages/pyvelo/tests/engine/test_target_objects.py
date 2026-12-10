from typing import Annotated, Any, Literal, cast

import pytest
from pydantic import MISSING, Discriminator, Tag
from pydantic import Field as ModelField
from pyvelo.client.models.configuration.profile_segments import module_template_value
from pyvelo.core import (
    Alias,
    Default,
    Edge,
    Inheritable,
    Layered,
    Secret,
    VcoModel,
)
from pyvelo.core.fields import KeyField
from pyvelo.core.layers import L
from pyvelo.engine.annotations import Layering, Member, Presence, ServerOwned
from pyvelo.engine.diff import Move, Set, apply
from pyvelo.engine.document import (
    Context,
    DocumentError,
    Reading,
    address,
    compose,
    nest,
    plan_edits,
    read_document,
)
from pyvelo.engine.json import ABSENT, Json, copy_json, is_dict, same_json
from pyvelo.engine.layers import is_local
from pyvelo.engine.paths import FieldStep, ItemStep, Path
from pyvelo.engine.places import Scope
from pyvelo.engine.schema import MODULE_ROOTS, Field, Object, Scalar, schema_of
from pyvelo.engine.secrets import MASK, is_secret
from pyvelo.engine.stated import stated

from .document_support import EDGE_FW, FIREWALL, PROFILE_FW, PROFILE_QOS, QOS, qos
from .schema_support import reachable_classes

UNSCOPED = Scope()
EDGE_DS = Scope("edge", "deviceSettings")
DEVICE = schema_of(MODULE_ROOTS["deviceSettings"])


class _Probe(VcoModel):
    count: int = 0
    some_value: int = 0
    note: str | MISSING = MISSING
    stamp: Annotated[str | MISSING, ServerOwned()] = MISSING


class _Alpha(VcoModel):
    kind: Literal["a"] = "a"
    shared: int = 0
    alpha: int = 0


class _Beta(VcoModel):
    kind: Literal["b"] = "b"
    shared: int = 0
    beta: int = 0


class _Choosing(VcoModel):
    choice: _Alpha | _Beta | MISSING = ModelField(default=MISSING, discriminator="kind")


class _Row(VcoModel):
    name: str = ""
    level: int = 0


class _Rows(VcoModel):
    rows: Annotated[list[_Row], KeyField("name")] = ModelField(default_factory=list)


PROBE = schema_of(_Probe)
ROWS = schema_of(_Rows)
CHOOSING = schema_of(_Choosing)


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


def wire(root: Object, attr: str) -> str:
    return root.field(attr).wire


def at(*wires: str) -> Path:
    return Path(tuple(FieldStep(w) for w in wires))


def edge(profile: Json) -> Context:
    return Context(scope=EDGE_FW, profile=profile)


def _secret_holder() -> tuple[Object, Field]:
    return next(
        (schema_of(cls), field)
        for cls in reachable_classes(tuple(MODULE_ROOTS.values()))
        for field in schema_of(cls).fields
        if is_secret(field)
        and isinstance(field.node, Scalar)
        and str in field.node.types
    )


SYSLOG = wire(FIREWALL, "syslog_forwarding")
SERVICES = wire(FIREWALL, "services")
SERVICES_DEFAULT: dict[str, Json] = {
    k: v
    for k, v in cast(
        "dict[str, Json]", module_template_value("firewall", "services")
    ).items()
    if k != "icmp"
}


def test_an_empty_document_changes_nothing() -> None:
    s = qos({"name": "Web"})
    assert target(QOS, {}, s) is s


def test_an_unknown_key_is_refused() -> None:
    error = refused(QOS, {"nope": 1}, qos())
    assert (error.rule, error.path) == ("unknown_key", at("nope"))


def test_a_directive_outside_a_list_is_refused() -> None:
    error = refused(QOS, {"_op": "add"}, qos())
    assert (error.rule, error.path) == ("directive", at("_op"))


def test_a_pin_beside_another_key_is_refused() -> None:
    error = refused(FIREWALL, {SYSLOG: {"_pin": True, "x": 1}}, {}, ctx=edge({}))
    assert (error.rule, error.path) == ("directive", at(SYSLOG))


def test_two_keys_for_one_field_are_refused() -> None:
    field = PROBE.field("some_value")
    other = next(key for key in field.keys if key != field.wire)
    error = refused(PROBE, {field.wire: 1, other: 2}, {})
    assert error.rule == "duplicate"


def test_an_equal_value_is_no_edit() -> None:
    stored: Json = {SYSLOG: True}
    reading = read(FIREWALL, {SYSLOG: True}, stored, ctx=Context(scope=PROFILE_FW))
    assert plan_edits(FIREWALL, stored, reading, PROFILE_FW) == ()
    empty: Json = {}
    reading = read(FIREWALL, {SYSLOG: False}, empty, ctx=Context(scope=PROFILE_FW))
    assert reading.value is empty
    assert plan_edits(FIREWALL, empty, reading, PROFILE_FW) == ()


def test_pin_on_a_profile_writes_the_display_default() -> None:
    stored: Json = {}
    reading = read(
        FIREWALL, {SYSLOG: {"_pin": False}}, stored, ctx=Context(scope=PROFILE_FW)
    )
    assert reading.pins == (at(SYSLOG),)
    assert plan_edits(FIREWALL, stored, reading, PROFILE_FW) == (
        Set(at(SYSLOG), ABSENT, after=False),
    )


def test_null_on_an_inherited_field_is_no_change() -> None:
    stored: Json = {}
    assert target(FIREWALL, {SYSLOG: None}, stored, ctx=edge({SYSLOG: True})) is stored


def test_null_on_a_local_field_inherits() -> None:
    result = target(FIREWALL, {SYSLOG: None}, {SYSLOG: True}, ctx=edge({}))
    assert result == {}


def test_the_profile_value_stated_is_the_edges_own() -> None:
    reading = read(FIREWALL, {SYSLOG: True}, {}, ctx=edge({SYSLOG: True}))
    assert reading.value == {SYSLOG: True}


def test_a_different_value_makes_it_local() -> None:
    result = target(FIREWALL, {SYSLOG: True}, {}, ctx=edge({SYSLOG: False}))
    assert is_dict(result)
    assert is_local(FIREWALL.field("syslog_forwarding"), result.get(SYSLOG, ABSENT))
    assert result[SYSLOG] is True


def test_pin_on_an_edge_makes_it_local() -> None:
    reading = read(FIREWALL, {SYSLOG: {"_pin": True}}, {}, ctx=edge({SYSLOG: True}))
    result = reading.value
    assert is_dict(result)
    assert result[SYSLOG] is True
    assert is_local(FIREWALL.field("syslog_forwarding"), result[SYSLOG])
    assert reading.pins == (at(SYSLOG),)


def test_an_empty_object_is_the_edges_own_at_its_default() -> None:
    assert target(FIREWALL, {SERVICES: {}}, {}, ctx=edge({})) == {
        SERVICES: SERVICES_DEFAULT
    }


def test_an_object_on_an_inherited_field_merges_into_its_default() -> None:
    profile: Json = {SERVICES: {"ssh": {"enabled": True, "allowSelectedIp": []}}}
    result = target(
        FIREWALL, {SERVICES: {"loggingEnabled": True}}, {}, ctx=edge(profile)
    )
    assert is_dict(result)
    services = result[SERVICES]
    assert is_dict(services)
    assert services == {**SERVICES_DEFAULT, "loggingEnabled": True}


def test_null_where_the_field_has_a_default_is_refused() -> None:
    count = wire(PROBE, "count")
    error = refused(PROBE, {count: None}, {count: 3})
    assert (error.rule, error.path) == ("null_refused", at(count))


def test_null_on_an_optional_field_removes_it() -> None:
    note = wire(PROBE, "note")
    assert target(PROBE, {note: None}, {note: "x"}) == {}


def test_the_mask_keeps_the_stored_secret() -> None:
    root, secret = _secret_holder()
    stored: Json = {secret.wire: "{ENCRYPTED}abc"}
    assert target(root, {secret.wire: MASK}, stored) is stored


def test_the_mask_with_nothing_stored_is_refused() -> None:
    root, secret = _secret_holder()
    cases: tuple[Json, ...] = ({}, {secret.wire: None})
    for stored in cases:
        error = refused(root, {secret.wire: MASK}, stored)
        assert (error.rule, error.path) == ("masked_secret", at(secret.wire))


def test_a_server_owned_value_equal_to_the_stored_one_is_no_change() -> None:
    stamp = wire(PROBE, "stamp")
    stored: Json = {stamp: "1"}
    assert target(PROBE, {stamp: "1"}, stored) is stored


def test_a_different_server_owned_value_is_refused() -> None:
    stamp = wire(PROBE, "stamp")
    error = refused(PROBE, {stamp: "2"}, {stamp: "1"})
    assert (error.rule, error.path, error.data) == (
        "server_owned",
        at(stamp),
        {"stored": "1"},
    )
    error = refused(PROBE, {stamp: "2"}, {})
    assert error.data == {"stored": None}


def test_a_wrong_type_is_refused() -> None:
    count = wire(PROBE, "count")
    error = refused(PROBE, {count: "many"}, {})
    assert (error.rule, error.path) == ("invalid", at(count))
    assert error.data == {"type": "int_parsing"}


def test_a_boolean_for_a_number_is_refused() -> None:
    count = wire(PROBE, "count")
    error = refused(PROBE, {count: True}, {})
    assert (error.rule, error.path) == ("invalid", at(count))
    assert error.data == {"type": "bool_as_number"}


def test_a_pin_inside_a_moved_item_is_still_written() -> None:
    stored: Json = {"rows": [{"name": "a"}, {"name": "b"}, {"name": "c"}]}
    value: Json = {"rows": [{"name": "b"}, {"name": "c"}, {"name": "a", "level": 0}]}
    pin = Path((FieldStep("rows"), ItemStep("a"), FieldStep("level")))
    edits = plan_edits(ROWS, stored, Reading(value, pins=(pin,)), UNSCOPED)
    assert [type(edit) for edit in edits] == [Move, Set]
    assert edits[-1] == Set(pin, ABSENT, after=0)


def test_a_stored_error_is_not_a_refusal() -> None:
    count = wire(PROBE, "count")
    note = wire(PROBE, "note")
    assert target(PROBE, {note: "x"}, {count: "many"}) == {count: "many", note: "x"}


def test_a_document_that_is_not_json_is_refused() -> None:
    count = wire(PROBE, "count")
    for value in (float("nan"), (1, 2), {1: 2}):
        error = refused(PROBE, {count: value}, {})
        assert (error.rule, error.path) == ("not_json", at(count))
    deep: Json = {}
    for _ in range(70):
        deep = {count: deep}
    assert refused(PROBE, deep, {}).rule == "not_json"


def test_a_change_of_kind_keeps_the_shared_fields() -> None:
    stored: Json = {"choice": {"kind": "a", "shared": 5, "alpha": 1}}
    assert target(CHOOSING, {"choice": {"kind": "b", "beta": 2}}, stored) == {
        "choice": {"kind": "b", "beta": 2, "shared": 5}
    }


def test_a_partial_object_merges_into_the_stored_variant() -> None:
    stored: Json = {"choice": {"kind": "a", "shared": 5, "alpha": 1}}
    assert target(CHOOSING, {"choice": {"alpha": 2}}, stored) == {
        "choice": {"kind": "a", "shared": 5, "alpha": 2}
    }


class _Wired(VcoModel):
    kind_: Annotated[Literal["w"], Alias("kind")] = "w"
    shared: int = 0
    port: int = 0


class _Radio(VcoModel):
    kind_: Annotated[Literal["r"], Alias("kind")] = "r"
    shared: int = 0
    pass_word: Annotated[str, Secret()] = ""


class _Port(VcoModel):
    port: Annotated[_Wired | _Radio | MISSING, ModelField(discriminator="kind_")] = (
        MISSING
    )


def _by_keys(value: Any) -> str:
    if isinstance(value, dict) and "port" in value:
        return "w"
    return "r" if isinstance(value, dict) else value.kind_


_PluggedPort = Annotated[
    Annotated[_Wired, Tag("w")] | Annotated[_Radio, Tag("r")],
    Discriminator(_by_keys),
]


class _Plugged(VcoModel):
    port: _PluggedPort | MISSING = MISSING


def test_a_tag_given_by_attribute_name_changes_the_kind() -> None:
    stored: Json = {"port": {"kind": "r", "shared": 5, "passWord": "x"}}
    document: Json = {"port": {"kind_": "w", "port": 2}}
    assert target(schema_of(_Port), document, stored) == {
        "port": {"kind": "w", "port": 2, "shared": 5}
    }


def test_a_key_only_another_kind_has_changes_the_kind() -> None:
    stored: Json = {"port": {"kind": "r", "shared": 5, "passWord": "x"}}
    assert target(schema_of(_Plugged), {"port": {"port": 2}}, stored) == {
        "port": {"port": 2, "shared": 5}
    }


def test_a_field_that_goes_with_the_old_kind_is_not_a_place_of_its_own() -> None:
    stored: Json = {"port": {"kind": "r", "shared": 5, "passWord": "x"}}
    document: Json = {"port": {"kind_": "w", "pass_word": "x"}}
    found = stated(schema_of(_Port), document, stored, Scope())
    port = Path((FieldStep("port"),))
    assert found.says(port)
    assert port.child(FieldStep("passWord")) not in found.places | found.consequences


def test_a_field_only_the_old_kind_has_given_as_held_goes_with_it() -> None:
    stored: Json = {"port": {"kind": "r", "shared": 5, "passWord": "x"}}
    root = schema_of(_Port)
    for given in ("x", MASK):
        document: Json = {"port": {"kind_": "w", "pass_word": given}}
        assert target(root, document, stored) == {"port": {"kind": "w", "shared": 5}}
    error = refused(root, {"port": {"kind_": "w", "pass_word": "y"}}, stored)
    assert error.rule == "unknown_key"


def _stateful() -> tuple[str, str, str]:
    return (
        wire(FIREWALL, "stateful_firewall_enabled"),
        wire(FIREWALL, "stateful_firewall_settings"),
        wire(FIREWALL, "stateful_firewall_settings_v6"),
    )


def test_a_firewall_root_value_is_taken_over_alone() -> None:
    enabled, settings, settings_v6 = _stateful()
    timeouts: Json = {"udpFlowTimeout": 300}
    profile: Json = {enabled: False, settings: timeouts, settings_v6: timeouts}
    reading = read(FIREWALL, {enabled: True}, {}, ctx=edge(profile))
    assert reading.value == {enabled: True}
    found = stated(FIREWALL, {enabled: True}, {}, EDGE_FW)
    assert found.states(at(enabled))
    assert not any(found.states(at(w)) for w in (settings, settings_v6))


def test_a_firewall_root_value_at_the_profiles_is_taken_over() -> None:
    enabled, settings, settings_v6 = _stateful()
    profile: Json = {enabled: True, settings: {}, settings_v6: {}}
    assert target(FIREWALL, {enabled: True}, {}, ctx=edge(profile)) == {enabled: True}


def test_null_on_one_firewall_key_inherits_that_key_alone() -> None:
    enabled, settings, settings_v6 = _stateful()
    stored: Json = {enabled: True, settings: {}, settings_v6: {}}
    reading = read(FIREWALL, {settings_v6: None}, stored, ctx=edge({}))
    assert reading.value == {enabled: True, settings: {}}
    found = stated(FIREWALL, {settings_v6: None}, stored, EDGE_FW)
    assert found.states(at(settings_v6))
    assert not any(found.states(at(w)) for w in (enabled, settings))


def test_an_unconverted_field_reads_as_a_plain_field_on_both_layers() -> None:
    inbound = wire(FIREWALL, "inbound")
    stored: Json = {inbound: [{"name": "x"}]}
    for scope in (PROFILE_FW, EDGE_FW):
        changed = target(FIREWALL, {inbound: []}, stored, ctx=Context(scope=scope))
        assert is_dict(changed)
        assert changed[inbound] == []


def test_at_nests_the_document() -> None:
    s = qos({"name": "Web"})
    where = 'segments["Global Segment"].rules[Web]'
    ctx = Context(scope=PROFILE_QOS)
    nested = nest(address(QOS, where), {"name": "Web2"})
    result = target(QOS, {"name": "Web2"}, s, at=where, ctx=ctx)
    assert result == target(QOS, nested, s, ctx=ctx)
    assert result == qos({"name": "Web2"})


class _Half(VcoModel):
    a: int = 0


_PRESENT = Layering("inheritable", Presence(null_inherits=True))
_HELD = Layering("inheritable", Presence(null_inherits=True, profile_base=True))


class _NullAnchor(Layered[L]):
    first: Annotated[
        Inheritable[_Half], _PRESENT, Member("pair"), Default(factory=_Half)
    ] = ModelField(default=...)
    second: Annotated[
        Inheritable[_Half | None],
        _HELD,
        Member("pair", anchor=True),
        Default(None),
    ] = ModelField(default=...)


def test_a_group_whose_anchor_runs_null_cannot_be_made_local() -> None:
    root = schema_of(_NullAnchor[Edge])
    ctx = Context(Scope("edge"), profile={"first": {"a": 2}, "second": None})
    doc: Json = {"first": {"a": 9}, "second": {"a": 3}}
    error = refused(root, doc, {}, ctx=ctx)
    assert (error.rule, error.path) == ("layer", at("second"))


def test_a_number_written_as_text_reads_as_the_number_its_field_holds() -> None:
    count = PROBE.field("count").wire
    note = PROBE.field("note").wire
    assert target(PROBE, {count: "8443"}, {count: 0}) == {count: 8443}
    assert target(PROBE, {note: "7"}, {}) == {note: "7"}
    stored: Json = {count: 7}
    assert target(PROBE, {count: "7"}, stored) is stored


class _Loose(VcoModel):
    both: int | None | MISSING = MISSING


class _LooseHolder(VcoModel):
    sub: _Loose | MISSING = MISSING


def test_null_sets_null_in_every_stored_state_of_a_field_with_no_default() -> None:
    root = schema_of(_Loose)
    assert target(root, {"both": None}, {"both": 5}) == {"both": None}
    held: Json = {"both": None}
    assert target(root, {"both": None}, held) is held
    assert target(root, {"both": None}, {}) == {"both": None}
    built = target(schema_of(_LooseHolder), {"sub": {"both": None}}, {})
    assert built == {"sub": {"both": None}}


class _Holder(VcoModel):
    probe: _Probe = ModelField(default_factory=_Probe)


HOLDER = schema_of(_Holder)


def test_an_exact_object_drops_what_it_does_not_state_and_keeps_server_owned() -> None:
    stored: Json = {"probe": {"count": 3, "note": "n", "stamp": "s", "extra": 1}}
    doc: Json = {"probe": {"_exact": {"someValue": 2}}}
    found = read_document(HOLDER, doc, stored).value
    assert found == {"probe": {"stamp": "s", "extra": 1, "someValue": 2}}


def test_an_exact_object_equal_to_the_stored_one_plans_nothing() -> None:
    stored: Json = {"probe": {"count": 3, "stamp": "s"}}
    doc: Json = {"probe": {"_exact": {"count": 3}}}
    reading = read_document(HOLDER, doc, stored)
    assert plan_edits(HOLDER, stored, reading, UNSCOPED) == ()


@pytest.mark.parametrize(
    "stored", [{}, {"services": {"ssh": {"enabled": False}, "loggingEnabled": True}}]
)
def test_an_exact_object_on_an_inheritable_edge_field_reads_its_body_over_the_default(
    stored: Json,
) -> None:
    profile: Json = {"services": {"loggingEnabled": True, "ssh": {"enabled": True}}}
    doc: Json = {"services": {"_exact": {"loggingEnabled": False}}}
    ctx = Context(EDGE_FW, profile=profile)
    found = read_document(FIREWALL, doc, stored, ctx=ctx).value
    assert is_dict(found)
    assert found["services"] == {**SERVICES_DEFAULT, "loggingEnabled": False}


_BGP_SEGMENT: Json = {
    "segmentId": 0,
    "name": "Global Segment",
    "segmentLogicalId": "x",
}
_BGP_DOC: Json = {
    "segments": {
        "Global Segment": {"bgp": {"_exact": {"enabled": True, "filters": {"f1": {}}}}}
    }
}


def _bgp(filters: list[Json], **flags: bool) -> Json:
    bgp: Json = {"enabled": True, "filters": filters, **flags}
    return {"segments": [{"segment": _BGP_SEGMENT, "bgp": bgp}]}


def test_an_item_named_under_an_exact_object_keeps_its_id_when_read_again() -> None:
    ctx = Context(EDGE_DS)
    s: Json = {"segments": [{"segment": _BGP_SEGMENT, "bgp": {"enabled": True}}]}
    first = read_document(DEVICE, _BGP_DOC, s, ctx=ctx)
    t = apply(DEVICE, plan_edits(DEVICE, s, first, EDGE_DS), s, EDGE_DS)
    again = read_document(DEVICE, _BGP_DOC, t, ctx=ctx)
    assert plan_edits(DEVICE, t, again, EDGE_DS) == ()


def test_an_exact_object_composed_over_a_null_adds_by_name_and_applies_again() -> None:
    ctx = Context(EDGE_DS)
    s: Json = {"segments": [{"segment": _BGP_SEGMENT, "bgp": {"enabled": True}}]}
    cleared: Json = {"segments": {"Global Segment": {"bgp": None}}}
    added: Json = {"enabled": True, "filters": {"f1": {"_op": "add"}}}
    d = compose(DEVICE, cleared, {"segments": {"Global Segment": {"bgp": added}}})
    first = read_document(DEVICE, d, s, ctx=ctx)
    t = apply(DEVICE, plan_edits(DEVICE, s, first, EDGE_DS), s, EDGE_DS)
    again = read_document(DEVICE, d, t, ctx=ctx)
    assert plan_edits(DEVICE, t, again, EDGE_DS) == ()


def test_an_exact_object_replaces_the_item_it_names_and_removes_the_others() -> None:
    f1: Json = {"name": "f1", "id": "id-1", "rules": [{"action": {}}]}
    f2: Json = {"name": "f2", "id": "id-2"}
    found = read_document(DEVICE, _BGP_DOC, _bgp([f1, f2]), ctx=Context(EDGE_DS))
    assert found.value == _bgp([{"name": "f1", "id": "id-1"}], override=True)


def test_an_empty_exact_object_on_an_inheritable_edge_field_is_its_default() -> None:
    profile: Json = {"services": {"loggingEnabled": False}}
    stored: Json = {"services": {"loggingEnabled": True}}
    doc: Json = {"services": {"_exact": {}}}
    ctx = Context(EDGE_FW, profile=profile)
    found = read_document(FIREWALL, doc, stored, ctx=ctx).value
    assert is_dict(found)
    assert found["services"] == SERVICES_DEFAULT
