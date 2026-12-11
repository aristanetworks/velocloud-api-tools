import uuid
from typing import Any

import pytest
from pyvelo.client.models.configuration import DeviceSettingsData, WanData
from pyvelo.engine.document import (
    Context,
    DocumentError,
    Reading,
    named,
    parse_owned,
    plan_edits,
    read_document,
    target,
)
from pyvelo.engine.json import Json, copy_json, is_dict, is_list, same_json
from pyvelo.engine.owned import Owns
from pyvelo.engine.paths import EntryStep, FieldStep, ItemStep, Path
from pyvelo.engine.places import Scope
from pyvelo.engine.schema import MODULE_ROOTS, Field, Map, Object, schema_of
from pyvelo.engine.secrets import MASK, is_secret
from pyvelo.engine.stated import stated

from .document_support import (
    EDGE_FW,
    FIREWALL,
    PROFILE_QOS,
    QOS,
    RULES,
    profile_for,
    qos,
    rules_of,
)
from .schema_support import reachable_classes
from .test_target_lists import body, names_of, rule

WAN = schema_of(WanData)
EDGE_WAN = Scope(layer="edge", module="WAN")
SYSLOG = FIREWALL.field("syslog_forwarding").wire
SERVICES = FIREWALL.field("services").wire
OWNED_RULES = (parse_owned("segments[*].rules", QOS),)


def read(root: Object, document: Any, stored: Json, **kwargs: Any) -> Reading:
    document_before = copy_json(document)
    stored_before = copy_json(stored)
    try:
        return read_document(root, document, stored, **kwargs)
    finally:
        assert same_json(document, document_before)
        assert same_json(stored, stored_before)


def refused_owns(text: str) -> DocumentError:
    with pytest.raises(DocumentError) as caught:
        _ = parse_owned(text, FIREWALL, "edge")
    return caught.value


def edge(profile: Json) -> Context:
    return Context(scope=EDGE_FW, profile=profile)


def at(*wires: str) -> Path:
    return Path(tuple(FieldStep(w) for w in wires))


def keys_in(value: Json) -> set[str]:
    if is_dict(value):
        return set(value) | {k for v in value.values() for k in keys_in(v)}
    if is_list(value):
        return {k for v in value for k in keys_in(v)}
    return set()


def _object_map() -> tuple[Object, Field]:
    return next(
        (schema_of(cls), field)
        for cls in reachable_classes(tuple(MODULE_ROOTS.values()))
        for field in schema_of(cls).fields
        if isinstance(field.node, Map)
        and isinstance(field.node.value, Object)
        and {f.wire for f in field.node.value.fields if f.required} == {"cidrIp"}
    )


def _secret_holder() -> tuple[Object, Field]:
    return next(
        (schema_of(cls), field)
        for cls in reachable_classes(tuple(MODULE_ROOTS.values()))
        for field in schema_of(cls).fields
        if is_secret(field)
    )


def test_an_owned_list_unstated_is_emptied() -> None:
    stored = qos(rule("Web"))
    reading = read(QOS, {}, stored, owns=OWNED_RULES, ctx=Context(PROFILE_QOS))
    assert rules_of(reading.value) == []
    _held(QOS, Context(PROFILE_QOS), {}, stored, owns=OWNED_RULES)


def test_an_owned_list_keeps_only_what_is_named() -> None:
    stored = qos(rule("Web"), rule("Mail"))
    document: Json = {"segments": {"Global Segment": {"rules": {"Mail": {}}}}}
    reading = read(QOS, document, stored, owns=OWNED_RULES, ctx=Context(PROFILE_QOS))
    assert names_of(reading.value) == ["Mail"]


def test_an_owned_list_value_is_that_list() -> None:
    stored = qos(rule("Web"), rule("Mail"))
    document: Json = {"segments": [{"segment": {"name": "Global Segment"}}]}
    reading = read(QOS, document, stored, owns=OWNED_RULES, ctx=Context(PROFILE_QOS))
    assert rules_of(reading.value) == []


def test_an_owned_inheritable_unstated_inherits() -> None:
    owns = (parse_owned(SYSLOG, FIREWALL),)
    reading = read(FIREWALL, {}, {SYSLOG: True}, owns=owns, ctx=edge({}))
    assert reading.value == {}
    _held(FIREWALL, edge({}), {}, {SYSLOG: True}, owns=owns)
    assert not stated(FIREWALL, {}, {SYSLOG: True}, EDGE_FW).states(at(SYSLOG))


def test_an_owned_inheritable_stated_with_the_profile_values_is_taken_over() -> None:
    owns = (parse_owned(SERVICES, FIREWALL),)
    profile: Json = {SERVICES: {"loggingEnabled": True}}
    document: Json = {SERVICES: {"loggingEnabled": True}}
    reading = read(FIREWALL, document, {}, owns=owns, ctx=edge(profile))
    assert is_dict(reading.value)
    services = reading.value[SERVICES]
    assert is_dict(services)
    assert services["loggingEnabled"] is True


def test_an_owned_inheritable_stated_merges_into_its_default() -> None:
    owns = (parse_owned(SERVICES, FIREWALL),)
    profile: Json = {SERVICES: {"loggingEnabled": True}}
    stored: Json = {SERVICES: {"loggingEnabled": True, "ssh": {"enabled": True}}}
    document: Json = {SERVICES: {"ssh": {"enabled": True}}}
    unowned = read(FIREWALL, document, stored, ctx=edge(profile)).value
    owned = read(FIREWALL, document, stored, owns=owns, ctx=edge(profile)).value
    assert unowned is stored
    assert is_dict(owned)
    services = owned[SERVICES]
    assert is_dict(services)
    assert services["loggingEnabled"] is False
    assert services["ssh"] == {"enabled": True, "allowSelectedIp": []}


def _held(
    root: Object, ctx: Context, document: Json, stored: Json, owns: Owns = ()
) -> None:
    reading = read(root, document, stored, owns=owns, ctx=ctx)
    edits = plan_edits(root, stored, reading, ctx.scope)
    assert edits
    found = stated(root, document, stored, ctx.scope)
    assert found.unheld(edits, owns) == []


def test_stated_holds_every_edit() -> None:
    stored = qos(rule("Web"), rule("Mail"), rule("Old"))
    ctx = Context(PROFILE_QOS)
    items: Json = {
        "segments": {
            "Global Segment": {
                "rules": {
                    "Web": {"name": "Web2"},
                    "Old": {"_op": "delete"},
                    "Mail": {"_position": "last"},
                    "New": body(_position="first"),
                }
            }
        }
    }
    _held(QOS, ctx, items, stored)
    mail: Json = {"segments": {"Global Segment": {"rules": {"Mail": {}}}}}
    _held(QOS, ctx, mail, stored, owns=OWNED_RULES)
    listed: Json = {
        "segments": [
            {"segment": {"name": "Global Segment"}, "rules": [rule("Mail"), rule("X")]}
        ]
    }
    _held(QOS, ctx, listed, stored)
    enabled = FIREWALL.field("stateful_firewall_enabled").wire
    settings = FIREWALL.field("stateful_firewall_settings").wire
    settings_v6 = FIREWALL.field("stateful_firewall_settings_v6").wire
    profile: Json = {enabled: False, settings: {}, settings_v6: {}}
    owns = (parse_owned(SYSLOG, FIREWALL),)
    _held(FIREWALL, edge(profile), {enabled: True}, {SYSLOG: True}, owns=owns)


def test_named_leaves_out_a_null_its_field_cannot_take() -> None:
    root = schema_of(DeviceSettingsData)
    scope = Scope("profile", "deviceSettings")
    gateway: Json = {"logicalId": "g1", "ipsecDetail": None}
    hand_off: Json = {"gatewayList": [gateway], "override": True}
    segment: Json = {"segment": {"name": "b"}, "handOffGateways": hand_off}
    stored: Json = {"segments": [segment]}
    ctx = Context(scope, profile=profile_for(scope))
    out = named(root, stored, scope, profile=ctx.profile)
    assert "ipsec_detail" not in keys_in(out)
    reading = read_document(root, out, stored, ctx=ctx)
    assert plan_edits(root, stored, reading, scope) == ()


_NETWORK: Json = {"name": "n", "vlanId": 5, "description": None}
_NULL_STORED: list[tuple[str, Json, str]] = [
    ("deviceSettings", {"lan": {"networks": [_NETWORK]}}, "description"),
    (
        "deviceSettings",
        {"lan": {"management": {"cidrIp": None, "cidrPrefix": 32}}},
        "cidr_ip",
    ),
    (
        "firewall",
        {"services": {"console": {"enabled": True, "ruleLogicalId": None}}},
        "rule_logical_id",
    ),
]


@pytest.mark.parametrize(
    ("module", "stored", "attr"), _NULL_STORED, ids=[n[2] for n in _NULL_STORED]
)
def test_a_stored_null_in_a_never_null_field_reads_and_plans_no_edit(
    module: str, stored: Json, attr: str
) -> None:
    root = schema_of(DeviceSettingsData) if module == "deviceSettings" else FIREWALL
    scope = Scope("edge", module)
    ctx = Context(scope, profile=profile_for(scope))
    out = named(root, stored, scope, profile=ctx.profile)
    assert attr not in keys_in(out)
    reading = read_document(root, out, stored, ctx=ctx)
    assert plan_edits(root, stored, reading, scope) == ()


def test_named_uses_attributes() -> None:
    out = named(QOS, qos({"name": "Web", "ruleLogicalId": "a"}), PROFILE_QOS)
    keys = keys_in(out)
    assert "ruleLogicalId" not in keys
    assert "segment" in keys
    fields = [f for cls in reachable_classes((QOS.cls,)) for f in schema_of(cls).fields]
    wires = {f.wire for f in fields} - {f.attr for f in fields}
    assert not keys & wires


def test_named_masks_a_secret() -> None:
    root, secret = _secret_holder()
    out = named(root, {secret.wire: "hunter2"}, Scope())
    assert out == {"_form": "complete", secret.attr: MASK}


def test_named_drops_unknown_keys() -> None:
    assert named(QOS, {"__other": {"a": [1]}, "x": 1}, PROFILE_QOS) == {
        "_form": "complete"
    }


def test_the_export_of_unknown_keys_plans_nothing() -> None:
    s = qos(rule("Web", extra=1))
    assert is_dict(s)
    s["__other"] = {"a": [1]}
    document = named(QOS, s, PROFILE_QOS)
    reading = read_document(QOS, document, s, ctx=Context(PROFILE_QOS))
    assert plan_edits(QOS, s, reading, PROFILE_QOS) == ()


def test_stated_leaves_out_an_untouched_sibling() -> None:
    stored = qos(rule("Web"), rule("Mail"))
    document: Json = {
        "segments": {
            "Global Segment": {"rules": {"Web": {"match": {"dip": "192.0.2.1"}}}}
        }
    }
    reading = read_document(QOS, document, stored, ctx=Context(PROFILE_QOS))
    assert plan_edits(QOS, stored, reading, PROFILE_QOS)
    found = stated(QOS, document, stored, PROFILE_QOS)
    mail = RULES.child(ItemStep("Mail"))
    web = RULES.child(ItemStep("Web")).child(FieldStep("match"))
    assert found.states(web.child(FieldStep("dip")))
    assert not found.states(mail)
    assert mail not in found.items


def test_an_owned_place_below_an_inheritable_is_refused_on_an_edge() -> None:
    text = f"{SERVICES}.ssh.allowSelectedIp"
    error = refused_owns(text)
    assert error.rule == "owns_place"
    assert parse_owned(text, FIREWALL, "profile")
    assert parse_owned(SERVICES, FIREWALL, "edge")


def test_named_keeps_a_server_owned_key() -> None:
    link_id = str(uuid.UUID(int=7))
    stored: Json = {
        "links": [
            {
                "internalId": link_id,
                "addressingVersion": "IPv4",
                "type": "WIRED",
                "name": "Link 1",
            }
        ]
    }
    out = named(WAN, stored, EDGE_WAN)
    assert out == {
        "_form": "complete",
        "links": [
            {
                "internal_id": link_id,
                "addressing_version": "IPv4",
                "name": "Link 1",
            }
        ],
    }
    reading = read(WAN, out, stored, ctx=Context(EDGE_WAN))
    assert plan_edits(WAN, stored, reading, EDGE_WAN) == ()


def test_the_export_plans_nothing() -> None:
    s = qos(rule("Web", ruleLogicalId="a"), rule("Web", ruleLogicalId="b"))
    document = named(QOS, s, PROFILE_QOS)
    reading = read_document(QOS, document, s, ctx=Context(PROFILE_QOS))
    assert plan_edits(QOS, s, reading, PROFILE_QOS) == ()


def test_an_owned_firewall_key_covers_only_itself() -> None:
    enabled = FIREWALL.field("stateful_firewall_enabled").wire
    settings = FIREWALL.field("stateful_firewall_settings").wire
    settings_v6 = FIREWALL.field("stateful_firewall_settings_v6").wire
    owns = (parse_owned(settings_v6, FIREWALL),)
    stored: Json = {enabled: True, settings: {"udpFlowTimeout": 1}, settings_v6: {}}
    profile: Json = {enabled: False, settings: {"udpFlowTimeout": 9}, settings_v6: {}}
    reading = read(FIREWALL, {}, stored, owns=owns, ctx=edge(profile))
    assert reading.value == {enabled: True, settings: {"udpFlowTimeout": 1}}


def test_a_map_the_document_creates_states_its_entries_whole() -> None:
    root, field = _object_map()
    stored: Json = {}
    document: Json = {field.wire: {"d": {"cidrIp": "10.0.0.1"}}}
    found = stated(root, document, stored, Scope())
    assert found.states(at(field.wire).child(EntryStep("d")))
    assert not found.states(at(field.wire).child(EntryStep("e")))
    _held(root, Context(), document, stored)


def test_a_map_of_plain_values_states_only_its_entries() -> None:
    link_id = str(uuid.UUID(int=7))
    link: Json = {
        "internalId": link_id,
        "addressingVersion": "IPv4",
        "type": "WIRED",
        "name": "Link 1",
        "privateNetwork": {"a": 1},
    }
    stored: Json = {"links": [link]}
    document: Json = {"links": {f"{link_id},IPv4": {"privateNetwork": {"b": 2}}}}
    links = WAN.field("links").wire
    assert not stated(WAN, document, stored, EDGE_WAN).states(at(links))
    _held(WAN, Context(EDGE_WAN), document, stored)


def test_an_owned_place_below_an_inheritable_is_refused_in_an_edge_reading() -> None:
    owns = (parse_owned(f"{SERVICES}.ssh.allowSelectedIp", FIREWALL),)
    with pytest.raises(DocumentError) as caught:
        _ = target(FIREWALL, {}, {}, owns=owns, ctx=edge({}))
    assert caught.value.rule == "owns_place"
    profile = Context(Scope(layer="profile", module="firewall"))
    stored: Json = {}
    assert target(FIREWALL, {}, stored, owns=owns, ctx=profile) is stored
