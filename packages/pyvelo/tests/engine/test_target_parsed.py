import inspect
from dataclasses import replace
from itertools import count
from typing import Annotated, Literal

import pytest
from hypothesis import given
from pydantic import MISSING
from pydantic import Field as ModelField
from pyvelo.client.models.configuration.device_settings.segment import SegmentDns
from pyvelo.core import Alias, KeyField, Secret, VcoModel
from pyvelo.engine import reading
from pyvelo.engine.document import (
    Context,
    DocumentError,
    Note,
    Reading,
    nest,
    read_document,
)
from pyvelo.engine.grammar import parse, unparse
from pyvelo.engine.json import Json, copy_json
from pyvelo.engine.owned import AnyItem, OwnedPattern, Owns
from pyvelo.engine.parsed import Parsed
from pyvelo.engine.paths import AtStep, EntryStep, FieldStep, ItemStep, Path
from pyvelo.engine.places import Scope
from pyvelo.engine.reading import read_parsed
from pyvelo.engine.records import DEFAULT_REPLACES_PROFILE, DocumentRule
from pyvelo.engine.schema import Object, schema_of
from pyvelo.engine.secrets import MASK

from .document_support import (
    EDGE_FW,
    EDGE_QOS,
    FIREWALL,
    PROFILE_FW,
    PROFILE_QOS,
    QOS,
    RULES,
    built_rule,
    qos,
)
from .laws import judged
from .strategies import PROPERTY_SETTINGS
from .test_document_laws import Case, cases_with_patch

SYSLOG = FIREWALL.field("syslog_forwarding").wire
SERVICES = FIREWALL.field("services").wire
ENABLED = FIREWALL.field("stateful_firewall_enabled").wire
SERVICES_DEFAULT: dict[str, Json] = {
    "loggingEnabled": False,
    "ssh": {"enabled": False, "allowSelectedIp": []},
    "snmp": {"enabled": False, "allowSelectedIp": []},
    "localUi": {"enabled": False, "allowSelectedIp": [], "portNumber": 80},
    "console": {"enabled": False},
    "post": {"enabled": False},
}
SSH_FROM_DEFAULT: tuple[Note, ...] = (
    Note(
        Path((FieldStep(SERVICES),)),
        "default_replaces_profile",
        ("ssh.enabled",),
        DEFAULT_REPLACES_PROFILE,
    ),
)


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


PORT = schema_of(_Port)
PROFILE: Json = {SYSLOG: True, SERVICES: {"ssh": {"enabled": True}}}


def _at(*steps: FieldStep | ItemStep | AtStep | EntryStep) -> Path:
    return Path(steps)


def _wires(*wires: str) -> tuple[Path, ...]:
    return tuple(_at(FieldStep(wire)) for wire in wires)


GLOBAL = (FieldStep("segments"), ItemStep("Global Segment"))
RULES_AT = (*GLOBAL, FieldStep("rules"))
PORT_STORED: Json = {"port": {"kind": "r", "shared": 5, "passWord": "x"}}
PORT_READ = Reading(
    {"port": {"kind": "w", "shared": 5}},
)

SAMPLES: list[tuple[Object, Context, Json, Json, Reading]] = [
    (
        FIREWALL,
        Context(PROFILE_FW),
        {SYSLOG: {"_pin": True}},
        {},
        Reading({SYSLOG: True}, pins=_wires(SYSLOG)),
    ),
    (
        FIREWALL,
        Context(EDGE_FW, profile=PROFILE),
        {SYSLOG: {"_pin": True}},
        {},
        Reading({SYSLOG: True}, pins=_wires(SYSLOG)),
    ),
    (
        FIREWALL,
        Context(EDGE_FW, profile=PROFILE),
        {SYSLOG: None},
        {SYSLOG: False},
        Reading({}),
    ),
    (
        FIREWALL,
        Context(EDGE_FW, profile=PROFILE),
        {SYSLOG: None},
        {},
        Reading({}),
    ),
    (
        FIREWALL,
        Context(EDGE_FW, profile=PROFILE),
        {SERVICES: {}},
        {},
        Reading({SERVICES: SERVICES_DEFAULT}, notes=SSH_FROM_DEFAULT),
    ),
    (
        FIREWALL,
        Context(EDGE_FW, profile=PROFILE),
        {SERVICES: {"loggingEnabled": True}},
        {},
        Reading(
            {SERVICES: {**SERVICES_DEFAULT, "loggingEnabled": True}},
            notes=SSH_FROM_DEFAULT,
        ),
    ),
    (
        FIREWALL,
        Context(EDGE_FW, profile={ENABLED: False}),
        {ENABLED: True},
        {},
        Reading({ENABLED: True}),
    ),
    (
        FIREWALL,
        Context(EDGE_FW),
        {ENABLED: None},
        {ENABLED: True},
        Reading(
            {},
        ),
    ),
    (
        QOS,
        Context(PROFILE_QOS),
        {"segments": {}},
        qos({"name": "Web"}),
        Reading(qos({"name": "Web"})),
    ),
    (
        QOS,
        Context(EDGE_QOS),
        nest(RULES, {"Web": {"name": "Web2"}}),
        qos({"name": "Web"}),
        Reading(
            qos({"name": "Web2"}),
            notes=(Note(_at(*RULES_AT, ItemStep("Web")), "not_idempotent"),),
        ),
    ),
    (
        PORT,
        Context(),
        {"port": {"kind_": "w", "pass_word": "x"}},
        PORT_STORED,
        PORT_READ,
    ),
    (
        PORT,
        Context(),
        {"port": {"kind_": "w", "pass_word": MASK}},
        PORT_STORED,
        PORT_READ,
    ),
]


@pytest.mark.parametrize("sample", range(len(SAMPLES)))
def test_read_parsed_reads_as_c3_read_a_document(sample: int) -> None:
    root, ctx, document, stored, expected = SAMPLES[sample]
    parsed = parse(root, document, ctx.scope)
    assert read_parsed(parsed, stored, ctx=ctx) == expected
    assert read_document(root, document, stored, ctx=ctx) == expected


def test_a_form_parsed_under_another_scope_is_refused() -> None:
    parsed = parse(FIREWALL, {SYSLOG: True}, EDGE_FW)
    with pytest.raises(TypeError):
        _ = read_parsed(parsed, {}, ctx=Context(PROFILE_FW))
    with pytest.raises(TypeError):
        _ = read_parsed(parse(FIREWALL, {}, None), {}, ctx=Context(PROFILE_FW))


def test_a_pinned_null_that_reads_as_inherit_is_refused_when_read() -> None:
    ctx = Context(EDGE_FW, profile=PROFILE)
    parsed = parse(FIREWALL, {SYSLOG: {"_pin": None}}, ctx.scope)
    with pytest.raises(DocumentError) as raised:
        _ = read_parsed(parsed, {}, ctx=ctx)
    assert (raised.value.rule, raised.value.path) == (
        "null_refused",
        Path((FieldStep(SYSLOG),)),
    )


ACTION: Json = {
    "edge2EdgeRouteAction": {},
    "edge2DataCenterRouteAction": {},
    "edge2CloudRouteAction": {},
    "QoS": {},
}


def _rule(name: str, **extra: Json) -> dict[str, Json]:
    return {"name": name, "match": {}, "action": copy_json(ACTION), **extra}


def _body(**extra: Json) -> dict[str, Json]:
    return {"match": {}, "action": copy_json(ACTION), **extra}


class _Hop(VcoModel):
    dest: str
    prefix: int | str
    cost: int = 0


class _Hops(VcoModel):
    hops: Annotated[list[_Hop], KeyField("dest", "prefix")] = ModelField(
        default_factory=list
    )


class _Entries(VcoModel):
    by_name: dict[str, _Hop] = ModelField(default_factory=dict)


class _Grid(VcoModel):
    rows: list[list[_Hop]] = ModelField(default_factory=list)


class _Names(VcoModel):
    names: list[str] = ModelField(default_factory=list)


HOPS = schema_of(_Hops)
ENTRIES = schema_of(_Entries)
GRID = schema_of(_Grid)
NAMES = schema_of(_Names)
DNS = schema_of(SegmentDns)
DNS_PROFILE = Context(Scope("profile", "deviceSettings"))
HOP: Json = {"dest": "d", "prefix": 1, "cost": 0}
GRID_ROWS: Json = {
    "rows": [
        [{"dest": "d", "bogus": 1, "_op": "x"}],
        {"k": {"_op": "move"}, "_pin": 2},
    ]
}
OWNED_RULES = OwnedPattern((FieldStep("segments"), AnyItem(), FieldStep("rules")))
OWNED_HOP = OwnedPattern((FieldStep("byName"), EntryStep("a"), FieldStep("cost")))
NO_OWNS: Owns = ()

type Expected = Reading | tuple[DocumentRule, Path, dict[str, Json]]

LIST_SAMPLES: list[tuple[Object, Context, Json, Json, Owns, Expected | None]] = [
    (
        QOS,
        Context(PROFILE_QOS),
        nest(RULES, [_rule("Web"), _rule("Mail")]),
        qos(_rule("Web")),
        NO_OWNS,
        Reading(
            qos(_rule("Web"), built_rule(_rule("Mail"))),
        ),
    ),
    (
        QOS,
        Context(PROFILE_QOS),
        nest(RULES, [{"name": "Web"}]),
        qos(_rule("Web", ruleLogicalId="a", __x=1), _rule("Mail")),
        NO_OWNS,
        Reading(
            qos(_rule("Web", ruleLogicalId="a", __x=1)),
        ),
    ),
    (
        QOS,
        Context(PROFILE_QOS),
        nest(
            RULES,
            {
                "C": {"_position": "first"},
                "D": {"_op": "add", "_position": {"before": "B"}, **_body()},
            },
        ),
        qos(_rule("A"), _rule("B"), _rule("C")),
        NO_OWNS,
        Reading(
            qos(_rule("C"), _rule("A"), built_rule(_rule("D")), _rule("B")),
        ),
    ),
    (
        QOS,
        Context(PROFILE_QOS),
        nest(
            RULES,
            {"A": {"_position": "last"}, "C": {"_op": "add", **_body()}},
        ),
        qos(_rule("A"), _rule("B")),
        NO_OWNS,
        Reading(
            qos(_rule("B"), built_rule(_rule("C")), _rule("A")),
        ),
    ),
    (
        QOS,
        Context(PROFILE_QOS),
        nest(
            RULES,
            {
                "A": {"_op": "add", **_body()},
                "B": {"_op": "add", "_position": {"after": "A"}, **_body()},
            },
        ),
        qos(_rule("Web")),
        NO_OWNS,
        Reading(
            qos(_rule("Web"), built_rule(_rule("A")), built_rule(_rule("B"))),
        ),
    ),
    (
        QOS,
        Context(PROFILE_QOS),
        nest(
            RULES,
            {"New": _body(_position={"after": "Mail"}), "Mail": {"_position": "first"}},
        ),
        qos(_rule("Web"), _rule("Mail")),
        NO_OWNS,
        Reading(
            qos(_rule("Mail"), built_rule(_rule("New")), _rule("Web")),
        ),
    ),
    (
        QOS,
        Context(PROFILE_QOS),
        nest(RULES, {"Webb": {"_op": "delete"}}),
        qos(_rule("Web")),
        NO_OWNS,
        Reading(
            qos(_rule("Web")),
            notes=(
                Note(_at(*RULES_AT, ItemStep("Webb")), "nothing_to_delete", ("Web",)),
            ),
        ),
    ),
    (
        QOS,
        Context(PROFILE_QOS),
        nest(RULES, {"Web": {"_op": "delete"}}),
        qos(_rule("Web"), _rule("Mail")),
        NO_OWNS,
        Reading(qos(_rule("Mail"))),
    ),
    (
        QOS,
        Context(PROFILE_QOS),
        nest(RULES, {"+": {"_op": "add", **_rule("New")}}),
        qos(_rule("Web")),
        NO_OWNS,
        Reading(
            qos(_rule("Web"), built_rule(_rule("New"))),
            notes=(Note(_at(*RULES_AT, ItemStep("+")), "not_idempotent"),),
        ),
    ),
    (
        QOS,
        Context(PROFILE_QOS),
        nest(RULES, {"Mail": _body(), "Webb": _body()}),
        qos(_rule("Web")),
        NO_OWNS,
        Reading(
            qos(_rule("Web"), built_rule(_rule("Mail")), built_rule(_rule("Webb"))),
            notes=(Note(_at(*RULES_AT, ItemStep("Webb")), "close_name", ("Web",)),),
        ),
    ),
    (
        QOS,
        Context(PROFILE_QOS),
        nest(RULES, {"#0": {}, "#1": {"_position": "first"}}),
        qos(_rule("Web"), _rule("Mail")),
        NO_OWNS,
        Reading(
            qos(_rule("Mail"), _rule("Web")),
            notes=(
                Note(_at(*RULES_AT, ItemStep("Web")), "not_idempotent"),
                Note(_at(*RULES_AT, ItemStep("Mail")), "not_idempotent"),
            ),
        ),
    ),
    (
        DNS,
        DNS_PROFILE,
        {"backup_provider": {"#0": {"ref": "x"}}},
        {"backupProvider": [{"ref": "x"}, {"ref": "y"}]},
        NO_OWNS,
        Reading(
            {"backupProvider": [{"ref": "x"}, {"ref": "y"}]},
            notes=(
                Note(_at(FieldStep("backupProvider"), AtStep(0)), "not_idempotent"),
            ),
        ),
    ),
    (
        DNS,
        DNS_PROFILE,
        {"backup_provider": [{"ref": "x"}, {"ref": "z"}]},
        {"backupProvider": [{"ref": "x"}, {"ref": "y"}]},
        NO_OWNS,
        Reading(
            {"backupProvider": [{"ref": "x"}, {"ref": "z"}]},
        ),
    ),
    (
        ENTRIES,
        Context(),
        {
            "by_name": {
                "b": {"_op": "add", "dest": "d", "prefix": 2},
                "a": {"_op": "delete"},
                "c": {"cost": 3},
            }
        },
        {"byName": {"a": HOP, "c": HOP}},
        NO_OWNS,
        Reading(
            {
                "byName": {
                    "c": {"dest": "d", "prefix": 1, "cost": 3},
                    "b": {"dest": "d", "prefix": 2},
                }
            },
        ),
    ),
    (
        ENTRIES,
        Context(),
        {"by_name": {"z": {"_op": "delete"}}},
        {"byName": {"a": HOP}},
        NO_OWNS,
        Reading(
            {"byName": {"a": {"dest": "d", "prefix": 1, "cost": 0}}},
            notes=(
                Note(_at(FieldStep("byName"), EntryStep("z")), "nothing_to_delete"),
            ),
        ),
    ),
    (
        ENTRIES,
        Context(),
        {"by_name": {"a": {"cost": 5}, "b": {"dest": "e", "prefix": 3}}},
        {"byName": {"a": HOP}},
        (OWNED_HOP,),
        Reading(
            {
                "byName": {
                    "a": {"dest": "d", "prefix": 1, "cost": 5},
                    "b": {"dest": "e", "prefix": 3},
                }
            },
        ),
    ),
    (
        QOS,
        Context(PROFILE_QOS),
        {},
        qos(_rule("Web")),
        (OWNED_RULES,),
        Reading(qos()),
    ),
    (
        QOS,
        Context(PROFILE_QOS),
        {"segments": {"Global Segment": {"rules": {"Mail": {}}}}},
        qos(_rule("Web"), _rule("Mail")),
        (OWNED_RULES,),
        Reading(qos(_rule("Mail"))),
    ),
    (
        HOPS,
        Context(),
        {"hops": {"d,24": {}}},
        {"hops": []},
        NO_OWNS,
        Reading(
            {"hops": [{"dest": "d", "prefix": 24}]},
        ),
    ),
    (
        HOPS,
        Context(),
        {"hops": {"d,24": {"cost": 5}, "e,1": {"_op": "delete"}}},
        {"hops": [{"dest": "d", "prefix": 24, "cost": 0}]},
        NO_OWNS,
        Reading(
            {"hops": [{"dest": "d", "prefix": 24, "cost": 5}]},
            notes=(
                Note(_at(FieldStep("hops"), ItemStep(("e", 1))), "nothing_to_delete"),
            ),
        ),
    ),
    (
        NAMES,
        Context(),
        {"names": ["a", "b"]},
        {"names": ["a"]},
        NO_OWNS,
        Reading({"names": ["a", "b"]}),
    ),
    (
        NAMES,
        Context(),
        {"names": {"b": {"_position": "first"}}},
        {"names": ["a", "b"]},
        NO_OWNS,
        Reading({"names": ["b", "a"]}),
    ),
    (
        NAMES,
        Context(),
        {"names": [{"_op": "move", "x": {"_pin": 1}}, 5]},
        {"names": [{"_op": "move", "x": {"_pin": 1}}, 5]},
        NO_OWNS,
        Reading(
            {"names": [{"_op": "move", "x": {"_pin": 1}}, 5]},
        ),
    ),
    (
        GRID,
        Context(),
        GRID_ROWS,
        GRID_ROWS,
        NO_OWNS,
        Reading(
            {
                "rows": [
                    [{"dest": "d", "bogus": 1, "_op": "x"}],
                    {"k": {"_op": "move"}, "_pin": 2},
                ]
            },
        ),
    ),
    (
        QOS,
        Context(PROFILE_QOS),
        nest(RULES, {"Web": {"_op": "add"}}),
        qos(_rule("Web")),
        NO_OWNS,
        ("exists", _at(*RULES_AT, ItemStep("Web")), {}),
    ),
    (
        QOS,
        Context(PROFILE_QOS),
        nest(RULES, {"Web": {}}),
        qos(_rule("Web"), _rule("Web")),
        NO_OWNS,
        ("several_items", _at(*RULES_AT, ItemStep("Web")), {"positions": [0, 1]}),
    ),
    (
        QOS,
        Context(PROFILE_QOS),
        nest(RULES, {"Web": 1, "Mail": {"_op": "move"}}),
        qos(_rule("Web")),
        NO_OWNS,
        ("directive", _at(*RULES_AT, ItemStep("Web")), {}),
    ),
    (
        QOS,
        Context(PROFILE_QOS),
        nest(RULES, {"Mail": {"_op": "move"}, "Web": 1}),
        qos(_rule("Web")),
        NO_OWNS,
        ("directive", _at(*RULES_AT, ItemStep("Mail")), {}),
    ),
    (
        QOS,
        Context(PROFILE_QOS),
        nest(RULES, {"Web": {"_position": "middle"}, "Mail": {"_op": "move"}}),
        qos(_rule("Web")),
        NO_OWNS,
        ("directive", _at(*RULES_AT, ItemStep("Web")), {}),
    ),
    (
        QOS,
        Context(PROFILE_QOS),
        nest(RULES, {"A": {"_op": "add", "_position": {"up": "Web"}, **_body()}}),
        qos(_rule("Web")),
        NO_OWNS,
        ("directive", _at(*RULES_AT, ItemStep("A")), {}),
    ),
    (
        QOS,
        Context(PROFILE_QOS),
        nest(RULES, {"+": {"_op": "add", "_position": 5, **_body()}}),
        qos(_rule("Web")),
        NO_OWNS,
        ("directive", _at(*RULES_AT, ItemStep("+")), {}),
    ),
    (
        QOS,
        Context(PROFILE_QOS),
        nest(
            RULES,
            {
                "Web": {"_op": "delete"},
                "A": {"_op": "add", "_position": {"after": "Web"}, **_body()},
            },
        ),
        qos(_rule("Web")),
        NO_OWNS,
        ("anchor", _at(*RULES_AT, ItemStep("A")), {"anchor": "Web"}),
    ),
    (
        QOS,
        Context(PROFILE_QOS),
        nest(RULES, {"Web": {"_position": {"after": "Web"}}}),
        qos(_rule("Web"), _rule("Mail")),
        NO_OWNS,
        ("anchor", _at(*RULES_AT, ItemStep("Web")), {"anchor": "Web"}),
    ),
    (
        QOS,
        Context(PROFILE_QOS),
        nest(
            RULES,
            {"+a": {"_op": "add", **_rule("A")}, "+b": {"_op": "add", **_rule("A")}},
        ),
        qos(_rule("Web")),
        NO_OWNS,
        ("duplicate", _at(*RULES_AT, ItemStep("+b")), {}),
    ),
    (
        QOS,
        Context(PROFILE_QOS),
        nest(RULES, {"+": {"_op": "delete"}}),
        qos(_rule("Web")),
        NO_OWNS,
        ("directive", _at(*RULES_AT, ItemStep("+")), {}),
    ),
    (
        QOS,
        Context(PROFILE_QOS),
        nest(RULES, [_rule("Web"), _rule("Web", priority=2)]),
        qos(_rule("Web")),
        NO_OWNS,
        ("duplicate", _at(*RULES_AT, AtStep(1)), {}),
    ),
    (
        HOPS,
        Context(),
        {"hops": {"x": {"_op": "delete"}}},
        {"hops": []},
        NO_OWNS,
        ("no_item", _at(FieldStep("hops"), ItemStep("x")), {}),
    ),
    (
        NAMES,
        Context(),
        {"names": {"a": {}}},
        {"names": ["a", "b"]},
        NO_OWNS,
        ("directive", _at(FieldStep("names"), ItemStep("a")), {}),
    ),
    (
        ENTRIES,
        Context(),
        {"by_name": {"+": {"dest": "d", "prefix": 1}}},
        {"byName": {"x": HOP}},
        NO_OWNS,
        ("directive", _at(FieldStep("byName"), EntryStep("+")), {}),
    ),
    (
        ENTRIES,
        Context(),
        {"by_name": {"#0": {"dest": "d", "prefix": 1}}},
        {"byName": {"x": HOP}},
        NO_OWNS,
        ("no_item", _at(FieldStep("byName"), EntryStep("#0")), {}),
    ),
    (
        ENTRIES,
        Context(),
        {"by_name": {"a": {"_position": "first"}, "b": 1}},
        {"byName": {"a": HOP}},
        NO_OWNS,
        ("directive", _at(FieldStep("byName"), EntryStep("a")), {}),
    ),
    (
        ENTRIES,
        Context(),
        {"by_name": {"b": 1, "a": {"_op": "add"}}},
        {"byName": {"a": HOP}},
        NO_OWNS,
        ("directive", _at(FieldStep("byName"), EntryStep("b")), {}),
    ),
    (
        ENTRIES,
        Context(),
        {"by_name": {"a": {"_op": "add", "dest": "d", "prefix": 1}}},
        {"byName": {"a": HOP}},
        NO_OWNS,
        ("exists", _at(FieldStep("byName"), EntryStep("a")), {}),
    ),
]


@pytest.mark.parametrize("sample", range(len(LIST_SAMPLES)))
def test_read_parsed_reads_lists_and_maps_as_c3_read_a_document(sample: int) -> None:
    root, ctx, document, stored, owns, expected = LIST_SAMPLES[sample]
    if isinstance(expected, Reading):
        parsed = parse(root, document, ctx.scope)
        assert read_parsed(parsed, stored, owns=owns, ctx=ctx) == expected
        assert read_document(root, document, stored, owns=owns, ctx=ctx) == expected
        return
    assert expected is not None
    rule, path, data = expected
    for read in (
        lambda: read_parsed(
            parse(root, document, ctx.scope), stored, owns=owns, ctx=ctx
        ),
        lambda: read_document(root, document, stored, owns=owns, ctx=ctx),
    ):
        with pytest.raises(DocumentError) as raised:
            _ = read()
        assert (raised.value.rule, raised.value.path, dict(raised.value.data)) == (
            rule,
            path,
            data,
        )


def test_the_reader_reads_no_directive_from_json() -> None:
    source = inspect.getsource(reading)
    for call in ("op_of(", "unpinned(", "wanted("):
        assert call not in source


def _outcome(parsed: Parsed, stored: Json, ctx: Context) -> Reading | tuple[str, Path]:
    ids = count()
    counted = replace(ctx, new_id=lambda _: f"id-{next(ids)}")
    try:
        return read_parsed(parsed, stored, ctx=counted)
    except DocumentError as refused:
        return refused.rule, refused.path


@PROPERTY_SETTINGS
@given(cases_with_patch())
def test_c7_a_printed_parse_reads_as_the_parse(case: Case) -> None:
    root, ctx, stored, document = case
    parsed = parse(root, document, ctx.scope)
    printed = parse(root, unparse(parsed), ctx.scope)
    judged()
    assert _outcome(printed, stored, ctx) == _outcome(parsed, stored, ctx)
