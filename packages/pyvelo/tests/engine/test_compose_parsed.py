import ast
import inspect
from typing import Annotated, Literal, NamedTuple

import pytest
from pydantic import MISSING
from pydantic import Field as ModelField
from pyvelo.client.models.configuration import DeviceSettingsData
from pyvelo.core import Alias, Secret, VcoModel
from pyvelo.core.fields import KeyField
from pyvelo.engine import compose as compose_module
from pyvelo.engine.annotations import OwnOrder
from pyvelo.engine.compose import compose, compose_parsed, conflicts, conflicts_parsed
from pyvelo.engine.document import Context, DocumentError, nest, target
from pyvelo.engine.grammar import parse, unparse
from pyvelo.engine.json import Json
from pyvelo.engine.paths import AtStep, EntryStep, FieldStep, ItemStep, Path, Step
from pyvelo.engine.places import Scope
from pyvelo.engine.schema import Object, schema_of
from pyvelo.engine.secrets import MASK

from .document_support import FIREWALL, PROFILE_QOS, QOS, RULES
from .test_target_lists import rule

SYSLOG = FIREWALL.field("syslog_forwarding").wire
SERVICES = FIREWALL.field("services").wire
ATP = FIREWALL.field("atp_enabled").wire
FEATURES = FIREWALL.field("security_features").wire
DS = schema_of(DeviceSettingsData)


class _Inner(VcoModel):
    alpha: int = 0
    beta: int = 0


class _Wired(VcoModel):
    kind_: Annotated[Literal["w"], Alias("kind")] = "w"
    shared: int = 0
    port: int = 0


class _Radio(VcoModel):
    kind_: Annotated[Literal["r"], Alias("kind")] = "r"
    shared: int = 0


class _Doc(VcoModel):
    left: int = 0
    inner: _Inner = ModelField(default_factory=_Inner)
    pass_word: Annotated[str, Secret()] = ""
    tags: list[str] = ModelField(default_factory=list)
    entries: dict[str, _Inner] = ModelField(default_factory=dict)
    port: Annotated[_Wired | _Radio | MISSING, ModelField(discriminator="kind_")] = (
        MISSING
    )


DOC = schema_of(_Doc)


class _Row(VcoModel):
    name: str
    size: int = 0


class _Rows(VcoModel):
    rows: Annotated[list[_Row], KeyField("name"), OwnOrder()] = ModelField(
        default_factory=list
    )


ROWS = schema_of(_Rows)


class _Refusal(NamedTuple):
    rule: str
    path: Path
    data: dict[str, Json]


def _at(*steps: Step) -> Path:
    return Path(steps)


def _rules(*steps: Step) -> Path:
    return Path((*RULES.steps, *steps))


def _refused(path: Path, first: str) -> _Refusal:
    return _Refusal("compose", path, {"first": first})


_KEY_Y: dict[str, Json] = {"name": "y", "segmentId": 1}
_NAMED_X: dict[str, Json] = {"segment": {"name": "x", "segmentId": 0}}
_NAMED_Y: dict[str, Json] = {"segment": _KEY_Y}
_HC = "handOffControllers"
_HP = "handoff_controllers"
_PREFIX_10 = '"10.0.0.0",8'
_PREFIX_12 = '"12.0.0.0",8'


def _listed_rules(rules: Json) -> Json:
    return {"segments": [{"segment": {"name": "Global Segment"}, "rules": rules}]}


def _in_listed_rules(name: str, *more: Step) -> Path:
    return _at(
        FieldStep("segments"), AtStep(0), FieldStep("rules"), ItemStep(name), *more
    )


def _aggregation(ops: Json) -> Json:
    return {"segments": {'"y"': {"bgp": {"aggregation": ops}}}}


type _Sample = tuple[Object, Json, Json, Json | _Refusal]

COMPOSE_SAMPLES: tuple[_Sample, ...] = (
    (DOC, {"passWord": "x"}, {"passWord": MASK}, {"passWord": "x"}),
    (DOC, {"passWord": {"_pin": "x"}}, {"passWord": MASK}, {"passWord": {"_pin": "x"}}),
    (
        FIREWALL,
        {ATP: True, FEATURES: {"idpsEnabled": True}},
        {ATP: None},
        {ATP: None, FEATURES: None},
    ),
    (
        FIREWALL,
        {SERVICES: {"loggingEnabled": True}},
        {SERVICES: None},
        {SERVICES: None},
    ),
    (DOC, {"left": {"_pin": 1}}, {"left": 2}, {"left": {"_pin": 2}}),
    (
        DOC,
        {"inner": {"_pin": {"alpha": 1}}},
        {"inner": {"beta": 2}},
        {"inner": {"_pin": {"alpha": 1, "beta": 2}}},
    ),
    (DOC, {"left": 1}, {"left": {"_pin": None}}, {"left": {"_pin": None}}),
    (DOC, {"left": 1}, {"left": 2}, {"left": 2}),
    (
        DOC,
        {"inner": 5},
        {"inner": {"alpha": 1}},
        _refused(_at(FieldStep("inner")), "inner"),
    ),
    (DOC, {"inner": {"alpha": 1}}, {"inner": 5}, {"inner": 5}),
    (
        DOC,
        {"left": 1, "inner": {"alpha": 1}},
        {"inner": {"beta": 2}},
        {"left": 1, "inner": {"alpha": 1, "beta": 2}},
    ),
    (DOC, {"zz": 1, "left": 1}, {"zz": 2}, {"zz": 2, "left": 1}),
    (DOC, {"_x": 1}, {"_x": 2, "yy": 3}, {"_x": 2, "yy": 3}),
    (
        DOC,
        {"left": {"_pin": 1, "alpha": 2}},
        {"left": 2},
        _Refusal("directive", _at(FieldStep("left")), {}),
    ),
    (
        DOC,
        {"left": 2},
        {"left": {"_pin": 1, "alpha": 2}},
        _Refusal("directive", _at(FieldStep("left")), {}),
    ),
    (
        DOC,
        {"port": {"kind": "w", "port": 1}},
        {"port": {"kind": "r"}},
        _refused(_at(FieldStep("port")), "port"),
    ),
    (
        DOC,
        {"port": {"shared": 1, "nope": 2}},
        {"port": {"kind": "r"}},
        {"port": {"shared": 1, "nope": 2, "kind": "r"}},
    ),
    (
        DOC,
        {"port": {"port": 1}},
        {"port": {"shared": 2}},
        {"port": {"port": 1, "shared": 2}},
    ),
    (
        DOC,
        {"passWord": "x", "pass_word": "y"},
        {"passWord": "z"},
        {"passWord": "x", "pass_word": "z"},
    ),
    (DOC, {"passWord": "x"}, {"pass_word": "y", "passWord": "z"}, {"passWord": "z"}),
    (
        DOC,
        {"left": 1},
        {"pass_word": "y", "passWord": {"_pin": 1, "a": 2}},
        {"left": 1, "pass_word": "y", "passWord": {"_pin": 1, "a": 2}},
    ),
    (
        FIREWALL,
        {SERVICES: {"loggingEnabled": True}},
        {SERVICES: {"loggingEnabled": None}},
        {SERVICES: {"loggingEnabled": None}},
    ),
    (
        DS,
        {"segments": {"": {"ecmp": {"loadSharing": {"hashParams": {}}}}}},
        {"segments": {"": {"ecmp": {"override": False}}}},
        _refused(
            _at(FieldStep("segments"), ItemStep(""), FieldStep("ecmp")),
            'segments[""].ecmp',
        ),
    ),
    (
        DS,
        {"routedInterfaces": {"SFP1": {"dslSettings": {"mode": "vdsl2"}}}},
        {"routedInterfaces": {"SFP1": {"multicast": {"pimHelloTimerSeconds": 9}}}},
        {
            "routedInterfaces": {
                "SFP1": {
                    "dslSettings": {"mode": "vdsl2"},
                    "multicast": {"pimHelloTimerSeconds": 9},
                }
            }
        },
    ),
    (
        DS,
        {"segments": {'""': {"_op": "add", "segment": {"name": ""}}}},
        {"segments": {'""': {"css": {"enabled": True}}}},
        {
            "segments": {
                '""': {"_op": "add", "segment": {"name": ""}, "css": {"enabled": True}}
            }
        },
    ),
    (
        FIREWALL,
        {ATP: None},
        {FEATURES: {"idpsEnabled": True}},
        _refused(_at(FieldStep("securityFeatures")), ""),
    ),
    (
        FIREWALL,
        {SYSLOG: None},
        {SYSLOG: True},
        {SYSLOG: True},
    ),
    (FIREWALL, {SYSLOG: None}, {SYSLOG: {"_pin": True}}, {SYSLOG: {"_pin": True}}),
    (
        FIREWALL,
        {SERVICES: None},
        {SERVICES: {"loggingEnabled": True}},
        {"services": {"_exact": {"loggingEnabled": True}}},
    ),
    (FIREWALL, {SYSLOG: True}, {SYSLOG: False}, {SYSLOG: False}),
    (FIREWALL, {SYSLOG: True}, {SYSLOG: True}, {SYSLOG: True}),
    (
        FIREWALL,
        {SERVICES: {"loggingEnabled": True}},
        {SERVICES: {"loggingEnabled": False, "ssh": {"enabled": True}}},
        {SERVICES: {"loggingEnabled": False, "ssh": {"enabled": True}}},
    ),
    (
        DS,
        {"lan": {"networks": [{"advertise": True, "name": "", "vlan_id": 0}]}},
        {"lan": {"networks": [{"advertise": False, "name": "", "vlan_id": 0}]}},
        {"lan": {"networks": [{"advertise": False, "name": "", "vlan_id": 0}]}},
    ),
    (
        DS,
        {"ntp": {"enabled": True}},
        {"ntp": {"enabled": False}},
        {"ntp": {"enabled": False}},
    ),
    (
        DS,
        {"ntp": {"enabled": True}},
        {"ntp": {"enabled": True}},
        {"ntp": {"enabled": True}},
    ),
    (
        DS,
        {"routedInterfaces": {"GE1": {"addressing": {"cidrIp": "10.0.0.1"}}}},
        {"routedInterfaces": {"GE1": {"addressing": {"cidrIp": "10.0.0.2"}}}},
        {"routedInterfaces": {"GE1": {"addressing": {"cidrIp": "10.0.0.2"}}}},
    ),
    (
        DS,
        {"routedInterfaces": {"GE9": {"_op": "add", "addressing": {}}}},
        {"routedInterfaces": {"GE9": {"addressing": {"cidrIp": "10.0.0.2"}}}},
        {
            "routedInterfaces": {
                "GE9": {"_op": "add", "addressing": {"cidrIp": "10.0.0.2"}}
            }
        },
    ),
    (DOC, {"tags": {"a": {}}}, {"tags": ["b"]}, {"tags": ["b"]}),
    (DOC, {"tags": ["a"]}, {"tags": ["b", "a"]}, {"tags": ["b", "a"]}),
    (
        QOS,
        nest(RULES, [rule("Web"), rule("Mail")]),
        nest(RULES, [{**rule("Mail"), "level": 2}, rule("Web")]),
        nest(RULES, [{**rule("Mail"), "level": 2}, rule("Web")]),
    ),
    (
        QOS,
        nest(RULES, [rule("Web")]),
        nest(RULES, [rule("Web"), rule("Mail")]),
        _refused(_rules(AtStep(1)), 'segments["Global Segment"].rules'),
    ),
    (
        QOS,
        nest(RULES, [rule("Web")]),
        nest(RULES, [rule("Web"), {}]),
        nest(RULES, [rule("Web"), {}]),
    ),
    (
        DS,
        {"segments": {'""': {"segment": {"segmentId": 0, "name": ""}, "nat": {}}}},
        {"segments": [{"segment": {"segmentId": 1, "name": ""}}]},
        {"segments": [{"segment": {"segmentId": 1, "name": ""}}]},
    ),
    (
        DS,
        {"segments": {'""': {"nat": {}}}},
        {"segments": [{"segment": {"segmentId": 1, "name": ""}}]},
        _refused(_at(FieldStep("segments")), 'segments[""]'),
    ),
    (
        DS,
        {"segments": {'""': {"segment": {"name": ""}, "css": {}}}},
        {"segments": [{"segment": {"name": ""}, "css": {"sites": []}}]},
        {"segments": [{"segment": {"name": ""}, "css": {"sites": []}}]},
    ),
    (
        QOS,
        nest(RULES, {"Web": {"level": 1}}),
        nest(RULES, [{**rule("Web"), "level": 2}, rule("Mail")]),
        nest(
            RULES,
            [
                {
                    "level": 2,
                    "name": "Web",
                    "match": {},
                    "action": {
                        "edge2EdgeRouteAction": {},
                        "edge2DataCenterRouteAction": {},
                        "edge2CloudRouteAction": {},
                        "QoS": {},
                    },
                },
                rule("Mail"),
            ],
        ),
    ),
    (
        QOS,
        nest(RULES, {"Web": {"_op": "delete"}}),
        nest(RULES, [rule("Web")]),
        _refused(_rules(AtStep(0)), 'segments["Global Segment"].rules[Web]'),
    ),
    (
        QOS,
        nest(RULES, {"Web": {"name": "Web2"}}),
        nest(RULES, [rule("Web2")]),
        _refused(_rules(AtStep(0)), 'segments["Global Segment"].rules[Web]'),
    ),
    (
        QOS,
        nest(RULES, {"#0": {"level": 1}}),
        nest(RULES, [rule("Web")]),
        _refused(_rules(), 'segments["Global Segment"].rules[#0]'),
    ),
    (
        QOS,
        nest(RULES, {"Web": {"_position": "first"}}),
        nest(RULES, [rule("Mail"), rule("Web")]),
        nest(RULES, [rule("Mail"), rule("Web")]),
    ),
    (
        DS,
        {"segments": {'""': {"segment": {"name": ""}}}},
        {"segments": [{"segment": {"segmentId": 0, "name": ""}}]},
        _refused(_at(FieldStep("segments")), 'segments[""]'),
    ),
    (
        DS,
        {"segments": [{"segment": {"name": ""}}]},
        {"segments": {}},
        {"segments": [{"segment": {"name": ""}}]},
    ),
    (
        DS,
        {"segments": {'""': {"dns": {}}}},
        {"segments": {'""': {"dns": [{}]}}},
        {"segments": {'""': {"dns": [{}]}}},
    ),
    (DOC, {"inner": {"alpha": 1}}, {"inner": [1]}, {"inner": [1]}),
    (
        DS,
        {"ha": {"nodes": [{}, {}]}},
        {"ha": {"nodes": {"#1": {"_position": "first"}}}},
        _refused(_at(FieldStep("ha"), FieldStep("nodes")), "ha.nodes"),
    ),
    (
        DS,
        {"ha": {"nodes": [{}, {}]}},
        {"ha": {"nodes": {"#1": {"_op": "delete"}}}},
        _refused(_at(FieldStep("ha"), FieldStep("nodes")), "ha.nodes"),
    ),
    (
        QOS,
        nest(RULES, [rule("Web"), rule("Mail"), rule("Voice")]),
        nest(RULES, {"Mail": {"_op": "delete"}, "Voice": {"_position": "first"}}),
        nest(RULES, [rule("Voice"), rule("Web")]),
    ),
    (
        QOS,
        nest(RULES, [rule("Web"), rule("Mail"), rule("Voice")]),
        nest(RULES, {"Web": {"_position": {"after": "Voice"}}}),
        nest(RULES, [rule("Mail"), rule("Voice"), rule("Web")]),
    ),
    (
        QOS,
        nest(RULES, [rule("Web"), rule("Mail")]),
        nest(RULES, {"Web": {"_position": {"after": "Nothing"}}}),
        _refused(_rules(ItemStep("Web")), 'segments["Global Segment"].rules'),
    ),
    (
        QOS,
        nest(RULES, [rule("Web"), rule("Mail")]),
        nest(RULES, {"Web": {"_position": {"before": "Web"}}}),
        _refused(_rules(ItemStep("Web")), 'segments["Global Segment"].rules'),
    ),
    (
        QOS,
        nest(RULES, [rule("Web")]),
        nest(RULES, {"+x": {}}),
        nest(RULES, [rule("Web"), {}]),
    ),
    (
        QOS,
        nest(RULES, [rule("Web")]),
        nest(RULES, {"+x": {"_position": "first"}}),
        nest(RULES, [{}, rule("Web")]),
    ),
    (
        QOS,
        nest(RULES, [rule("Web")]),
        nest(RULES, {"Mail": {}}),
        _refused(_rules(ItemStep("Mail")), 'segments["Global Segment"].rules'),
    ),
    (
        QOS,
        nest(RULES, [rule("Web")]),
        nest(RULES, {"Web": {"_op": "add"}}),
        _refused(_rules(ItemStep("Web")), 'segments["Global Segment"].rules'),
    ),
    (
        QOS,
        nest(RULES, [rule("Web")]),
        nest(RULES, {"Web": {"level": 4}}),
        nest(RULES, [{**rule("Web"), "level": 4}]),
    ),
    (
        QOS,
        nest(RULES, [rule("Web")]),
        nest(RULES, {"#0": {"level": 4}}),
        nest(RULES, [{**rule("Web"), "level": 4}]),
    ),
    (
        QOS,
        nest(RULES, [rule("Web")]),
        nest(RULES, {"Web": {"_position": 3}}),
        _Refusal("directive", _rules(ItemStep("Web")), {}),
    ),
    (DOC, {"tags": ["a"]}, {"tags": {"b": {}}}, {"tags": ["a", "b"]}),
    (
        DOC,
        {"tags": ["a"]},
        {"tags": {"b": {"x": 1}}},
        _Refusal("directive", _at(FieldStep("tags"), ItemStep("b")), {}),
    ),
    (
        QOS,
        nest(RULES, {"Web": {"_position": "first"}}),
        nest(RULES, {"#0": {"level": 1}}),
        _refused(_rules(AtStep(0)), 'segments["Global Segment"].rules'),
    ),
    (
        QOS,
        nest(RULES, {"Web": {"name": "Web2"}}),
        nest(RULES, {"Web2": {"_position": "first"}}),
        nest(RULES, {"Web": {"name": "Web2", "_position": "first"}}),
    ),
    (
        QOS,
        nest(RULES, {"Web": {"name": "Web2"}}),
        nest(RULES, {"Web": {"_position": "first"}}),
        _refused(_rules(ItemStep("Web")), 'segments["Global Segment"].rules[Web]'),
    ),
    (
        QOS,
        nest(RULES, {"Web": {"name": "Web2"}, "Mail": {"level": 1}}),
        nest(RULES, {"Mail": {"_position": {"after": "Web2"}}}),
        nest(
            RULES,
            {
                "Web": {"name": "Web2"},
                "Mail": {"level": 1, "_position": {"after": "Web"}},
            },
        ),
    ),
    (
        QOS,
        nest(RULES, {"Web": {"_position": "first"}}),
        nest(
            RULES,
            {
                "Mail": {
                    "_op": "add",
                    "name": "Mail",
                    "match": {},
                    "action": {
                        "edge2EdgeRouteAction": {},
                        "edge2DataCenterRouteAction": {},
                        "edge2CloudRouteAction": {},
                        "QoS": {},
                    },
                }
            },
        ),
        nest(
            RULES,
            {
                "Web": {"_position": "first"},
                "Mail": {
                    "_op": "add",
                    "name": "Mail",
                    "match": {},
                    "action": {
                        "edge2EdgeRouteAction": {},
                        "edge2DataCenterRouteAction": {},
                        "edge2CloudRouteAction": {},
                        "QoS": {},
                    },
                    "_position": "last",
                },
            },
        ),
    ),
    (
        QOS,
        nest(RULES, {"Web": {"level": 1}}),
        nest(RULES, {"Mail": {"level": 2}}),
        nest(RULES, {"Web": {"level": 1}, "Mail": {"level": 2}}),
    ),
    (
        QOS,
        nest(RULES, {"+a": {}}),
        nest(RULES, {"+a": {"level": 1}}),
        nest(RULES, {"+a": {}, "+a~1": {"level": 1}}),
    ),
    (
        QOS,
        nest(RULES, {"Web": {"_op": "delete"}}),
        nest(RULES, {"Web": {}}),
        {"segments": {'"Global Segment"': {"rules": {"Web": {"_op": "replace"}}}}},
    ),
    (
        QOS,
        nest(RULES, {"Web": {"_op": "delete"}}),
        nest(RULES, {"Web": {"_op": "delete"}}),
        nest(RULES, {"Web": {"_op": "delete"}}),
    ),
    (
        QOS,
        nest(
            RULES,
            {
                "Mail": {
                    "_op": "add",
                    "name": "Mail",
                    "match": {},
                    "action": {
                        "edge2EdgeRouteAction": {},
                        "edge2DataCenterRouteAction": {},
                        "edge2CloudRouteAction": {},
                        "QoS": {},
                    },
                }
            },
        ),
        nest(RULES, {"Mail": {"_op": "delete"}}),
        nest(RULES, {}),
    ),
    (
        QOS,
        nest(RULES, {"+a": {}}),
        nest(RULES, {"+a": {"_op": "delete"}}),
        nest(RULES, {"+a": {}, "+a~1": {"_op": "delete"}}),
    ),
    (
        QOS,
        nest(RULES, {"Web": {"level": 1, "_position": "first"}}),
        nest(RULES, {"Web": {"_op": "delete"}}),
        nest(RULES, {"Web": {"_op": "delete"}}),
    ),
    (
        QOS,
        nest(RULES, {"Web": {"level": 1, "_position": "last"}}),
        nest(RULES, {"Web": {"level": 2}}),
        nest(RULES, {"Web": {"level": 2, "_position": "last"}}),
    ),
    (
        QOS,
        nest(RULES, {"Web": {"level": 1}}),
        nest(RULES, {"Web": {"level": 2, "_position": "first"}}),
        nest(RULES, {"Web": {"level": 2, "_position": "first"}}),
    ),
    (
        QOS,
        nest(
            RULES,
            {
                "Voice": {
                    "_op": "add",
                    "name": "Voice",
                    "match": {},
                    "action": {
                        "edge2EdgeRouteAction": {},
                        "edge2DataCenterRouteAction": {},
                        "edge2CloudRouteAction": {},
                        "QoS": {},
                    },
                }
            },
        ),
        nest(RULES, {"Voice": {"name": "Voice2"}}),
        nest(
            RULES,
            {
                "Voice2": {
                    "_op": "add",
                    "name": "Voice2",
                    "match": {},
                    "action": {
                        "edge2EdgeRouteAction": {},
                        "edge2DataCenterRouteAction": {},
                        "edge2CloudRouteAction": {},
                        "QoS": {},
                    },
                }
            },
        ),
    ),
    (
        QOS,
        nest(RULES, {"Voice": {**rule("Voice"), "_position": "first"}}),
        nest(RULES, {"Voice": {"name": "Voice2"}}),
        _refused(_rules(ItemStep("Voice")), 'segments["Global Segment"].rules[Voice]'),
    ),
    (
        QOS,
        nest(
            RULES,
            {
                "Voice": {**rule("Voice"), "_position": "first"},
                "Mail": {"_position": {"after": "Voice"}},
            },
        ),
        nest(RULES, {"Voice": {"_position": "last"}}),
        _refused(_rules(ItemStep("Voice")), 'segments["Global Segment"].rules[Voice]'),
    ),
    (
        QOS,
        nest(RULES, {"Voice": {"_position": {"after": "Web"}}}),
        nest(RULES, {"Web": {"_op": "delete"}}),
        _refused(_rules(ItemStep("Voice")), 'segments["Global Segment"].rules'),
    ),
    (
        QOS,
        nest(RULES, {"r": {"_op": "bogus"}, "Web": {"level": 1}}),
        nest(RULES, {"Web": {"level": 2}}),
        _Refusal("directive", _rules(ItemStep("r")), {}),
    ),
    (
        QOS,
        nest(RULES, {"Web": {"level": 1}}),
        nest(RULES, {"Web": {"_op": "bogus"}}),
        _Refusal("directive", _rules(ItemStep("Web")), {}),
    ),
    (
        QOS,
        nest(RULES, {"r": {"_op": "bogus"}}),
        {"serviceRateLimit": {"enabled": True}},
        {
            "segments": {'"Global Segment"': {"rules": {"r": {"_op": "bogus"}}}},
            "serviceRateLimit": {"enabled": True},
        },
    ),
    (
        QOS,
        nest(RULES, [rule("Web")]),
        nest(RULES, {"r": 5}),
        _Refusal("directive", _rules(ItemStep("r")), {}),
    ),
    (
        QOS,
        nest(RULES, {"r": 5}),
        nest(RULES, [rule("Web")]),
        _Refusal("directive", _rules(ItemStep("r")), {}),
    ),
    (
        DOC,
        {"entries": {"a": {"alpha": 1}}},
        {"entries": {"b": {"beta": 2}}},
        {"entries": {"a": {"alpha": 1}, "b": {"beta": 2}}},
    ),
    (
        DOC,
        {"entries": {"a": {"alpha": 1}}},
        {"entries": {"a": {"beta": 2}}},
        {"entries": {"a": {"alpha": 1, "beta": 2}}},
    ),
    (
        DOC,
        {"entries": {"a": {"_op": "add", "alpha": 1}}},
        {"entries": {"a": {"beta": 2}}},
        {"entries": {"a": {"_op": "add", "alpha": 1, "beta": 2}}},
    ),
    (
        DOC,
        {"entries": {"a": {"_op": "delete"}}},
        {"entries": {"a": {"beta": 2}}},
        {"entries": {"a": {"_op": "replace", "beta": 2}}},
    ),
    (
        DOC,
        {"entries": {"a": {"_op": "delete"}}},
        {"entries": {"a": {"_op": "delete"}}},
        {"entries": {"a": {"_op": "delete"}}},
    ),
    (
        DOC,
        {"entries": {"a": {"alpha": 1}}},
        {"entries": {"a": {"_op": "delete"}}},
        {"entries": {"a": {"_op": "delete"}}},
    ),
    (
        DOC,
        {"entries": {"a": {"alpha": 1}}},
        {"entries": {"a": {"_op": "x"}}},
        _Refusal("directive", _at(FieldStep("entries"), EntryStep("a")), {}),
    ),
    (
        DS,
        {"segments": [_NAMED_X, _NAMED_Y]},
        {"segments": [{**_NAMED_Y, "css": {"enabled": True}}, _NAMED_X]},
        {"segments": [{**_NAMED_Y, "css": {"enabled": True}}, _NAMED_X]},
    ),
    (
        DS,
        {"segments": {'"y"': _NAMED_Y}},
        {"segments": [_NAMED_X, {**_NAMED_Y, "css": {"enabled": True}}]},
        {"segments": [_NAMED_X, {**_NAMED_Y, "css": {"enabled": True}}]},
    ),
    (
        QOS,
        nest(RULES, {"Web": {"level": 0}}),
        _listed_rules({"Web": {"level": 1}, '"Web"': {"name": "Web3"}}),
        _refused(_in_listed_rules("Web"), 'segments["Global Segment"].rules[Web]'),
    ),
    (
        QOS,
        nest(RULES, {"Web": {"level": 0}, "Mail": {"_position": {"after": "Web"}}}),
        _listed_rules({"Web": {"level": 1}, '"Web"': {"_position": "first"}}),
        _refused(_in_listed_rules("Web"), 'segments["Global Segment"].rules[Web]'),
    ),
    (
        DS,
        {"segments": [{"segment": _KEY_Y, _HC: None, _HP: {}}]},
        {
            "segments": {
                '"y"': {"segment": _KEY_Y, _HP: None, _HC: {"autoSelect": True}}
            }
        },
        {"segments": [{"segment": _KEY_Y, _HC: None, _HP: {"autoSelect": True}}]},
    ),
    (
        DS,
        {
            "segments": {
                '"y"': {
                    "_op": "add",
                    "segment": _KEY_Y,
                    _HP: {"override": False},
                    _HC: {},
                }
            }
        },
        {"segments": [{"segment": _KEY_Y, _HP: {"autoSelect": True}, _HC: None}]},
        {"segments": [{"segment": _KEY_Y, _HP: {"override": False}, _HC: None}]},
    ),
    (
        DS,
        {"segments": {'"y"': {"_op": "add", "segment": _KEY_Y, _HC: {}, _HP: None}}},
        {"segments": [_NAMED_X, {"segment": _KEY_Y, _HP: {}, _HC: {}}]},
        {
            "segments": [
                {"segment": {"name": "x", "segmentId": 0}},
                {
                    "segment": {"name": "y", "segmentId": 1},
                    "handOffControllers": {},
                    "handoff_controllers": {"_exact": {}},
                },
            ]
        },
    ),
    (
        QOS,
        nest(RULES, {"Web": {"level": 0}}),
        _listed_rules({"Web": {"action": None}, '"Web"': {"action": {"QoS": None}}}),
        {
            "segments": [
                {
                    "rules": {"Web": {"level": 0, "action": {"_exact": {"QoS": None}}}},
                    "segment": {"name": "Global Segment"},
                }
            ]
        },
    ),
    (
        QOS,
        _listed_rules({"Web": {"level": 0}}),
        nest(RULES, {"Web": {"action": None}, '"Web"': {"action": {"QoS": None}}}),
        {
            "segments": [
                {
                    "segment": {"name": "Global Segment"},
                    "rules": {"Web": {"level": 0, "action": {"_exact": {"QoS": None}}}},
                }
            ]
        },
    ),
    (
        QOS,
        nest(RULES, {"Web": {"level": 0}}),
        _listed_rules({"Web": {"match": None}, '"Web"': {"match": {"dip": "1.1.1.1"}}}),
        {
            "segments": [
                {
                    "rules": {
                        "Web": {"level": 0, "match": {"_exact": {"dip": "1.1.1.1"}}}
                    },
                    "segment": {"name": "Global Segment"},
                }
            ]
        },
    ),
    (
        QOS,
        _listed_rules({"Web": {"level": 0}}),
        nest(RULES, {"Web": {"match": None}, '"Web"': {"match": {"dip": "1.1.1.1"}}}),
        {
            "segments": [
                {
                    "segment": {"name": "Global Segment"},
                    "rules": {
                        "Web": {"level": 0, "match": {"_exact": {"dip": "1.1.1.1"}}}
                    },
                }
            ]
        },
    ),
    (
        DS,
        _aggregation({_PREFIX_12: {"asSet": True}}),
        _aggregation(
            {_PREFIX_10: {"_op": "add", "_position": {"after": ["12.0.0.0", 8]}}}
        ),
        _aggregation(
            {
                _PREFIX_12: {"asSet": True},
                _PREFIX_10: {"_op": "add", "_position": {"after": _PREFIX_12}},
            }
        ),
    ),
)


type _Expected = tuple[Path, ...] | _Refusal

type _ConflictSample = tuple[Object, Json, Json, _Expected]

CONFLICT_SAMPLES: tuple[_ConflictSample, ...] = (
    (
        DOC,
        {"left": 1, "inner": {"alpha": 1}},
        {"left": 2, "inner": {"alpha": 1}},
        (_at(FieldStep("left")),),
    ),
    (DOC, {"left": 1}, {"left": 1}, ()),
    (DOC, {"left": 1}, {"inner": {"alpha": 1}}, ()),
    (DOC, {"passWord": MASK}, {"passWord": "x"}, ()),
    (DOC, {"passWord": "x"}, {"passWord": MASK}, ()),
    (DOC, {"passWord": "x"}, {"passWord": "y"}, (_at(FieldStep("passWord")),)),
    (DOC, {"passWord": {"_pin": MASK}}, {"passWord": "x"}, ()),
    (DOC, {"left": MASK}, {"left": 1}, (_at(FieldStep("left")),)),
    (
        DOC,
        {"inner": {"alpha": 1, "beta": 2}},
        {"inner": {"alpha": 2, "beta": 3}},
        (
            _at(FieldStep("inner"), FieldStep("alpha")),
            _at(FieldStep("inner"), FieldStep("beta")),
        ),
    ),
    (DOC, {"inner": 5}, {"inner": {"alpha": 1}}, (_at(FieldStep("inner")),)),
    (DOC, {"inner": {"alpha": 1}}, {"inner": 5}, (_at(FieldStep("inner")),)),
    (DOC, {"inner": {}}, {"inner": {}}, ()),
    (DOC, {"left": {"_pin": 1}}, {"left": 1}, ()),
    (DOC, {"left": {"_pin": 1}}, {"left": 2}, (_at(FieldStep("left")),)),
    (DOC, {"left": 1}, {"left": {"_pin": 2}}, (_at(FieldStep("left")),)),
    (
        DOC,
        {"inner": {"_pin": {"alpha": 1}}},
        {"inner": {"alpha": 2}},
        (_at(FieldStep("inner"), FieldStep("alpha")),),
    ),
    (
        DOC,
        {"left": {"_pin": 1, "x": 2}},
        {"left": 1},
        _Refusal("directive", _at(FieldStep("left")), {}),
    ),
    (
        DOC,
        {"left": 1},
        {"left": {"_pin": 1, "x": 2}},
        _Refusal("directive", _at(FieldStep("left")), {}),
    ),
    (
        DOC,
        {"left": {"_pin": 1, "x": 2}},
        {"left": {"_pin": 1, "y": 2}},
        _Refusal("directive", _at(FieldStep("left")), {}),
    ),
    (DOC, {"left": {"_pin": 1, "x": 2}}, {"inner": {}}, ()),
    (DOC, {"left": None}, {"left": 1}, (_at(FieldStep("left")),)),
    (DOC, {"left": None}, {"left": None}, ()),
    (DOC, {"zz": 1, "left": 1}, {"zz": 2}, (_at(FieldStep("zz")),)),
    (DOC, {"zz": 1}, {"zz": 1}, ()),
    (DOC, {"zz": 1}, {"yy": 2}, ()),
    (DOC, {"_x": 1}, {"_x": 2}, (_at(FieldStep("_x")),)),
    (DOC, {"tags": ["a"]}, {"tags": ["b"]}, (_at(FieldStep("tags")),)),
    (DOC, {"tags": ["a"]}, {"tags": ["a"]}, ()),
    (DOC, {"tags": ["a"]}, {"tags": {"+x": {}}}, (_at(FieldStep("tags")),)),
    (
        DOC,
        {"tags": {"x": {}}},
        {"tags": {"x": {"_op": "delete"}}},
        (_at(FieldStep("tags"), ItemStep("x")),),
    ),
    (DOC, {"port": {"kind": "w"}}, {"port": {"kind": "r"}}, (_at(FieldStep("port")),)),
    (DOC, {"port": {"kind": "r"}}, {"port": {"kind": "w"}}, (_at(FieldStep("port")),)),
    (
        DOC,
        {"port": {"kind": "w", "port": 1}},
        {"port": {"kind": "w", "port": 2}},
        (_at(FieldStep("port"), FieldStep("port")),),
    ),
    (
        DOC,
        {"port": {"kind": "w", "shared": 1}},
        {"port": {"shared": 2}},
        (_at(FieldStep("port"), FieldStep("shared")),),
    ),
    (
        DOC,
        {"port": {"shared": 1}},
        {"port": {"kind": "w", "shared": 2}},
        (_at(FieldStep("port"), FieldStep("shared")),),
    ),
    (DOC, {"port": {"kind": "w"}}, {"port": 5}, (_at(FieldStep("port")),)),
    (
        DOC,
        {"port": {"kind": "w", "shared": 1}},
        {"port": {"kind": "w", "shared": 1}},
        (),
    ),
    (
        DOC,
        {"entries": {"a": {"alpha": 1}}},
        {"entries": {"a": {"alpha": 2}}},
        (_at(FieldStep("entries"), EntryStep("a"), FieldStep("alpha")),),
    ),
    (DOC, {"entries": {"a": {"alpha": 1}}}, {"entries": {"b": {"alpha": 2}}}, ()),
    (
        DOC,
        {"entries": {"a": {"_op": "delete"}}},
        {"entries": {"a": {"alpha": 1}}},
        (_at(FieldStep("entries"), EntryStep("a")),),
    ),
    (
        DOC,
        {"entries": {"a": {"alpha": 1}}},
        {"entries": {"a": {"_op": "delete"}}},
        (_at(FieldStep("entries"), EntryStep("a")),),
    ),
    (
        DOC,
        {"entries": {"a": {"_op": "delete"}}},
        {"entries": {"a": {"_op": "delete"}}},
        (),
    ),
    (
        DOC,
        {"entries": {"a": {"_op": "add", "alpha": 1}}},
        {"entries": {"a": {"alpha": 1}}},
        (),
    ),
    (
        DOC,
        {"entries": {"a": {"_op": "bogus"}}},
        {"entries": {"a": {}}},
        _Refusal("directive", _at(FieldStep("entries"), EntryStep("a")), {}),
    ),
    (
        DOC,
        {"entries": {"a": {"alpha": 1}}},
        {"entries": {"a": 5}},
        _Refusal("directive", _at(FieldStep("entries"), EntryStep("a")), {}),
    ),
    (DOC, {"entries": {"a": {"_op": "bogus"}}}, {"entries": {"b": {}}}, ()),
    (
        DOC,
        {"entries": {"a": {"_op": "delete", "alpha": 1}}},
        {"entries": {"a": {"alpha": 1}}},
        _Refusal("directive", _at(FieldStep("entries"), EntryStep("a")), {}),
    ),
    (
        DOC,
        {"entries": {"a": {"alpha": 1}}},
        {"entries": {"a": {"_pin": {"alpha": 1}}}},
        (),
    ),
    (
        DOC,
        {"entries": {"a": {"alpha": 1}}},
        {"entries": [1]},
        (_at(FieldStep("entries")),),
    ),
    (
        QOS,
        nest(RULES, {"Web": {"level": 1}}),
        nest(RULES, {"Web": {"level": 2}}),
        (_rules(ItemStep("Web"), FieldStep("level")),),
    ),
    (QOS, nest(RULES, {"Web": {"level": 1}}), nest(RULES, {"Web": {"level": 1}}), ()),
    (QOS, nest(RULES, {"Web": {"level": 1}}), nest(RULES, {"Mail": {"level": 2}}), ()),
    (
        QOS,
        nest(RULES, {"Web": {"level": 1}}),
        nest(RULES, {'"Web"': {"level": 2}}),
        (_rules(ItemStep("Web"), FieldStep("level")),),
    ),
    (QOS, nest(RULES, {"+a": {}}), nest(RULES, {"+b": {}}), (_rules(),)),
    (QOS, nest(RULES, {"+a": {}}), nest(RULES, {"Web": {"level": 1}}), ()),
    (
        QOS,
        nest(RULES, {"Web": {"_op": "add"}}),
        nest(RULES, {"Mail": {"_op": "add"}}),
        (_rules(),),
    ),
    (
        QOS,
        nest(RULES, {"Web": {"_position": "first"}}),
        nest(RULES, {"Mail": {"_position": "last"}}),
        (_rules(),),
    ),
    (QOS, nest(RULES, {"Web": {"_position": "first"}}), nest(RULES, {"Mail": {}}), ()),
    (
        QOS,
        nest(RULES, {"Web": {"_position": "first"}}),
        nest(RULES, {"Web": {"_position": "last"}}),
        (_rules(), _rules(ItemStep("Web"))),
    ),
    (
        QOS,
        nest(RULES, {"Web": {"_position": "first"}}),
        nest(RULES, {"Web": {"level": 1}}),
        (),
    ),
    (
        QOS,
        nest(RULES, {"Web": {"_op": "delete"}}),
        nest(RULES, {"Web": {"level": 1}}),
        (_rules(ItemStep("Web")),),
    ),
    (
        QOS,
        nest(RULES, {"Web": {"level": 1}}),
        nest(RULES, {"Web": {"_op": "delete"}}),
        (_rules(ItemStep("Web")),),
    ),
    (
        QOS,
        nest(RULES, {"Web": {"_op": "delete"}}),
        nest(RULES, {"Web": {"_op": "delete"}}),
        (),
    ),
    (
        QOS,
        nest(RULES, {"Web": {"_op": "add", "level": 1}}),
        nest(RULES, {"Web": {"level": 2}}),
        (_rules(ItemStep("Web"), FieldStep("level")),),
    ),
    (
        QOS,
        nest(RULES, {"#1": {"level": 1}}),
        nest(RULES, {"Web": {}}),
        (_rules(ItemStep("Web")),),
    ),
    (
        QOS,
        nest(RULES, {"Web": {}}),
        nest(RULES, {"#1": {"level": 1}}),
        (_rules(AtStep(1)),),
    ),
    (
        QOS,
        nest(RULES, {"#1": {"level": 1}}),
        nest(RULES, {"#1": {"level": 2}}),
        (_rules(AtStep(1), FieldStep("level")),),
    ),
    (
        QOS,
        nest(RULES, {"#1": {"level": 1}}),
        nest(RULES, {"#2": {"level": 2}}),
        (_rules(AtStep(2)),),
    ),
    (
        QOS,
        nest(RULES, {"Web": {"name": "Mail"}}),
        nest(RULES, {"Mail": {"level": 1}}),
        (_rules(ItemStep("Mail")),),
    ),
    (
        QOS,
        nest(RULES, {"Web": {"name": "Web2"}}),
        nest(RULES, {"Web2": {}}),
        (_rules(ItemStep("Web2")),),
    ),
    (
        QOS,
        nest(RULES, {"Web": {"name": "Web2"}}),
        nest(RULES, {"Web": {"name": "Web3"}}),
        (_rules(ItemStep("Web"), FieldStep("name")),),
    ),
    (
        QOS,
        nest(RULES, {"Web": {"_op": "add", "name": "Web2"}}),
        nest(RULES, {"Web2": {}}),
        (_rules(ItemStep("Web2")),),
    ),
    (
        QOS,
        nest(RULES, {"Web": {"ruleLogicalId": 4}}),
        nest(RULES, {"Mail": {"ruleLogicalId": 4}}),
        (_rules(ItemStep("Mail")),),
    ),
    (
        QOS,
        nest(RULES, {"Web": {"_op": "delete"}}),
        nest(RULES, {"Mail": {"_position": {"after": "Web"}}}),
        (_rules(ItemStep("Web")),),
    ),
    (
        QOS,
        nest(RULES, {"Mail": {"_position": {"before": "Web"}}}),
        nest(RULES, {"Web": {"_op": "delete"}}),
        (_rules(ItemStep("Web")),),
    ),
    (
        QOS,
        nest(RULES, {"Web": {"_op": "delete"}}),
        nest(RULES, {"Mail": {"_position": {"after": "Dns"}}}),
        (),
    ),
    (
        QOS,
        nest(RULES, {"Web": {"level": 1}}),
        nest(RULES, {"Mail": {"_position": {"after": "Web"}}}),
        (),
    ),
    (
        QOS,
        nest(RULES, {'"Web"': {"_op": "delete"}}),
        nest(RULES, {"Mail": {"_position": {"after": "Web"}}}),
        (_rules(ItemStep("Web")),),
    ),
    (
        QOS,
        nest(RULES, {"Web": {"_op": "delete"}}),
        nest(
            RULES,
            {
                "Mail": {"_op": "add", "_position": {"after": "Web"}},
                "Dns": {"_position": {"after": "Web"}},
            },
        ),
        (_rules(ItemStep("Web")),),
    ),
    (
        QOS,
        nest(RULES, {"Web": {"match": {"dip": "1.1.1.1"}}}),
        nest(RULES, {"Web": {"match": {"dip": "2.2.2.2"}}}),
        (_rules(ItemStep("Web"), FieldStep("match"), FieldStep("dip")),),
    ),
    (
        QOS,
        nest(RULES, {"Web": {"match": None}}),
        nest(RULES, {"Web": {"match": {"dip": "2.2.2.2"}}}),
        (_rules(ItemStep("Web"), FieldStep("match")),),
    ),
    (
        QOS,
        nest(RULES, {"Web": {"action": {"_pin": {"QoS": None}}}}),
        nest(RULES, {"Web": {"action": {"QoS": None}}}),
        (),
    ),
    (
        QOS,
        nest(RULES, {"Web": {"action": {"_pin": {"QoS": None}}}}),
        nest(RULES, {"Web": {"action": {"QoS": {"type": "x"}}}}),
        (_rules(ItemStep("Web"), FieldStep("action"), FieldStep("QoS")),),
    ),
    (
        QOS,
        nest(RULES, {"Web": {"action": {"_pin": 1, "QoS": None}}}),
        nest(RULES, {"Web": {"action": {"QoS": None}}}),
        _Refusal("directive", _rules(ItemStep("Web"), FieldStep("action")), {}),
    ),
    (QOS, nest(RULES, {"Web": {"_pin": {"level": 1}}}), nest(RULES, {"Mail": {}}), ()),
    (
        QOS,
        nest(RULES, [{"name": "Web", "match": {}, "action": {}}]),
        nest(RULES, {"Web": {"level": 1}}),
        (_rules(),),
    ),
    (
        QOS,
        nest(RULES, {"Web": {"level": 1}}),
        nest(RULES, [{"name": "Web", "match": {}, "action": {}}]),
        (_rules(),),
    ),
    (
        QOS,
        nest(RULES, [{"name": "Web", "match": {}, "action": {}}]),
        nest(RULES, [{"name": "Web", "match": {}, "action": {"x": 1}}]),
        (_rules(),),
    ),
    (
        QOS,
        nest(RULES, {"r": {"_op": "bogus"}}),
        nest(RULES, {"r": {"level": 1}}),
        _Refusal("directive", _rules(ItemStep("r")), {}),
    ),
    (
        QOS,
        nest(RULES, {"r": {"level": 1}}),
        nest(RULES, {"r": {"_op": "bogus"}}),
        _Refusal("directive", _rules(ItemStep("r")), {}),
    ),
    (QOS, nest(RULES, {"r": {"_op": "bogus"}}), nest(RULES, {"s": {"level": 1}}), ()),
    (
        QOS,
        nest(RULES, {"r": 5}),
        nest(RULES, {"r": {}}),
        _Refusal("directive", _rules(ItemStep("r")), {}),
    ),
    (
        QOS,
        nest(RULES, {"r": {"_op": "bogus", "_position": "first"}}),
        nest(RULES, {"+a": {}}),
        (_rules(),),
    ),
    (QOS, nest(RULES, {"r": {"_op": "bogus"}}), nest(RULES, {"+a": {}}), ()),
    (
        QOS,
        nest(RULES, {"r": {"_op": "delete", "level": 1}}),
        nest(RULES, {"Mail": {"_position": {"after": "r"}}}),
        (_rules(ItemStep("r")),),
    ),
    (
        QOS,
        nest(RULES, {"Web": {"_op": "delete"}}),
        nest(RULES, {"Mail": {"_position": {"after": "Web", "before": "Dns"}}}),
        (),
    ),
    (
        QOS,
        nest(RULES, {"Web": {"_op": "delete"}}),
        nest(RULES, {"Mail": {"_position": {"after": 5}}}),
        (),
    ),
    (
        QOS,
        nest(RULES, {"Web": {"level": 1, "_position": "sideways"}}),
        nest(RULES, {"Web": {"level": 2}}),
        (_rules(ItemStep("Web"), FieldStep("level")),),
    ),
    (
        QOS,
        nest(RULES, {"Web": {"level": 1, "_position": "sideways"}}),
        nest(RULES, {"Web": {"_position": "first"}}),
        (_rules(), _rules(ItemStep("Web"))),
    ),
    (
        QOS,
        nest(RULES, {"r": {"_op": "bogus", "name": "Mail"}}),
        nest(RULES, {"Mail": {"level": 1}}),
        (_rules(ItemStep("Mail")),),
    ),
    (
        QOS,
        nest(RULES, {"Web": {"level": 1}}),
        {"serviceRateLimit": {"enabled": True}},
        (),
    ),
    (ROWS, {"rows": {"+a": {"size": 1}}}, {"rows": {"+b": {"size": 1}}}, ()),
    (
        ROWS,
        {"rows": {"a": {"_position": "first"}}},
        {"rows": {"b": {"_position": "last"}}},
        (),
    ),
    (
        ROWS,
        {"rows": {"a": {"size": 1}}},
        {"rows": {"a": {"size": 2}}},
        (_at(FieldStep("rows"), ItemStep("a"), FieldStep("size")),),
    ),
    (
        ROWS,
        {"rows": {"a": {"_position": "first"}}},
        {"rows": {"a": {"_position": "last"}}},
        (_at(FieldStep("rows"), ItemStep("a")),),
    ),
    (
        QOS,
        {"segments": {'"Global Segment"': {"rules": {"Web": {"level": 1}}}}},
        {"segments": {"0": {"rules": {"Web": {"level": 2}}}}},
        (),
    ),
    (
        QOS,
        {
            "segments": [
                {"segment": {"name": "Global Segment"}, "rules": {"Web": {"level": 1}}}
            ]
        },
        {"segments": {'"Global Segment"': {"rules": {"Web": {"level": 2}}}}},
        (_at(FieldStep("segments")),),
    ),
    (
        QOS,
        {"segments": {"x": {"_op": "delete"}}},
        {"segments": {"x": {"cosMapping": {"override": True}}}},
        (_at(FieldStep("segments"), ItemStep("x")),),
    ),
    (
        DS,
        {
            "segments": {
                '"y"': {
                    "segment": {"name": "y", "segmentId": 1},
                    "handOffControllers": {"autoSelect": True},
                }
            }
        },
        {
            "segments": {
                '"y"': {
                    "segment": {"name": "y", "segmentId": 1},
                    "handoff_controllers": {"autoSelect": False},
                }
            }
        },
        (
            _at(
                FieldStep("segments"),
                ItemStep("y"),
                FieldStep("handOffControllers"),
                FieldStep("autoSelect"),
            ),
        ),
    ),
    (
        DS,
        {
            "segments": {
                '"y"': {
                    "handOffControllers": {"autoSelect": True},
                    "handoff_controllers": {"autoSelect": False},
                }
            }
        },
        {"segments": {'"y"': {"handoff_controllers": {"autoSelect": True}}}},
        (
            _at(
                FieldStep("segments"),
                ItemStep("y"),
                FieldStep("handOffControllers"),
                FieldStep("autoSelect"),
            ),
        ),
    ),
    (
        DS,
        {"segments": {'"y"': {"handOffControllers": {"autoSelect": True}}}},
        {
            "segments": {
                '"y"': {
                    "handOffControllers": {"autoSelect": True},
                    "handoff_controllers": {"autoSelect": False},
                }
            }
        },
        (
            _at(
                FieldStep("segments"),
                ItemStep("y"),
                FieldStep("handOffControllers"),
                FieldStep("autoSelect"),
            ),
        ),
    ),
    (
        DS,
        {"segments": {'"y"': {"css": {"enabled": True, "sites": []}}}},
        {"segments": {'"y"': {"css": {"enabled": True, "sites": [{"x": 1}]}}}},
        (
            _at(
                FieldStep("segments"),
                ItemStep("y"),
                FieldStep("css"),
                FieldStep("sites"),
            ),
        ),
    ),
    (
        DS,
        {"segments": {'"y"': {"css": {"_pin": {"enabled": True}}}}},
        {"segments": {'"y"': {"css": {"enabled": False}}}},
        (
            _at(
                FieldStep("segments"),
                ItemStep("y"),
                FieldStep("css"),
                FieldStep("enabled"),
            ),
        ),
    ),
    (
        FIREWALL,
        {SYSLOG: {"enabled": True}},
        {SYSLOG: {"enabled": False}},
        (_at(FieldStep("syslog_forwarding")),),
    ),
    (
        FIREWALL,
        {SERVICES: {"loggingEnabled": True}},
        {SERVICES: None},
        (_at(FieldStep("services")),),
    ),
)


@pytest.mark.parametrize(("root", "p", "q", "want"), CONFLICT_SAMPLES)
def test_conflicts_parsed_reports_as_recorded(
    root: Object, p: Json, q: Json, want: _Expected
) -> None:
    first, then = parse(root, p, None), parse(root, q, None)
    if isinstance(want, _Refusal):
        with pytest.raises(DocumentError) as raised:
            _ = conflicts_parsed(root, first, then)
        found = raised.value
        assert _Refusal(found.rule, found.path, dict(found.data)) == want
        with pytest.raises(DocumentError):
            _ = conflicts(root, p, q)
        return
    assert conflicts_parsed(root, first, then) == want
    assert conflicts(root, p, q) == want


def test_conflicts_parsed_takes_only_offline_forms() -> None:
    with pytest.raises(TypeError):
        _ = conflicts_parsed(QOS, parse(QOS, {}, PROFILE_QOS), parse(QOS, {}, None))
    with pytest.raises(TypeError):
        _ = conflicts_parsed(QOS, parse(QOS, {}, None), parse(QOS, {}, PROFILE_QOS))


def test_conflicts_refuses_a_document_that_is_not_json_before_reading_either() -> None:
    with pytest.raises(DocumentError) as raised:
        _ = conflicts(QOS, [], {"left": float("nan")})
    assert (raised.value.rule, raised.value.path) == ("not_json", Path())


def test_a_key_list_anchor_on_a_deleted_item_is_a_conflict() -> None:
    p = nest(RULES, {"Web": {"_op": "delete"}})
    q = nest(RULES, {"Mail": {"_position": {"after": ["Web"]}}})
    assert conflicts(QOS, p, q) == (_rules(ItemStep("Web")),)
    assert conflicts(QOS, q, p) == (_rules(ItemStep("Web")),)


def test_a_check_refuses_a_position_on_a_map_entry_both_documents_name() -> None:
    p: Json = {"entries": {"a": {"_position": "first"}}}
    with pytest.raises(DocumentError) as raised:
        _ = conflicts(DOC, p, {"entries": {"a": {}}})
    assert (raised.value.rule, raised.value.path) == (
        "directive",
        _at(FieldStep("entries"), EntryStep("a")),
    )


def test_a_pin_inside_an_item_body_is_an_unknown_key_in_a_check() -> None:
    p = nest(RULES, {"Web": {"_pin": {"level": 1}, "level": 2}})
    assert conflicts(QOS, p, nest(RULES, {"Web": {"level": 2}})) == ()
    q = nest(RULES, {"Web": {"_pin": {"level": 3}}})
    assert conflicts(QOS, p, q) == (_rules(ItemStep("Web"), FieldStep("_pin")),)


@pytest.mark.parametrize(("root", "p", "q", "want"), COMPOSE_SAMPLES)
def test_compose_parsed_composes_as_recorded(
    root: Object, p: Json, q: Json, want: Json | _Refusal
) -> None:
    first, then = parse(root, p, None), parse(root, q, None)
    if isinstance(want, _Refusal):
        with pytest.raises(DocumentError) as raised:
            _ = compose_parsed(root, first, then)
        found = raised.value
        assert _Refusal(found.rule, found.path, dict(found.data)) == want
        with pytest.raises(DocumentError):
            _ = compose(root, p, q)
        return
    assert unparse(compose_parsed(root, first, then)) == want
    assert compose(root, p, q) == want


def test_compose_parsed_takes_only_offline_forms() -> None:
    with pytest.raises(TypeError):
        _ = compose_parsed(QOS, parse(QOS, {}, PROFILE_QOS), parse(QOS, {}, None))
    with pytest.raises(TypeError):
        _ = compose_parsed(QOS, parse(QOS, {}, None), parse(QOS, {}, PROFILE_QOS))


def test_compose_gives_a_value_that_shares_nothing_with_its_documents() -> None:
    p: Json = {"tags": ["a"], "inner": {"alpha": 1}}
    composed = compose(DOC, p, {"left": 1})
    assert isinstance(composed, dict)
    tags = composed["tags"]
    assert isinstance(tags, list)
    tags.append("b")
    assert p == {"tags": ["a"], "inner": {"alpha": 1}}


def _names(source: str) -> set[str]:
    return {
        node.id
        for node in ast.walk(ast.parse(source))
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load)
    }


def test_the_composer_reads_no_directive_from_json() -> None:
    source = inspect.getsource(compose_module)
    forbidden = {"op_of", "unpinned", "wanted", "OP", "POSITION", "PIN", "NEW"}
    assert not forbidden & _names(source)


@pytest.mark.parametrize(
    ("p", "q"),
    [
        ({"entries": {"a": {"_position": "first"}}}, {"entries": {"a": {}}}),
        ({"entries": {"a": {}}}, {"entries": {"a": {"_position": "first"}}}),
    ],
)
def test_a_position_on_a_map_entry_is_refused_where_two_entries_meet(
    p: Json, q: Json
) -> None:
    with pytest.raises(DocumentError) as raised:
        _ = compose(DOC, p, q)
    assert (raised.value.rule, raised.value.path) == (
        "directive",
        _at(FieldStep("entries"), EntryStep("a")),
    )


def test_an_anchor_written_as_a_key_list_follows_a_rename() -> None:
    p = nest(RULES, {"Web": {"name": "Web2"}, "Mail": {"level": 1}})
    q = nest(RULES, {"Mail": {"_position": {"after": ["Web2"]}}})
    assert compose(QOS, p, q) == nest(
        RULES,
        {"Web": {"name": "Web2"}, "Mail": {"level": 1, "_position": {"after": "Web"}}},
    )


def test_an_anchor_written_as_a_key_list_on_a_deleted_item_is_refused() -> None:
    p = nest(RULES, {"Voice": {"_position": {"after": ["Web"]}}})
    q = nest(RULES, {"Web": {"_op": "delete"}})
    with pytest.raises(DocumentError) as raised:
        _ = compose(QOS, p, q)
    assert raised.value.path == _rules(ItemStep("Voice"))


def test_a_masked_secret_over_a_faulty_pin_is_refused_as_a_directive() -> None:
    with pytest.raises(DocumentError) as raised:
        _ = compose(DOC, {"passWord": {"_pin": "x", "y": 1}}, {"passWord": MASK})
    assert (raised.value.rule, raised.value.path) == (
        "directive",
        _at(FieldStep("passWord")),
    )


def test_a_pin_inside_an_item_body_is_copied_as_an_unknown_key() -> None:
    p = nest(RULES, {"Web": {"_pin": {"level": 1}}})
    q = nest(RULES, {"Web": {"level": 2}})
    assert compose(QOS, p, q) == nest(
        RULES, {"Web": {"_pin": {"level": 1}, "level": 2}}
    )


def _prefixes(read: Json) -> list[Json]:
    assert isinstance(read, dict)
    segments = read["segments"]
    assert isinstance(segments, list)
    segment = segments[0]
    assert isinstance(segment, dict)
    bgp = segment["bgp"]
    assert isinstance(bgp, dict)
    items = bgp["aggregation"]
    assert isinstance(items, list)
    return [item["prefix"] for item in items if isinstance(item, dict)]


def test_a_text_anchor_selects_the_item_a_key_list_anchor_did() -> None:
    p = _aggregation({_PREFIX_12: {"asSet": True}})
    q = _aggregation(
        {_PREFIX_10: {"_op": "add", "_position": {"after": ["12.0.0.0", 8]}}}
    )
    listed = _aggregation(
        {
            _PREFIX_12: {"asSet": True},
            _PREFIX_10: {"_op": "add", "_position": {"after": ["12.0.0.0", 8]}},
        }
    )
    stored: Json = {
        "segments": [
            {
                "segment": _KEY_Y,
                "bgp": {
                    "aggregation": [
                        {"prefix": "9.0.0.0", "prefix_length": 8},
                        {"prefix": "12.0.0.0", "prefix_length": 8},
                    ]
                },
            }
        ]
    }
    ctx = Context(Scope("edge", "deviceSettings"))
    composed = compose(DS, p, q)
    assert composed != listed
    read = target(DS, composed, stored, ctx=ctx)
    assert read == target(DS, listed, stored, ctx=ctx)
    assert _prefixes(read) == ["9.0.0.0", "12.0.0.0", "10.0.0.0"]
