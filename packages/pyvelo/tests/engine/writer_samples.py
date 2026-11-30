from typing import Annotated, Literal

from pydantic import MISSING
from pydantic import Field as ModelField
from pyvelo.client.models.configuration.device_settings.routed_interface import (
    RoutedInterfaceSfpDsl,
)
from pyvelo.client.models.configuration.device_settings.segment import SegmentRoutes
from pyvelo.core import Alias, VcoModel
from pyvelo.core.fields import KeyField
from pyvelo.engine.annotations import OwnOrder
from pyvelo.engine.json import Json
from pyvelo.engine.places import Scope
from pyvelo.engine.schema import MODULE_ROOTS, Object, schema_of

from .document_support import PROFILE_QOS, QOS, qos
from .test_document_of_edits import HOPS, LOOSE
from .test_target_lists import rule

type Sample = tuple[str, Object, Json, Json, Scope]

UNSCOPED = Scope()
PROFILE_DS = Scope("profile", "deviceSettings")
EDGE_DS = Scope("edge", "deviceSettings")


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


class _Row(VcoModel):
    name: str
    size: int = 0


class _Doc(VcoModel):
    inner: _Inner = ModelField(default_factory=_Inner)
    tags: list[str] = ModelField(default_factory=list)
    entries: dict[str, _Inner] = ModelField(default_factory=dict)
    port: Annotated[_Wired | _Radio | MISSING, ModelField(discriminator="kind_")] = (
        MISSING
    )
    rows: Annotated[list[_Row], KeyField("name"), OwnOrder()] = ModelField(
        default_factory=list
    )


DOC = schema_of(_Doc)
DS = schema_of(MODULE_ROOTS["deviceSettings"])
DSL = schema_of(RoutedInterfaceSfpDsl)
ROUTES = schema_of(SegmentRoutes)
ADSL: Json = {"mode": "adsl2", "properties": {"pvc": "0", "vpi": "8", "vci": "35"}}
VDSL: Json = {"mode": "vdsl2", "properties": {"profile": "17a"}}
SFP: Json = {"name": "SFP1", "sfpType": "dsl", "override": True}
SEGMENT: Json = {"segment": {"name": ""}}

SAMPLES: tuple[Sample, ...] = (
    (
        "a rename under the same alt key",
        QOS,
        qos(rule("Web", ruleLogicalId="a"), rule("Mail", ruleLogicalId="b")),
        qos(rule("Web2", ruleLogicalId="a"), rule("Mail", ruleLogicalId="b")),
        PROFILE_QOS,
    ),
    (
        "an add after a named item",
        QOS,
        qos(rule("Web"), rule("Mail")),
        qos(rule("Web"), rule("Voice"), rule("Mail")),
        PROFILE_QOS,
    ),
    ("a delete", QOS, qos(rule("Web"), rule("Mail")), qos(rule("Web")), PROFILE_QOS),
    (
        "a move to first",
        QOS,
        qos(rule("Web"), rule("Mail"), rule("Voice")),
        qos(rule("Voice"), rule("Web"), rule("Mail")),
        PROFILE_QOS,
    ),
    (
        "an add at the front with a stored unmodeled key",
        QOS,
        qos(rule("Web")),
        qos(rule("Voice", _vendor=1), rule("Web")),
        PROFILE_QOS,
    ),
    (
        "a stored unmodeled key changed in an item",
        QOS,
        qos(rule("Web", _vendor=1)),
        qos(rule("Web", _vendor=2, level=3)),
        PROFILE_QOS,
    ),
    (
        "a change of kind",
        DSL,
        {**SFP, "dslSettings": ADSL},
        {**SFP, "dslSettings": VDSL},
        UNSCOPED,
    ),
    (
        "a positional list edit",
        HOPS,
        {"hops": [{"address": "a", "weight": 1}, {"address": "b", "weight": 2}]},
        {"hops": [{"address": "a", "weight": 1}, {"address": "c", "weight": 2}]},
        UNSCOPED,
    ),
    (
        "a positional list item added",
        HOPS,
        {"hops": [{"address": "a", "weight": 1}]},
        {"hops": [{"address": "a", "weight": 1}, {"address": "c", "weight": 2}]},
        UNSCOPED,
    ),
    (
        "a removed field with a default",
        QOS,
        {"qoe": {"video": {"latency": {"yellow": 1, "red": 2}}}},
        {"qoe": {}},
        PROFILE_QOS,
    ),
    (
        "a wireless interface added",
        DS,
        {"lan": {"interfaces": []}},
        {
            "lan": {
                "interfaces": [
                    {"name": "WLAN1", "ssid": "guest", "passphrase": "placeholder"}
                ]
            }
        },
        EDGE_DS,
    ),
    ("a value set to null", LOOSE, {"note": "a"}, {"note": None}, UNSCOPED),
    (
        "an unmodeled key changed beside a field",
        LOOSE,
        {"note": "a", "_vendor": 1},
        {"note": "b", "_vendor": 2},
        UNSCOPED,
    ),
    (
        "a map entry added, changed and removed",
        DOC,
        {"entries": {"a": {"alpha": 1}, "b": {"alpha": 2}, "c": {"alpha": 3}}},
        {"entries": {"a": {"alpha": 5}, "c": {"alpha": 3}, "d": {"beta": 4}}},
        UNSCOPED,
    ),
    (
        "a map entry added with an unmodeled key",
        DOC,
        {"entries": {}},
        {"entries": {"a": {"alpha": 1, "_vendor": 2}}},
        UNSCOPED,
    ),
    (
        "a by-value list changed",
        DOC,
        {"tags": ["a", "b"]},
        {"tags": ["b", "c", "a"]},
        UNSCOPED,
    ),
    (
        "a keyed list in its own order",
        DOC,
        {"rows": [{"name": "a", "size": 1}, {"name": "b", "size": 2}]},
        {"rows": [{"name": "b", "size": 2}, {"name": "c"}, {"name": "a", "size": 3}]},
        UNSCOPED,
    ),
    (
        "a change of tagged variant",
        DOC,
        {"port": {"kind": "w", "shared": 5, "port": 3}},
        {"port": {"kind": "r", "shared": 5}},
        UNSCOPED,
    ),
    (
        "a field of a tagged variant changed",
        DOC,
        {"port": {"kind": "w", "shared": 5, "port": 3}},
        {"port": {"kind": "w", "shared": 6, "port": 3}},
        UNSCOPED,
    ),
    (
        "a list value item added to a flagged list",
        DS,
        {"lan": {}, "segments": []},
        {"lan": {}, "segments": [{**SEGMENT, "css": {"sites": []}}]},
        PROFILE_DS,
    ),
    (
        "an added item lacking a default the reading fills",
        DS,
        {"lan": {}, "segments": [SEGMENT]},
        {"lan": {}, "segments": [{**SEGMENT, "css": {}}]},
        PROFILE_DS,
    ),
    (
        "a changed server-owned alt key",
        QOS,
        qos(rule("Web", ruleLogicalId="a")),
        qos(rule("Web", ruleLogicalId="b")),
        PROFILE_QOS,
    ),
    (
        "a nullable field removed with no default",
        LOOSE,
        {"note": "kept"},
        {},
        UNSCOPED,
    ),
    (
        "a stored unmodeled key removed",
        LOOSE,
        {"note": "kept", "legacy": 1},
        {"note": "kept"},
        UNSCOPED,
    ),
    (
        "a change of variant at an untagged union",
        LOOSE,
        {"choice": {"gamma": 1}},
        {"choice": {"delta": 2}},
        UNSCOPED,
    ),
    (
        "a change of variant the stored keys still pick",
        ROUTES,
        {"nsd": [{"name": "a", "nextHop": ["10.0.0.1"]}]},
        {"nsd": [{"name": "a", "metric": 3}]},
        EDGE_DS,
    ),
    (
        "a null map entry",
        LOOSE,
        {"hops": {"a": {"address": "x"}}},
        {"hops": {"a": {"address": "x"}, "b": None}},
        UNSCOPED,
    ),
    ("nothing changed", QOS, qos(rule("Web")), qos(rule("Web")), PROFILE_QOS),
)
