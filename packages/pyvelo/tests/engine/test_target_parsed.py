from typing import Annotated, Literal

import pytest
from pydantic import MISSING
from pydantic import Field as ModelField
from pyvelo.core import Alias, Secret, VcoModel
from pyvelo.engine.document import (
    Context,
    DocumentError,
    Note,
    Reading,
    nest,
    read_document,
)
from pyvelo.engine.grammar import parse
from pyvelo.engine.json import Json
from pyvelo.engine.paths import FieldStep, ItemStep, Path
from pyvelo.engine.reading import read_parsed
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
    qos,
)

SYSLOG = FIREWALL.field("syslog_forwarding").wire
SERVICES = FIREWALL.field("services").wire
ENABLED = FIREWALL.field("stateful_firewall_enabled").wire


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


def _at(*steps: FieldStep | ItemStep) -> Path:
    return Path(steps)


def _wires(*wires: str) -> tuple[Path, ...]:
    return tuple(_at(FieldStep(wire)) for wire in wires)


TIMEOUTS: Json = {
    "establishedTcpFlowTimeout": 7440,
    "nonEstablishedTcpFlowTimeout": 240,
    "udpFlowTimeout": 300,
    "otherFlowTimeout": 60,
}
GLOBAL = (FieldStep("segments"), ItemStep("Global Segment"))
RULES_AT = (*GLOBAL, FieldStep("rules"))
PORT_STORED: Json = {"port": {"kind": "r", "shared": 5, "passWord": "x"}}
PORT_READ = Reading(
    {"port": {"kind": "w", "shared": 5}},
    reached=(_at(FieldStep("port")), _at(FieldStep("port"), FieldStep("kind"))),
)

SAMPLES: list[tuple[Object, Context, Json, Json, Reading]] = [
    (
        FIREWALL,
        Context(PROFILE_FW),
        {SYSLOG: {"_pin": True}},
        {},
        Reading({SYSLOG: True}, pins=_wires(SYSLOG), reached=_wires(SYSLOG)),
    ),
    (
        FIREWALL,
        Context(EDGE_FW, profile=PROFILE),
        {SYSLOG: {"_pin": True}},
        {},
        Reading({SYSLOG: True}, pins=_wires(SYSLOG), reached=_wires(SYSLOG)),
    ),
    (
        FIREWALL,
        Context(EDGE_FW, profile=PROFILE),
        {SYSLOG: None},
        {SYSLOG: False},
        Reading({}, reached=_wires(SYSLOG)),
    ),
    (
        FIREWALL,
        Context(EDGE_FW, profile=PROFILE),
        {SYSLOG: None},
        {},
        Reading({}, reached=_wires(SYSLOG)),
    ),
    (FIREWALL, Context(EDGE_FW, profile=PROFILE), {SERVICES: {}}, {}, Reading({})),
    (
        FIREWALL,
        Context(EDGE_FW, profile=PROFILE),
        {SERVICES: {"loggingEnabled": True}},
        {},
        Reading(
            {SERVICES: {"ssh": {"enabled": True}, "loggingEnabled": True}},
            reached=(
                _at(FieldStep(SERVICES), FieldStep("loggingEnabled")),
                _at(FieldStep(SERVICES)),
            ),
        ),
    ),
    (
        FIREWALL,
        Context(EDGE_FW, profile={ENABLED: False}),
        {ENABLED: True},
        {},
        Reading(
            {
                ENABLED: True,
                "statefulFirewallSettings": TIMEOUTS,
                "statefulFirewallSettingsV6": TIMEOUTS,
            },
            reached=_wires(
                ENABLED, "statefulFirewallSettings", "statefulFirewallSettingsV6"
            ),
        ),
    ),
    (
        FIREWALL,
        Context(EDGE_FW),
        {ENABLED: None},
        {ENABLED: True},
        Reading(
            {},
            reached=_wires(
                ENABLED, "statefulFirewallSettings", "statefulFirewallSettingsV6"
            ),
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
            reached=(
                _at(*RULES_AT, ItemStep("Web"), FieldStep("name")),
                _at(*RULES_AT, ItemStep("Web2")),
            ),
            ordered=(_at(*RULES_AT),),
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
