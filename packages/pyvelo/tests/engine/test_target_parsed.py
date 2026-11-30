from typing import Annotated, Literal

import pytest
from pydantic import MISSING
from pydantic import Field as ModelField
from pyvelo.core import Alias, Secret, VcoModel
from pyvelo.engine.document import Context, DocumentError, nest, read_document
from pyvelo.engine.grammar import parse
from pyvelo.engine.json import Json
from pyvelo.engine.paths import FieldStep, Path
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

SAMPLES: list[tuple[Object, Context, Json, Json]] = [
    (FIREWALL, Context(PROFILE_FW), {SYSLOG: {"_pin": True}}, {}),
    (FIREWALL, Context(EDGE_FW, profile=PROFILE), {SYSLOG: {"_pin": True}}, {}),
    (FIREWALL, Context(EDGE_FW, profile=PROFILE), {SYSLOG: None}, {SYSLOG: False}),
    (FIREWALL, Context(EDGE_FW, profile=PROFILE), {SYSLOG: None}, {}),
    (FIREWALL, Context(EDGE_FW, profile=PROFILE), {SERVICES: {}}, {}),
    (
        FIREWALL,
        Context(EDGE_FW, profile=PROFILE),
        {SERVICES: {"loggingEnabled": True}},
        {},
    ),
    (FIREWALL, Context(EDGE_FW, profile={ENABLED: False}), {ENABLED: True}, {}),
    (FIREWALL, Context(EDGE_FW), {ENABLED: None}, {ENABLED: True}),
    (QOS, Context(PROFILE_QOS), {"segments": {}}, qos({"name": "Web"})),
    (
        QOS,
        Context(EDGE_QOS),
        nest(RULES, {"Web": {"name": "Web2"}}),
        qos({"name": "Web"}),
    ),
    (
        PORT,
        Context(),
        {"port": {"kind_": "w", "pass_word": "x"}},
        {"port": {"kind": "r", "shared": 5, "passWord": "x"}},
    ),
    (
        PORT,
        Context(),
        {"port": {"kind_": "w", "pass_word": MASK}},
        {"port": {"kind": "r", "shared": 5, "passWord": "x"}},
    ),
]


@pytest.mark.parametrize("sample", range(len(SAMPLES)))
def test_read_parsed_gives_what_read_document_gives(sample: int) -> None:
    root, ctx, document, stored = SAMPLES[sample]
    parsed = parse(root, document, ctx.scope)
    assert read_parsed(parsed, stored, ctx=ctx) == read_document(
        root, document, stored, ctx=ctx
    )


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
