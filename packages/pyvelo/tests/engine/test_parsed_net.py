import json
from typing import Annotated, Literal

import pytest
from pydantic import MISSING
from pydantic import Field as ModelField
from pyvelo.core import Alias, Secret, VcoModel
from pyvelo.engine.diff import diff
from pyvelo.engine.document import (
    Context,
    DocumentError,
    compose,
    conflicts,
    document,
    nest,
    read_document,
)
from pyvelo.engine.grammar import parse
from pyvelo.engine.json import Json
from pyvelo.engine.paths import AtStep, FieldStep, ItemStep, Path
from pyvelo.engine.places import Scope
from pyvelo.engine.schema import Object, schema_of

from .document_support import FIREWALL, PROFILE_FW, PROFILE_QOS, QOS, RULES, qos
from .writer_samples import DOC

FIREWALL_STORED: Json = {
    "segments": [{"segment": {"segmentId": 0, "name": "global"}, "outbound": []}]
}
FIREWALL_SEGMENT = (FieldStep("segments"), ItemStep("global"))
QOS_RULES = (FieldStep("segments"), ItemStep("Global Segment"), FieldStep("rules"))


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


class _Keys(VcoModel):
    keys: Annotated[list[str], Secret()] = ModelField(default_factory=list)


def _refused(
    root: Object, document: Json, stored: Json, ctx: Context
) -> tuple[str, Path]:
    with pytest.raises(DocumentError) as raised:
        _ = read_document(root, document, stored, ctx=ctx)
    return raised.value.rule, raised.value.path


def test_a_selector_naming_nothing_before_an_unknown_key_is_refused_first() -> None:
    document: Json = {
        "segments": {"global": {"outbound": {"#9": {}}, "segment": {"nope": 1}}}
    }
    ctx = Context(PROFILE_FW)
    assert _refused(FIREWALL, document, FIREWALL_STORED, ctx) == (
        "no_item",
        Path((*FIREWALL_SEGMENT, FieldStep("outbound"), AtStep(9))),
    )


def test_an_unknown_key_before_a_selector_naming_nothing_is_refused_first() -> None:
    document: Json = {
        "segments": {"global": {"segment": {"nope": 1}, "outbound": {"#9": {}}}}
    }
    ctx = Context(PROFILE_FW)
    assert _refused(FIREWALL, document, FIREWALL_STORED, ctx) == (
        "unknown_key",
        Path((*FIREWALL_SEGMENT, FieldStep("segment"), FieldStep("nope"))),
    )


def test_a_key_of_the_old_kind_beside_a_new_kind_reads_as_c3_reads_it() -> None:
    root = schema_of(_Port)
    stored: Json = {"port": {"kind": "r", "shared": 5, "passWord": "x"}}
    document: Json = {"port": {"kind_": "w", "pass_word": "x"}}
    assert read_document(root, document, stored).value == {
        "port": {"kind": "w", "shared": 5}
    }
    other: Json = {"port": {"kind_": "w", "pass_word": "y"}}
    rule, _ = _refused(root, other, stored, Context())
    assert rule == "unknown_key"


def test_compose_copies_a_faulty_entry_the_second_never_touches() -> None:
    faulty = nest(RULES, {"r": {"_op": "bogus"}})
    elsewhere: Json = {"serviceRateLimit": {"enabled": True}}
    assert compose(QOS, faulty, elsewhere) == {
        "segments": {'"Global Segment"': {"rules": {"r": {"_op": "bogus"}}}},
        "serviceRateLimit": {"enabled": True},
    }
    beside: Json = {
        "segments": {'"Global Segment"': {"cosMapping": {"override": True}}}
    }
    assert compose(QOS, faulty, beside) == {
        "segments": {
            '"Global Segment"': {
                "rules": {"r": {"_op": "bogus"}},
                "cosMapping": {"override": True},
            }
        }
    }
    assert conflicts(QOS, faulty, beside) == ()


def test_compose_refuses_a_faulty_entry_in_a_list_the_second_also_names() -> None:
    first = nest(RULES, {"r": {"_op": "bogus"}, "Web": {"level": 1}})
    second = nest(RULES, {"Web": {"level": 2}})
    with pytest.raises(DocumentError) as raised:
        _ = compose(QOS, first, second)
    assert (raised.value.rule, raised.value.path) == (
        "directive",
        Path((*QOS_RULES, ItemStep("r"))),
    )


def test_a_mask_in_a_list_value_item_reads_as_text() -> None:
    root = schema_of(_Keys)
    document: Json = {"keys": ["***", "{ENCRYPTED}a"]}
    assert read_document(root, document, {}).value == document
    assert read_document(root, document, {"keys": ["x"]}).value == document


def test_a_literal_item_in_a_list_of_secrets_is_refused() -> None:
    document: Json = {"keys": ["***", "a"]}
    assert _refused(schema_of(_Keys), document, {}, Context()) == (
        "literal_secret",
        Path((FieldStep("keys"),)),
    )


def test_a_pin_inside_an_item_body_is_refused_as_a_directive() -> None:
    stored = qos({"name": "Web", "match": {}, "action": {}})
    ctx = Context(PROFILE_QOS)
    pin = FieldStep("_pin")
    for name, op in (("Web", {}), ("Mail", {"_op": "add"})):
        document = nest(RULES, {name: {**op, "_pin": 1}})
        assert _refused(QOS, document, stored, ctx) == (
            "directive",
            Path((*QOS_RULES, ItemStep(name), pin)),
        )
    assert _refused(QOS, nest(RULES, [{"_pin": 1}]), stored, ctx) == (
        "directive",
        Path((*QOS_RULES, AtStep(0), pin)),
    )


def test_a_stored_key_starting_with_an_underscore_is_written_back_as_stored() -> None:
    scope = Scope()
    stored: Json = {
        "entries": {"a": {"alpha": 1, "_vendor": 1}},
        "tags": ["x"],
    }
    after: Json = {
        "entries": {"a": {"alpha": 2, "_vendor": 3}, "b": {"_vendor": 4}},
        "tags": ["y"],
    }
    written = document(DOC, diff(DOC, stored, after, scope), stored, scope)
    assert json.dumps(written) == json.dumps(
        {
            "entries": {"a": {"alpha": 2, "_vendor": 3}, "b": {"_vendor": 4}},
            "tags": ["y"],
        }
    )


@pytest.mark.parametrize(
    "document", [{"keys": ["***", "hunter2"]}, {"keys": "hunter2"}]
)
def test_a_refused_literal_secret_is_not_kept_in_the_parse(document: Json) -> None:
    assert "hunter2" not in repr(parse(schema_of(_Keys), document, None))
