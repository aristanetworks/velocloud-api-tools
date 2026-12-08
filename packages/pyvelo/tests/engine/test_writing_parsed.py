import json
from typing import Annotated, Any, Literal
from uuid import UUID

import pytest
from hypothesis import given
from hypothesis import strategies as st
from pydantic import MISSING
from pydantic import Field as ModelField
from pyvelo.core import Alias, NewItemId, VcoModel
from pyvelo.core.fields import KeyField
from pyvelo.engine import choices, normalize, pairing, writing
from pyvelo.engine import diff as differ
from pyvelo.engine.diff import apply, diff
from pyvelo.engine.document import Context, DocumentError, nest, read_document
from pyvelo.engine.grammar import parse, refusals, unparse
from pyvelo.engine.json import Json, same_json
from pyvelo.engine.paths import AtStep, EntryStep, FieldStep, ItemStep, Path
from pyvelo.engine.places import Layer, Scope
from pyvelo.engine.schema import MODULE_ROOTS, WRITTEN_ROOTS, Object, schema_of
from pyvelo.engine.writing import document, document_parsed

from .document_support import PROFILE_QOS, QOS, RULES, qos
from .laws import judged
from .strategies import (
    PROPERTY_SETTINGS,
    cases_of_two,
    documents,
    edited,
    strip_secrets,
)
from .test_document_of_edits import HOPS
from .test_target_lists import rule
from .writer_samples import DOC, SAMPLES

type Expected = Json | tuple[str, Path]

EXPECTED: dict[str, Expected] = {
    "a rename under the same alt key": {
        "segments": {'"Global Segment"': {"rules": {"Web": {"name": "Web2"}}}}
    },
    "an add after a named item": {
        "segments": {
            '"Global Segment"': {
                "rules": {
                    "Voice": {
                        "name": "Voice",
                        "match": {"destination": "any"},
                        "action": {
                            "edge2EdgeRouteAction": {},
                            "edge2DataCenterRouteAction": {},
                            "edge2CloudRouteAction": {},
                            "QoS": {},
                        },
                        "priority": "normal",
                        "service_class": "transactional",
                        "_position": {"after": "Web"},
                    }
                }
            }
        }
    },
    "a delete": {
        "segments": {'"Global Segment"': {"rules": {"Mail": {"_op": "delete"}}}}
    },
    "a move to first": {
        "segments": {'"Global Segment"': {"rules": {"Voice": {"_position": "first"}}}}
    },
    "an add at the front with a stored unmodeled key": {
        "segments": {
            '"Global Segment"': {
                "rules": {
                    "Voice": {
                        "name": "Voice",
                        "match": {"destination": "any"},
                        "action": {
                            "edge2EdgeRouteAction": {},
                            "edge2DataCenterRouteAction": {},
                            "edge2CloudRouteAction": {},
                            "QoS": {},
                        },
                        "_vendor": 1,
                        "priority": "normal",
                        "service_class": "transactional",
                        "_position": "first",
                    }
                }
            }
        }
    },
    "a stored unmodeled key changed in an item": {
        "segments": {'"Global Segment"': {"rules": {"Web": {"_vendor": 2, "level": 3}}}}
    },
    "a change of kind": {
        "dslSettings": {"mode": "vdsl2", "properties": {"profile": "17a"}}
    },
    "a positional list edit": {
        "hops": [{"address": "a", "weight": 1}, {"address": "c", "weight": 2}]
    },
    "a positional list item added": {
        "hops": [{"address": "a", "weight": 1}, {"address": "c", "weight": 2}]
    },
    "a removed field with a default": {
        "qoe": {"video": {"latency": {"yellow": 25, "red": 65}}}
    },
    "a wireless interface added": {
        "lan": {
            "interfaces": [
                {"name": "WLAN1", "ssid": "guest", "passphrase": "placeholder"}
            ]
        }
    },
    "a value set to null": {"note": None},
    "an unmodeled key changed beside a field": {"note": "b", "_vendor": 2},
    "a map entry added, changed and removed": {
        "entries": {"a": {"alpha": 5}, "d": {"beta": 4}, "b": {"_op": "delete"}}
    },
    "a map entry added with an unmodeled key": {
        "entries": {"a": {"alpha": 1, "_vendor": 2}}
    },
    "a by-value list changed": {"tags": ["b", "c", "a"]},
    "a keyed list in its own order": {"rows": {"a": {"size": 3}, "c": {"name": "c"}}},
    "a change of tagged variant": {"port": {"kind": "r", "shared": 5}},
    "a field of a tagged variant changed": {"port": {"shared": 6}},
    "a list value item added to a flagged list": {
        "segments": [{"segment": {"name": ""}, "css": {"sites": []}}]
    },
    "an added item with a section a layer declares no default for": {
        "segments": {'""': {"css": {}}}
    },
    "a changed server-owned alt key": (
        "not_expressible",
        Path(
            steps=(
                FieldStep(wire="segments"),
                ItemStep(key="Global Segment"),
                FieldStep(wire="rules"),
                ItemStep(key="Web"),
            )
        ),
    ),
    "a nullable field removed with no default": (
        "not_expressible",
        Path(steps=(FieldStep(wire="note"),)),
    ),
    "a stored unmodeled key removed": (
        "not_expressible",
        Path(steps=(FieldStep(wire="legacy"),)),
    ),
    "a change to an untagged variant its keys do not tell": (
        "not_expressible",
        Path(steps=(FieldStep(wire="choice"),)),
    ),
    "a null map entry": (
        "not_expressible",
        Path(steps=(FieldStep(wire="hops"), EntryStep(key="b"))),
    ),
    "nothing changed": {},
}


def test_every_sample_has_a_recorded_result() -> None:
    assert [name for name, *_ in SAMPLES] == list(EXPECTED)


@pytest.mark.parametrize(("name", "root", "stored", "after", "scope"), SAMPLES)
def test_document_parsed_prints_what_the_earlier_document_gave(
    name: str, root: Object, stored: Json, after: Json, scope: Scope
) -> None:
    edits = diff(root, stored, after, scope)
    expected = EXPECTED[name]
    if isinstance(expected, tuple):
        with pytest.raises(DocumentError) as raised:
            _ = document_parsed(root, edits, stored, scope)
        assert (raised.value.rule, raised.value.path) == expected
        return
    parsed = document_parsed(root, edits, stored, scope)
    printed = json.dumps(expected)
    assert json.dumps(unparse(parsed)) == printed
    assert json.dumps(document(root, edits, stored, scope)) == printed


def test_an_unmodeled_stored_key_is_written_as_a_refusal_that_prints_as_stored() -> (
    None
):
    name = "an unmodeled key changed beside a field"
    _, root, stored, after, scope = next(s for s in SAMPLES if s[0] == name)
    parsed = document_parsed(root, diff(root, stored, after, scope), stored, scope)
    assert [(r.rule, r.key, r.source) for r in refusals(parsed)] == [
        ("directive", "_vendor", 2)
    ]


@pytest.mark.parametrize("keyed", [False, True], ids=["whole-list", "keyed-merge"])
def test_writer_output_for_a_stored_item_with_an_unknown_key_reads_back(
    *, keyed: bool
) -> None:
    extension: Json = {"revision": 7, "data": [True, 1, 1.0, None]}
    stored: Json
    after: Json
    if keyed:
        root, scope = QOS, PROFILE_QOS
        web = rule("Web", ruleLogicalId="a", vendorExtension=extension)
        mail = rule("Mail", ruleLogicalId="b", vendorExtension={"revision": 8})
        stored = qos(web, mail)
        after = qos(mail, {**web, "name": "Web2"})
    else:

        class Hop(VcoModel):
            id: Annotated[UUID | MISSING, NewItemId()] = MISSING
            weight: int

        class Hops(VcoModel):
            hops: list[Hop] = ModelField(default_factory=list)

        root, scope = schema_of(Hops), Scope()
        first: dict[str, Json] = {
            "id": "00000000-0000-4000-9000-000000000001",
            "weight": 1,
            "vendorExtension": extension,
        }
        second: dict[str, Json] = {
            "id": "00000000-0000-4000-9000-000000000002",
            "weight": 2,
            "vendorExtension": {"revision": 8},
        }
        stored = {"hops": [first, second]}
        after = {"hops": [second, {**first, "weight": 3}]}

    printed = document(root, diff(root, stored, after, scope), stored, scope)
    updated = read_document(root, printed, stored, ctx=Context(scope)).value
    assert json.dumps(updated, sort_keys=True) == json.dumps(after, sort_keys=True)
    assert "vendorExtension" not in json.dumps(printed)


@pytest.mark.parametrize(
    ("kind", "extension"),
    [("wired", {"vendorExtension": {"revision": 7}}), ("radio", {})],
)
@pytest.mark.parametrize("form", ["list", "keyed"])
def test_an_exact_item_rebuild_keeps_unknown_fields_of_the_same_kind(
    kind: str, extension: dict[str, Json], form: str
) -> None:
    class Wired(VcoModel):
        kind: Literal["wired"] = "wired"
        name: str

    class Radio(VcoModel):
        kind: Literal["radio"] = "radio"
        name: str

    class Ports(VcoModel):
        ports: Annotated[
            list[Annotated[Wired | Radio, ModelField(discriminator="kind")]],
            KeyField("name"),
        ] = ModelField(default_factory=list)

    class Config(VcoModel):
        settings: Ports = ModelField(default_factory=Ports)

    stored: Json = {
        "settings": {
            "ports": [
                {"kind": "wired", "name": "a", "vendorExtension": {"revision": 7}}
            ]
        }
    }
    body: Json = {"kind": kind, "name": "a"}
    ports: Json = [body] if form == "list" else {"a": body}
    printed: Json = {"settings": {"_exact": {"ports": ports}}}

    assert read_document(schema_of(Config), printed, stored).value == {
        "settings": {"ports": [{"kind": kind, "name": "a", **extension}]}
    }


def test_an_exact_item_rebuild_does_not_change_its_untagged_kind() -> None:
    class Wired(VcoModel):
        name: str
        address: str
        speed: int | MISSING = MISSING

    class Radio(VcoModel):
        name: str
        vendor_extension: Annotated[dict[str, int], Alias("vendorExtension")]

    class Ports(VcoModel):
        ports: Annotated[list[Radio | Wired], KeyField("name")] = ModelField(
            default_factory=list
        )

    class Config(VcoModel):
        settings: Ports = ModelField(default_factory=Ports)

    stored: Json = {
        "settings": {
            "ports": [
                {
                    "name": "a",
                    "address": "x",
                    "speed": 10,
                    "vendorExtension": {"revision": 7},
                }
            ]
        }
    }
    printed: Json = {"settings": {"_exact": {"ports": [{"name": "a", "address": "y"}]}}}

    assert read_document(schema_of(Config), printed, stored).value == {
        "settings": {"ports": [{"name": "a", "address": "y"}]}
    }


@pytest.mark.parametrize("keyed", [False, True], ids=["whole-list", "keyed-merge"])
@pytest.mark.parametrize(
    ("key", "new"),
    [("newVendorExtension", {}), ("vendorExtension", {"revision": 8})],
)
def test_a_hand_written_unknown_item_field_is_refused(
    key: str, new: Json, *, keyed: bool
) -> None:
    extension: Json = {"revision": 7}
    stored: Json
    printed: Json
    if keyed:
        root, scope = QOS, PROFILE_QOS
        stored = qos(rule("Web", vendorExtension=extension))
        printed = nest(RULES, {"Web": {key: new}})
        item = RULES.child(ItemStep("Web"))
    else:
        root, scope = HOPS, Scope()
        stored = {"hops": [{"address": "a", "vendorExtension": extension}]}
        printed = {"hops": [{"address": "a", key: new}]}
        item = Path((FieldStep("hops"), AtStep(0)))

    with pytest.raises(DocumentError) as raised:
        _ = read_document(root, printed, stored, ctx=Context(scope))
    assert (raised.value.rule, raised.value.path) == (
        "unknown_key",
        item.child(FieldStep(key)),
    )


def test_a_root_replaced_by_a_non_object_is_not_expressible() -> None:
    root, scope = DOC, Scope()
    stored: Json = {"tags": ["a"]}
    for after in (None, [], "x"):
        edits = diff(root, stored, after, scope)
        with pytest.raises(DocumentError) as raised:
            _ = document_parsed(root, edits, stored, scope)
        assert (raised.value.rule, raised.value.path) == ("not_expressible", Path())


@pytest.mark.parametrize(("name", "root", "stored", "after", "scope"), SAMPLES)
def test_c7_a_printed_document_of_edits_parses_to_itself(
    name: str, root: Object, stored: Json, after: Json, scope: Scope
) -> None:
    if isinstance(EXPECTED[name], tuple):
        return
    written = document_parsed(root, diff(root, stored, after, scope), stored, scope)
    assert parse(root, unparse(written), scope) == written


@PROPERTY_SETTINGS
@given(cases_of_two())
def test_c7_a_generated_document_of_edits_parses_to_itself(
    case: tuple[str, Layer, Json, Json],
) -> None:
    module, layer, s, t = case
    root, scope = schema_of(MODULE_ROOTS[module]), Scope(layer, module)
    s, t = strip_secrets(root, s), strip_secrets(root, t)
    written = document_parsed(root, diff(root, s, t, scope), s, scope)
    judged()
    assert parse(root, unparse(written), scope) == written


def _keyed_in_a_write(
    monkeypatch: pytest.MonkeyPatch, n: int, prefix: str = "r"
) -> int:
    calls = [0]
    key_of = pairing.key_of

    def counted(*args: Any) -> Any:
        calls[0] += 1
        return key_of(*args)

    rules: list[dict[str, Json]] = [
        {"name": f"{prefix}{i}", "ruleLogicalId": f"id{i}"} for i in range(n)
    ]
    stored = qos(*rules)
    match: Json = {"dscp": 5}
    after = qos(*({**rule, "match": match} for rule in rules))
    edits = diff(QOS, stored, after, PROFILE_QOS)
    with monkeypatch.context() as patch:
        patch.setattr(pairing, "key_of", counted)
        document(QOS, edits, stored, PROFILE_QOS)
    return calls[0]


def test_the_writer_keys_each_stored_rule_a_fixed_number_of_times(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    small = _keyed_in_a_write(monkeypatch, 200)
    large = _keyed_in_a_write(monkeypatch, 2000)
    assert large <= 30 * 2000
    assert large / small <= 10.5


def test_the_writer_keys_rules_named_in_numeric_text_a_fixed_number_of_times(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    small = _keyed_in_a_write(monkeypatch, 200, prefix="")
    large = _keyed_in_a_write(monkeypatch, 2000, prefix="")
    assert large <= 30 * 2000
    assert large / small <= 10.5


def _keyed_adding_in_a_write(monkeypatch: pytest.MonkeyPatch, n: int) -> int:
    calls = [0]
    key_of = pairing.key_of

    def counted(*args: Any) -> Any:
        calls[0] += 1
        return key_of(*args)

    rules: list[dict[str, Json]] = [
        {"name": f"r{i}", "ruleLogicalId": f"id{i}"} for i in range(n)
    ]
    added: list[dict[str, Json]] = [{"name": f"new{i}"} for i in range(n)]
    stored = qos(*rules)
    after = qos(*rules, *added)
    edits = diff(QOS, stored, after, PROFILE_QOS)
    with monkeypatch.context() as patch:
        patch.setattr(pairing, "key_of", counted)
        patch.setattr(writing, "key_of", counted)
        document(QOS, edits, stored, PROFILE_QOS)
    return calls[0]


def test_writing_many_added_rules_keys_each_list_a_fixed_number_of_times(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    small = _keyed_adding_in_a_write(monkeypatch, 500)
    large = _keyed_adding_in_a_write(monkeypatch, 2000)
    assert large / small <= 4.5


def _defaults_read_in_a_write(monkeypatch: pytest.MonkeyPatch, n: int) -> int:
    calls = [0]
    holds_default = normalize.holds_default

    def counted(*args: Any) -> Any:
        calls[0] += 1
        return holds_default(*args)

    rules: list[dict[str, Json]] = [
        {"name": f"r{i}", "ruleLogicalId": f"id{i}"} for i in range(n)
    ]
    added: list[dict[str, Json]] = [{"name": f"new{i}"} for i in range(n)]
    stored = qos(*rules)
    edits = diff(QOS, stored, qos(*rules, *added), PROFILE_QOS)
    with monkeypatch.context() as patch:
        patch.setattr(choices, "holds_default", counted)
        patch.setattr(choices, "_WANTED_DEFAULTS", {}, raising=False)
        patch.setattr(choices, "_WANTED_TEXT", [0], raising=False)
        document(QOS, edits, stored, PROFILE_QOS)
    return calls[0]


def test_writing_many_added_rules_reads_each_row_default_once(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    small = _defaults_read_in_a_write(monkeypatch, 20)
    large = _defaults_read_in_a_write(monkeypatch, 200)
    assert 0 < small == large


def _written(
    root: Object, stored: Json, after: Json, scope: Scope
) -> Json | tuple[str, Path]:
    try:
        return document(root, diff(root, stored, after, scope), stored, scope)
    except DocumentError as error:
        return error.rule, error.path


@pytest.mark.parametrize("module", WRITTEN_ROOTS)
@pytest.mark.parametrize("layer", ["edge", "profile"])
@PROPERTY_SETTINGS
@given(data=st.data())
def test_a_write_from_a_shared_value_is_the_write_from_a_copied_one(
    module: str, layer: Layer, data: st.DataObject
) -> None:
    root, scope = schema_of(MODULE_ROOTS[module]), Scope(layer, module)
    stored = data.draw(documents(root, layer))
    after = data.draw(edited(root, stored))
    shared = _written(root, stored, after, scope)
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(writing, "apply_shared", apply)
        copied = _written(root, stored, after, scope)
    if isinstance(copied, tuple):
        assert shared == copied
    else:
        assert not isinstance(shared, tuple)
        assert json.dumps(shared, sort_keys=True) == json.dumps(copied, sort_keys=True)


def _compared_in_a_write(monkeypatch: pytest.MonkeyPatch, n: int) -> int:
    calls = [0]

    def counted(a: Json, b: Json) -> bool:
        calls[0] += a is not b
        return same_json(a, b)

    rules: list[dict[str, Json]] = [
        {"name": f"r{i}", "ruleLogicalId": f"id{i}", "match": {"dscp": i}}
        for i in range(n)
    ]
    last: dict[str, Json] = {**rules[-1], "match": {"dscp": -1}}
    changed = [*rules[:-1], last]
    stored = qos(*rules)
    edits = diff(QOS, stored, qos(*changed), PROFILE_QOS)
    with monkeypatch.context() as patch:
        patch.setattr(differ, "same_json", counted)
        document(QOS, edits, stored, PROFILE_QOS)
    return calls[0]


def test_a_write_compares_the_rules_its_edits_leave_alone_by_identity(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    small = _compared_in_a_write(monkeypatch, 20)
    large = _compared_in_a_write(monkeypatch, 200)
    assert 0 < small == large
