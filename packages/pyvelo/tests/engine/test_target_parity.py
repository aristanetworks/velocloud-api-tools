import json
from pathlib import Path as FilePath
from typing import Annotated

import pytest
from pydantic import MISSING, BeforeValidator
from pydantic import Field as ModelField
from pyvelo.client.models.configuration import FirewallData
from pyvelo.client.models.configuration.common import SegmentMetadata
from pyvelo.client.models.configuration.device_settings.segment import (
    DnsPrimaryProvider,
)
from pyvelo.client.models.configuration.qos.segment import QosSegment
from pyvelo.core import Layered, OverrideFlag, PatchError, Secret, VcoModel
from pyvelo.core.fields import KeyField
from pyvelo.core.layers import L
from pyvelo.core.rebase import Path as PatchPath
from pyvelo.engine.annotations import NewItemId, ServerOwned
from pyvelo.engine.diff import Set
from pyvelo.engine.document import Context, DocumentError, Reading
from pyvelo.engine.json import ABSENT, Json
from pyvelo.engine.paths import FieldStep, ItemStep, Path
from pyvelo.engine.places import Scope
from pyvelo.engine.schema import schema_of

from tests import target_parity  # pyright: ignore[reportImplicitRelativeImport]
from tests.target_parity import (  # pyright: ignore[reportImplicitRelativeImport]
    CATEGORIES,
    GOLDEN,
    NEW_ID,
    SKIPPED,
    Outcome,
    blank_new_ids,
    classify,
    compare,
    golden_order,
    lines_of,
    report_of,
    stale,
    summary_line,
    watched,
    write_golden,
    write_report,
)


class _Row(VcoModel):
    name: str = ""
    level: int = 0
    row_id: Annotated[str | MISSING, NewItemId()] = MISSING


class _Rows(VcoModel):
    count: int = 0
    stamp: Annotated[str | MISSING, ServerOwned()] = MISSING
    rows: Annotated[list[_Row], KeyField("name")] = ModelField(default_factory=list)


class _Flagged(Layered[L]):
    flag: Annotated[bool, OverrideFlag] = False


class _Flag(VcoModel):
    override: bool = False


class _Login(VcoModel):
    pass_word: Annotated[str | None, Secret()] = None


class _Mapped(VcoModel):
    cos_mapping: _Flag = ModelField(default_factory=_Flag)
    settings: _Flag = ModelField(default_factory=_Flag)


CTX = Context()
UNSCOPED = Scope()
EDGE = Scope("edge")
ROWS = schema_of(_Rows)


def refusal(kind: str, *parts: str) -> PatchError:
    return PatchError("refused", PatchPath(parts), kind)  # pyright: ignore[reportArgumentType]


def test_a_merge_and_its_reading_that_agree_are_the_same() -> None:
    outcome = compare(_Rows, {"count": 1}, {"count": 2}, {"count": 2}, CTX)
    assert outcome == Outcome("same", None, "")


def test_a_patch_both_refuse_is_both_refused() -> None:
    outcome = compare(_Rows, {}, {"bogus": 1}, refusal("unknown_field"), CTX)
    assert (outcome.kind, outcome.category) == ("both_refused", None)
    assert outcome.where.startswith("unknown_key")


def test_a_different_result_is_unlisted_at_its_wire_path() -> None:
    outcome = compare(_Rows, {"count": 1}, {"count": 2}, {"count": 3}, CTX)
    assert (outcome.kind, outcome.where) == ("unlisted", ".count")
    assert outcome.digest


def test_a_class_the_schema_refuses_is_skipped() -> None:
    outcome = compare(_Flagged, {}, {"flag": True}, {"flag": True}, CTX)
    assert outcome == Outcome("skipped", None, "_Flagged")


@pytest.mark.parametrize(
    "patch", [{"rows": {True: {}}}, {"rows": {("a",): {}, "a": {}}}]
)
def test_a_patch_with_no_json_form_the_old_engine_refuses_is_both_refused(
    patch: object,
) -> None:
    outcome = compare(_Rows, {}, patch, refusal("not_json"), CTX)
    assert outcome == Outcome("both_refused", None, "no JSON form; not_json")
    unlisted = compare(_Rows, {}, patch, {}, CTX)
    assert (unlisted.kind, unlisted.where) == ("unlisted", "no JSON form")


def test_new_item_ids_the_stored_value_lacks_are_blanked() -> None:
    root = schema_of(_Rows)
    before: Json = {"rows": [{"name": "a", "rowId": "kept"}]}
    value: Json = {
        "rows": [{"name": "a", "rowId": "kept"}, {"name": "b", "rowId": "x"}]
    }
    blanked = blank_new_ids(root, before, value)
    assert blanked == {
        "rows": [{"name": "a", "rowId": "kept"}, {"name": "b", "rowId": NEW_ID}]
    }


def test_items_added_with_different_new_ids_are_the_same() -> None:
    patch: Json = {"rows": {"b": {"_op": "add"}}}
    after: Json = {"rows": [{"name": "b", "level": 0, "rowId": "old-engine-id"}]}
    outcome = compare(_Rows, {"rows": []}, patch, after, CTX)
    assert outcome.kind == "same"


def test_a_missing_name_the_reading_creates_is_listed() -> None:
    patch: Json = {"rows": {"b": {"level": 1}}}
    old = refusal("no_item", "rows", "b")
    outcome = compare(_Rows, {"rows": []}, patch, old, CTX)
    assert (outcome.kind, outcome.category) == ("listed", "missing_name_creates")
    assert outcome.where == "old no_item"
    elsewhere = refusal("no_item", "count")
    assert compare(_Rows, {"rows": []}, patch, elsewhere, CTX).kind == "unlisted"


def test_a_delete_of_nothing_is_listed_as_a_note() -> None:
    patch: Json = {"rows": {"b": {"_op": "delete"}}}
    outcome = compare(_Rows, {"rows": []}, patch, refusal("no_item"), CTX)
    assert (outcome.kind, outcome.category) == ("listed", "delete_of_nothing_is_a_note")


def test_a_stated_server_owned_value_that_differs_is_listed() -> None:
    outcome = compare(_Rows, {"stamp": "a"}, {"stamp": "b"}, {"stamp": "b"}, CTX)
    assert (outcome.kind, outcome.category) == ("listed", "server_owned_refused")


def test_an_empty_object_left_inherited_on_an_edge_is_listed() -> None:
    edit = Set(
        Path((FieldStep("settings"), FieldStep("override"))), before=True, after=ABSENT
    )
    reading = Reading({"settings": {}})
    category = classify({}, reading, {"settings": {}}, (edit,), EDGE, root=ROWS)
    assert category == "empty_object_stays_inherited"


def test_an_empty_object_under_its_attribute_name_is_listed() -> None:
    root = schema_of(_Mapped)
    path = Path((FieldStep("cosMapping"), FieldStep("override")))
    edit = Set(path, before=True, after=False)
    reading = Reading({"cosMapping": {}})
    category = classify({}, reading, {"cos_mapping": {}}, (edit,), EDGE, root=root)
    assert category == "empty_object_stays_inherited"


def test_an_empty_object_elsewhere_does_not_list_an_edit() -> None:
    root = schema_of(_Mapped)
    path = Path((FieldStep("cosMapping"), FieldStep("override")))
    edit = Set(path, before=True, after=False)
    patch = {"settings": {}, "cos_mapping": {"override": False}}
    assert classify({}, Reading({}), patch, (edit,), EDGE, root=root) is None


def test_an_unknown_name_the_reading_creates_is_listed() -> None:
    root = schema_of(SegmentMetadata)
    named = Reading({"name": "Nope"})
    old = LookupError("no ids")
    assert classify(old, named, {}, (), UNSCOPED, root=root, before={}) == (
        "unknown_name_creates"
    )
    assert classify(old, Reading({}), {}, (), UNSCOPED, root=root, before={}) is None


def test_other_refusals_of_the_old_engine_are_not_listed() -> None:
    category = classify(refusal("exists"), Reading({}), {}, (), UNSCOPED, root=ROWS)
    assert category is None


def test_a_fixed_list_the_reading_does_not_check_is_listed() -> None:
    root = schema_of(QosSegment)
    defaults = root.field("defaults").wire
    reading = Reading({defaults: [{"name": "A"}]})
    old = refusal("fixed_list")
    assert classify(old, reading, {}, (), UNSCOPED, root=root, before={}) == (
        "fixed_list_unchecked"
    )
    other = Reading({root.field("rules").wire: []})
    assert classify(old, other, {}, (), UNSCOPED, root=root, before={}) is None


def test_a_stated_flag_the_old_engine_refuses_is_listed() -> None:
    root = schema_of(_Mapped)
    old = PatchError("refused", PatchPath(("settings", "override")), "invalid_value")
    before: Json = {"settings": {"override": False}}
    turned = Reading({"settings": {"override": True}})
    for patch, expected in (
        ({"settings": {"override": True}}, "flag_stated"),
        ({"settings": {"override": False}}, None),
        ({"cos_mapping": {"override": True}}, None),
        ({}, None),
    ):
        category = classify(old, turned, patch, (), UNSCOPED, root=root, before=before)
        assert category == expected
    unchanged = Reading(before)
    said = {"settings": {"override": False}}
    category = classify(old, unchanged, said, (), UNSCOPED, root=root, before=before)
    assert category == "flag_stated"
    more = Reading({"settings": {"override": True}, "cosMapping": {"override": True}})
    said = {"settings": {"override": True}}
    assert classify(old, more, said, (), UNSCOPED, root=root, before=before) is None
    said = {"settings": {"override": True}, "cos_mapping": {"override": True}}
    assert classify(old, more, said, (), UNSCOPED, root=root, before=before) == (
        "flag_stated"
    )


def test_a_flag_that_contradicts_a_change_is_listed() -> None:
    new = DocumentError(Path((FieldStep("override"),)), "flag_contradicts")
    root = schema_of(_Flag)
    before: Json = {"override": False}
    turned = classify({"override": True}, new, {}, (), EDGE, root=root, before=before)
    assert turned == "flag_contradicts"
    assert classify(before, new, {}, (), EDGE, root=root, before=before) is None


def test_a_value_only_a_ref_row_holds_is_listed() -> None:
    root = schema_of(DnsPrimaryProvider)
    edits = (
        Set(Path((FieldStep("service"),)), before=ABSENT, after="x"),
        Set(Path((FieldStep("ref"),)), before="r", after=ABSENT),
    )
    category = classify({}, Reading({}), {}, edits, UNSCOPED, root=root)
    assert category == "ref_row_unowned"


def test_a_scope_reaches_the_reading() -> None:
    ctx = Context(Scope("profile", None))
    outcome = compare(_Rows, {"count": 1}, {"count": 2}, {"count": 2}, ctx)
    assert outcome.kind == "same"


def test_every_row_of_the_golden_file_is_a_listed_category() -> None:
    lines = GOLDEN.read_text().splitlines()
    rows = [line.split("\t") for line in lines]
    assert all(len(row) == 5 for row in rows)
    assert all(row[1] in (*CATEGORIES, SKIPPED) and int(row[4]) > 0 for row in rows)
    assert all(row[2] and row[3] for row in rows)
    assert len({tuple(row[:4]) for row in rows}) == len(rows)
    assert lines == sorted(lines, key=golden_order)


def test_a_text_two_readings_took_to_two_items_is_listed() -> None:
    old = refusal("several_items", "rows", "a")
    before: Json = {"rows": [{"name": "a"}]}
    changed = Reading({"rows": [{"name": "a", "level": 1}]})
    category = classify(old, changed, {}, (), UNSCOPED, root=ROWS, before=before)
    assert category == "key_typed_by_field"
    added = Reading({"rows": [{"name": "a"}, {"name": "b"}]})
    assert classify(old, added, {}, (), UNSCOPED, root=ROWS, before=before) is None
    outside = Reading({"rows": [{"name": "a"}], "count": 1})
    assert classify(old, outside, {}, (), UNSCOPED, root=ROWS, before=before) is None


def test_null_set_where_nothing_or_null_is_stored_is_listed() -> None:
    edit = Set(Path((FieldStep("both"),)), before=ABSENT, after=None)
    reading = Reading({"both": None})
    category = classify({}, reading, {"both": None}, (edit,), UNSCOPED, root=ROWS)
    assert category == "null_sets_null"
    unsaid = {"both": {"x": None}}
    assert classify({}, reading, unsaid, (edit,), UNSCOPED, root=ROWS) is None


def _outbound_edit(item: str, *wires: str, after: Json = -1) -> Set:
    steps = (
        FieldStep("segments"),
        ItemStep("Global Segment"),
        FieldStep("outbound"),
        ItemStep(item),
        *(FieldStep(wire) for wire in wires),
    )
    return Set(Path(steps), before=ABSENT, after=after)


_RULE_ID = "11111111-1111-4111-8111-111111111111"
_PROFILE_FIREWALL = Scope("profile", "firewall")


def _outbound(*rules: Json) -> Json:
    segment: Json = {"name": "Global Segment", "segmentId": 0}
    return {"segments": [{"segment": segment, "outbound": list(rules)}]}


def _template_category(
    *edits: Set, patch: object = None, scope: Scope = _PROFILE_FIREWALL
) -> str | None:
    stored = _outbound({"name": "kept", "ruleLogicalId": _RULE_ID})
    reading = Reading(
        _outbound({"name": "renamed", "ruleLogicalId": _RULE_ID}, {"name": "new"})
    )
    return classify(
        {},
        reading,
        patch or {},
        edits,
        scope,
        root=schema_of(FirewallData),
        before=stored,
    )


def test_a_template_key_on_an_added_item_is_listed() -> None:
    assert _template_category(_outbound_edit("new", "match", "sport_low")) == "template"
    logging = _outbound_edit("new", "loggingEnabled", after=False)
    assert _template_category(logging) == "template"
    assert _template_category(_outbound_edit("new", "name")) is None
    mixed = (_outbound_edit("new", "match", "dport_low"), _outbound_edit("new", "name"))
    assert _template_category(*mixed) is None


def test_a_template_key_with_another_value_is_not_listed() -> None:
    assert (
        _template_category(_outbound_edit("new", "match", "sport_low", after=7)) is None
    )
    assert _template_category(_outbound_edit("new", "loggingEnabled", after=-1)) is None


def test_a_template_key_the_patch_states_is_not_listed() -> None:
    rule = {"match": {"sport_low": 80}}
    patch = {"segments": {"Global Segment": {"outbound": {"new": rule}}}}
    edit = _outbound_edit("new", "match", "sport_low")
    assert _template_category(edit, patch=patch) is None


def test_a_template_key_on_a_rule_both_readings_rename_is_not_listed() -> None:
    assert _template_category(_outbound_edit("renamed", "match", "sport_low")) is None
    assert _template_category(_outbound_edit("kept", "match", "sport_low")) is None


def test_a_template_key_below_an_empty_object_on_an_edge_is_a_template_key() -> None:
    patch = {"segments": {"Global Segment": {"outbound": {"new": {"match": {}}}}}}
    edit = _outbound_edit("new", "match", "sport_low")
    edge = Scope("edge", "firewall")
    assert _template_category(edit, patch=patch, scope=edge) == "template"


def test_a_flag_kept_on_a_profile_is_listed() -> None:
    path = Path((FieldStep("lan"), FieldStep("override")))
    edit = Set(path, before=ABSENT, after=True)
    profile = Scope("profile")
    for patch, expected in (
        ({"lan": {"override": True}}, "profile_flag_kept"),
        ({"lan": {"override": False}}, None),
        ({}, None),
    ):
        assert classify({}, Reading({}), patch, (edit,), profile, root=ROWS) == expected


def test_a_selector_form_that_is_an_items_key_is_listed() -> None:
    edit = Set(Path((FieldStep("count"),)), before=1, after=2)
    before: Json = {"rows": [{"name": "#0"}]}
    patch = {"rows": {"#0": {"level": 1}}}
    category = classify(
        {}, Reading({}), patch, (edit,), UNSCOPED, root=ROWS, before=before
    )
    assert category == "selector_syntax_over_key"
    elsewhere: Json = {"rows": [{"name": "a"}], "count": 0}
    unnamed = {"rows": {"#0": {"level": 1}}}
    assert (
        classify(
            {}, Reading({}), unnamed, (edit,), UNSCOPED, root=ROWS, before=elsewhere
        )
        is None
    )


class _Lowered(VcoModel):
    label: Annotated[str, BeforeValidator(str.lower)] = ""


def test_a_value_the_model_rewrites_into_the_old_result_is_listed() -> None:
    outcome = compare(_Lowered, {"label": ""}, {"label": "X"}, {"label": "x"}, CTX)
    assert (outcome.kind, outcome.category) == ("listed", "model_rewrites")


def test_a_server_owned_refusal_elsewhere_is_not_listed() -> None:
    new = DocumentError(Path((FieldStep("count"),)), "server_owned")
    assert classify({}, new, {}, (), UNSCOPED, root=ROWS, before={}) is None


def test_a_mask_over_a_stored_null_is_listed() -> None:
    root = schema_of(_Login)
    new = DocumentError(Path((FieldStep("passWord"),)), "masked_secret")
    before: Json = {"passWord": None}
    category = classify(before, new, {}, (), UNSCOPED, root=root, before=before)
    assert category == "mask_over_null_refused"
    assert classify({}, new, {}, (), UNSCOPED, root=root, before={}) is None


def test_a_known_defect_is_listed_apart_from_reading_changes(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setitem(target_parity.KNOWN_DEFECTS, ("_Rows", ".count"), "a reason")
    outcome = compare(_Rows, {"count": 1}, {"count": 2}, {"count": 3}, CTX)
    assert (outcome.kind, outcome.category, outcome.where) == (
        "listed",
        "known_defect",
        ".count",
    )
    again = compare(_Rows, {"count": 1}, {"count": 2}, {"count": 3}, CTX)
    assert again.digest == outcome.digest != ""
    moved = compare(_Rows, {"count": 1}, {"count": 4}, {"count": 3}, CTX)
    assert moved.digest != outcome.digest
    other = compare(_Rows, {"level": 1}, {}, {"rows": [{"name": "x"}]}, CTX)
    assert other.kind == "unlisted"


def test_a_known_defect_line_sorts_after_every_reading_change() -> None:
    lines = ["b\tknown_defect\t1", "c\tnull_sets_null\t1", "a\tknown_defect\t1"]
    assert sorted(lines, key=golden_order) == [lines[1], lines[2], lines[0]]


def test_a_merge_outside_the_golden_that_differs_is_unlisted_in_the_report() -> None:
    outcome = compare(_Rows, {"count": 1}, {"count": 2}, {"count": 3}, CTX)
    seen = [["n::t", "_Rows", outcome.kind, "", outcome.where, outcome.digest]]
    report = report_of(seen, {"n::t": []}, [], unfiltered=True)
    assert report["counts"] == {"merges": 1, "unlisted": 1}
    assert report["unlisted"] == [
        {"node": "n::t", "class": "_Rows", "path": ".count", "digest": outcome.digest}
    ]


def test_a_difference_from_the_golden_lines_is_a_report_entry() -> None:
    listed = [("_Rows", Outcome("listed", "null_sets_null", ".count", "a1"))]
    ran = {"nowhere::test": lines_of("nowhere::test", listed)}
    report = report_of([], ran, ["gone::t\tnull_sets_null\t1"], unfiltered=True)
    assert report["golden_changed"] == [
        {"node": "nowhere::test", "expected": [], "produced": ran["nowhere::test"]}
    ]
    assert report["golden_stale"] == ["gone::t\tnull_sets_null\t1"]
    assert report["counts"] == {"merges": 0, "golden_changed": 1, "golden_stale": 1}


def test_a_report_counts_each_kind_and_each_listed_category() -> None:
    seen = [
        ["a::t", "_Rows", "same", "", "", ""],
        ["a::t", "_Rows", "both_refused", "", "x", ""],
        ["a::t", "_Rows", "skipped", "", "_Flagged", ""],
        ["a::t", "_Rows", "listed", "null_sets_null", ".count", "d"],
        ["a::t", "_Rows", "listed", "null_sets_null", ".count", "d"],
    ]
    assert report_of(seen, {}, [], unfiltered=True)["counts"] == {
        "merges": 5,
        "same": 1,
        "both_refused": 1,
        "skipped": 1,
        "listed": 2,
        "listed:null_sets_null": 2,
    }


def test_a_report_is_written_where_asked_even_below_a_missing_directory(
    tmp_path: FilePath,
) -> None:
    path = tmp_path / "cache" / "parity-report.json"
    write_report(path, report_of([], {}, [], unfiltered=False))
    assert json.loads(path.read_text()) == {
        "unfiltered": False,
        "counts": {"merges": 0},
        "unlisted": [],
        "golden_changed": [],
        "golden_stale": [],
    }


@pytest.mark.parametrize("kind", ["unknown_field", "no_item", "server_owned"])
def test_a_patch_both_refuse_is_both_refused_whatever_the_refusal_kinds(
    kind: str,
) -> None:
    outcome = compare(_Rows, {}, {"bogus": 1}, refusal(kind), CTX)
    assert outcome.kind == "both_refused"


RAISE: dict[str, object] = {"raise": True}
NESTED: dict[str, object] = {"nested": True}


def _merge(model: VcoModel, patch: object, *, resolvers: object = None) -> object:
    del resolvers
    if patch == RAISE:
        raise PatchError("refused", PatchPath(()), "unknown_field")  # pyright: ignore[reportArgumentType]
    if patch == NESTED:
        return model.merge_patch({"count": 1})
    return patch


class _Plain(VcoModel):
    count: int = 0


def test_only_the_outermost_merge_is_compared_and_its_result_is_returned(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    outcomes: list[tuple[str, Outcome]] = []
    wrapped = watched(_merge, outcomes)
    monkeypatch.setattr(_Plain, "merge_patch", wrapped)
    assert wrapped(_Plain(), NESTED) == {"count": 1}
    assert len(outcomes) == 1


def test_the_merges_own_refusal_is_raised_again(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    outcomes: list[tuple[str, Outcome]] = []
    monkeypatch.setattr(_Plain, "merge_patch", watched(_merge, outcomes))
    with pytest.raises(PatchError) as raised:
        _ = _Plain().merge_patch(RAISE)
    assert raised.value.kind == "unknown_field"
    assert [o.kind for _, o in outcomes] == ["both_refused"]


def test_a_harness_crash_is_a_difference_and_leaves_the_merge_alone(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def crash(*args: object) -> Outcome:
        del args
        raise RuntimeError

    monkeypatch.setattr(target_parity, "compare", crash)
    outcomes: list[tuple[str, Outcome]] = []
    wrapped = watched(_merge, outcomes)
    assert wrapped(_Plain(), {"count": 2}) == {"count": 2}
    with pytest.raises(PatchError):
        _ = wrapped(_Plain(), RAISE)
    assert [(o.kind, o.where) for _, o in outcomes] == [
        ("unlisted", "harness raised RuntimeError")
    ] * 2
    assert all(o.digest for _, o in outcomes)


def test_a_golden_line_of_a_test_not_collected_is_stale_and_dropped(
    monkeypatch: pytest.MonkeyPatch, tmp_path: FilePath
) -> None:
    golden = tmp_path / "golden.txt"
    _ = golden.write_text("gone::t\tnull_sets_null\t1\nkept::t\tnull_sets_null\t1\n")
    monkeypatch.setattr(target_parity, "GOLDEN", golden)
    monkeypatch.setattr(target_parity, "_GOLDEN_LINES", {})
    assert stale({"kept::t"}) == ["gone::t\tnull_sets_null\t1"]
    ran = {
        "new::t": lines_of(
            "new::t", [("_Rows", Outcome("listed", "known_defect", ".", "d"))]
        )
    }
    write_golden(ran, {"kept::t", "new::t"})
    assert golden.read_text().splitlines() == [
        "kept::t\tnull_sets_null\t1",
        "new::t\tknown_defect\t.\td\t1",
    ]


def test_a_line_names_where_and_how_a_listed_merge_differs_and_counts_skips() -> None:
    outcomes = [
        ("_Rows", Outcome("listed", "null_sets_null", ".count", "a1")),
        ("_Rows", Outcome("listed", "null_sets_null", ".count", "a1")),
        ("_Rows", Outcome("listed", "null_sets_null", ".count", "b2")),
        ("_Rows", Outcome("skipped", None, "_Flagged")),
        ("_Rows", Outcome("same", None, "")),
    ]
    assert lines_of("t", outcomes) == [
        "t\tnull_sets_null\t.count\ta1\t2",
        "t\tnull_sets_null\t.count\tb2\t1",
        "t\tskipped\t_Flagged\t-\t1",
    ]


def test_an_engine_lookup_error_is_a_difference_not_a_refusal(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def lookup(*args: object, **kwargs: object) -> Reading:
        del args, kwargs
        raise KeyError

    monkeypatch.setattr(target_parity, "read_document", lookup)
    outcome = compare(_Rows, {}, {"count": 1}, refusal("no_item"), CTX)
    assert (outcome.kind, outcome.where) == ("unlisted", "engine raised KeyError")


def test_the_terminal_line_appears_only_when_there_is_something_to_look_at() -> None:
    quiet = {"unlisted": 0, "golden_stale": 0}
    assert summary_line("parity", quiet, "r.json") is None
    assert summary_line("parity", {"unlisted": 2, "golden_stale": 1}, "r.json") == (
        "parity: 2 unlisted, 1 golden stale (see .pytest_cache/r.json)"
    )


@pytest.mark.parametrize(
    ("patch", "at", "listed"),
    [
        ({"rows": {"a": {"_op": "replace"}}}, ("rows", "a"), True),
        ({"inner": {"_exact": {}}}, ("inner", "_exact"), True),
        ({"inner": {"_exact": {}}, "rows": {"a": {}}}, ("rows", "a"), False),
    ],
    ids=str,
)
def test_a_form_the_old_reading_lacks_is_listed_as_the_exact_form(
    patch: dict[str, object], at: tuple[str, str], *, listed: bool
) -> None:
    old = refusal("operation", *at)
    found = classify(old, Reading({}), patch, (), UNSCOPED, root=ROWS)
    assert (found == "exact_form") is listed
