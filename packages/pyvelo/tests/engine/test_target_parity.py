from typing import Annotated

from pydantic import MISSING
from pydantic import Field as ModelField
from pyvelo.client.models.configuration.device_settings.segment import (
    DnsPrimaryProvider,
)
from pyvelo.client.models.configuration.firewall.segment import FirewallSegment
from pyvelo.core import Layered, OverrideFlag, PatchError, Profile, VcoModel
from pyvelo.core.fields import KeyField
from pyvelo.core.layers import L
from pyvelo.core.rebase import Path as PatchPath
from pyvelo.engine.annotations import NewItemId, ServerOwned
from pyvelo.engine.diff import Set
from pyvelo.engine.document import Context, DocumentError, Reading
from pyvelo.engine.json import ABSENT, Json
from pyvelo.engine.paths import FieldStep, Path
from pyvelo.engine.places import Scope
from pyvelo.engine.schema import schema_of

from tests.target_parity import (  # pyright: ignore[reportImplicitRelativeImport]
    CATEGORIES,
    GOLDEN,
    NEW_ID,
    Outcome,
    blank_new_ids,
    classify,
    compare,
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


CTX = Context()


def refusal(kind: str) -> PatchError:
    return PatchError("refused", PatchPath(()), kind)  # pyright: ignore[reportArgumentType]


def test_a_merge_and_its_reading_that_agree_are_the_same() -> None:
    outcome = compare(_Rows, {"count": 1}, {"count": 2}, {"count": 2}, CTX)
    assert outcome == Outcome("same", None, "")


def test_a_patch_both_refuse_is_both_refused() -> None:
    outcome = compare(_Rows, {}, {"bogus": 1}, refusal("unknown_field"), CTX)
    assert (outcome.kind, outcome.category) == ("both_refused", None)
    assert outcome.where.startswith("unknown_key")


def test_a_different_result_differs_at_its_wire_path() -> None:
    outcome = compare(_Rows, {"count": 1}, {"count": 2}, {"count": 3}, CTX)
    assert outcome == Outcome("differs", None, ".count")


def test_a_class_the_schema_refuses_is_skipped() -> None:
    outcome = compare(_Flagged, {}, {"flag": True}, {"flag": True}, CTX)
    assert outcome == Outcome("skipped", None, "_Flagged")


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
    outcome = compare(_Rows, {"rows": []}, patch, refusal("no_item"), CTX)
    assert (outcome.kind, outcome.category) == ("listed", "missing_name_creates")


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
    category = classify({}, reading, {"settings": {}}, (edit,), "edge")
    assert category == "empty_object_stays_inherited"


def test_an_unknown_name_the_reading_creates_is_listed() -> None:
    category = classify(LookupError("no ids"), Reading({}), {}, (), None)
    assert category == "unknown_name_creates"


def test_other_refusals_of_the_old_engine_are_not_listed() -> None:
    assert classify(refusal("exists"), Reading({}), {}, (), None) is None


def test_a_fixed_list_the_reading_does_not_check_is_listed() -> None:
    category = classify(refusal("fixed_list"), Reading({}), {}, (), None)
    assert category == "fixed_list_unchecked"


def test_a_stated_flag_the_old_engine_refuses_is_listed() -> None:
    old = PatchError("refused", PatchPath(("settings", "override")), "invalid_value")
    assert classify(old, Reading({}), {}, (), None) == "flag_stated"


def test_a_flag_that_contradicts_a_change_is_listed() -> None:
    new = DocumentError(Path((FieldStep("override"),)), "flag_contradicts")
    assert classify({}, new, {}, (), "edge") == "flag_contradicts"


def test_a_change_to_an_unconverted_field_is_listed() -> None:
    root = schema_of(FirewallSegment[Profile])
    wire = root.field("firewall_logging_enabled").wire
    new = DocumentError(Path((FieldStep(wire),)), "layer")
    assert classify({}, new, {}, (), "profile", root=root) == "unconverted_refused"


def test_a_value_only_a_ref_row_holds_is_listed() -> None:
    root = schema_of(DnsPrimaryProvider)
    edits = (
        Set(Path((FieldStep("service"),)), before=ABSENT, after="x"),
        Set(Path((FieldStep("ref"),)), before="r", after=ABSENT),
    )
    category = classify({}, Reading({}), {}, edits, None, root=root)
    assert category == "ref_row_unowned"


def test_a_scope_reaches_the_reading() -> None:
    ctx = Context(Scope("profile", None))
    outcome = compare(_Rows, {"count": 1}, {"count": 2}, {"count": 2}, ctx)
    assert outcome.kind == "same"


def test_every_row_of_the_golden_file_is_a_listed_category() -> None:
    lines = GOLDEN.read_text().splitlines()
    rows = [line.split("\t") for line in lines]
    assert all(len(row) == 3 for row in rows)
    assert all(row[1] in CATEGORIES and int(row[2]) > 0 for row in rows)
    assert lines == sorted(lines)
