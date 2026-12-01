import hashlib
import json
import os
import re
from collections import Counter
from collections.abc import Callable, Collection, Iterator, Mapping
from contextvars import ContextVar
from dataclasses import dataclass, field
from enum import IntEnum, StrEnum
from pathlib import Path as FilePath
from typing import TYPE_CHECKING, ClassVar, Literal, cast

from pyvelo.client.exceptions import DetachedObjectError, UnboundError
from pyvelo.core import PatchError, VcoModel
from pyvelo.core.base import IdentityResolver
from pyvelo.core.fields import ConfigContext
from pyvelo.core.patch import patch_key
from pyvelo.engine.annotations import FixedList, NewItemId, RefRow
from pyvelo.engine.diff import Add, Edit, Move, Remove, Set, diff
from pyvelo.engine.document import Context, DocumentError, Reading, read_document
from pyvelo.engine.json import ABSENT, Absent, Json, Value, is_dict, is_list, same_json
from pyvelo.engine.names import NameTable, names_of
from pyvelo.engine.normalize import MODULE_RULES, is_owned
from pyvelo.engine.owned import matches
from pyvelo.engine.pairing import ListKeys, alt_of, item_step, key_of, pair_document
from pyvelo.engine.paths import AtStep, FieldStep, ItemStep, Path, Step
from pyvelo.engine.places import (
    Layer,
    Place,
    Scope,
    entry_place,
    field_place,
    item_place,
    object_children,
    root_place,
    tuple_place,
    variant,
)
from pyvelo.engine.schema import (
    MODULE_ROOTS,
    Field,
    List,
    Map,
    Node,
    Object,
    SchemaError,
    Tuple,
    Union,
    schema_of,
)
from pyvelo.engine.templates import TABLE, loaded, pattern
from pyvelo.engine.text import KeyScalar, key_text

from tests.engine.strategies import (  # pyright: ignore[reportImplicitRelativeImport]
    fields_at,
    flat,
)

if TYPE_CHECKING:
    from pydantic import BaseModel
    from pyvelo.core.owned import Binding

type Category = Literal[
    "missing_name_creates",
    "delete_of_nothing_is_a_note",
    "empty_object_stays_inherited",
    "server_owned_refused",
    "unknown_name_creates",
    "fixed_list_unchecked",
    "flag_contradicts",
    "flag_stated",
    "ref_row_unowned",
    "model_rewrites",
    "selector_syntax_over_key",
    "key_typed_by_field",
    "null_sets_null",
    "profile_flag_kept",
    "mask_over_null_refused",
    "template",
    "exact_form",
    "known_defect",
]
type Kind = Literal["same", "both_refused", "listed", "unlisted", "skipped"]

CATEGORIES: tuple[Category, ...] = (
    "missing_name_creates",
    "delete_of_nothing_is_a_note",
    "empty_object_stays_inherited",
    "server_owned_refused",
    "unknown_name_creates",
    "fixed_list_unchecked",
    "flag_contradicts",
    "flag_stated",
    "ref_row_unowned",
    "model_rewrites",
    "selector_syntax_over_key",
    "key_typed_by_field",
    "null_sets_null",
    "profile_flag_kept",
    "mask_over_null_refused",
    "template",
    "exact_form",
    "known_defect",
)

GOLDEN = FilePath(__file__).parent / "engine" / "golden" / "target_parity.txt"
NEW_ID = "<new>"
_UNSCOPED = Scope()


@dataclass(frozen=True, slots=True)
class Outcome:
    kind: Kind
    category: Category | None
    where: str
    digest: str = ""


type Refusal = DocumentError


def unlisted(where: str, digest: str = "") -> Outcome:
    return Outcome(
        "unlisted",
        None,
        where,
        digest or hashlib.sha256(where.encode()).hexdigest()[:12],
    )


def _children(place: Place, value: Json) -> Iterator[tuple[str | int, Place]]:
    chosen = variant(place, value)
    if chosen is None:
        return
    node = chosen.node
    if isinstance(node, Object) and is_dict(value):
        yield from object_children(chosen, value)
    elif isinstance(node, List) and is_list(value):
        for index in range(len(value)):
            yield index, item_place(chosen, AtStep(index))
    elif isinstance(node, Tuple) and is_list(value):
        for index in range(min(len(value), len(node.items))):
            yield index, tuple_place(chosen, index)
    elif isinstance(node, Map) and is_dict(value):
        for key in value:
            yield key, entry_place(chosen, key)


def _is_new_id(place: Place) -> bool:
    return place.field is not None and place.field.annotation(NewItemId) is not None


def _child(value: Json, key: str | int) -> Json:
    if is_dict(value):
        return value[cast("str", key)]
    return cast("list[Json]", value)[cast("int", key)]


def _ids(place: Place, value: Json) -> Iterator[Json]:
    for key, child in _children(place, value):
        below = _child(value, key)
        if _is_new_id(child) and isinstance(below, str | int):
            yield below
        yield from _ids(child, below)


def _blank(place: Place, value: Json, known: frozenset[Json]) -> Json:
    if not is_dict(value) and not is_list(value):
        return value
    out: dict[str, Json] | list[Json] = dict(value) if is_dict(value) else list(value)
    for key, child in _children(place, value):
        below = _child(value, key)
        if _is_new_id(child) and isinstance(below, str | int) and below not in known:
            blanked: Json = NEW_ID
        else:
            blanked = _blank(child, below, known)
        if isinstance(out, dict):
            out[cast("str", key)] = blanked
        else:
            out[cast("int", key)] = blanked
    return out


def blank_new_ids(root: Object, before: Json, value: Json) -> Json:
    known = frozenset(_ids(root_place(root), before))
    return _blank(root_place(root), value, known)


def _alts(place: Place, value: Json, at: str) -> Iterator[tuple[str, KeyScalar]]:
    chosen = variant(place, value)
    listed = chosen is not None and isinstance(chosen.node, List) and is_list(value)
    for key, child in _children(place, value):
        below = _child(value, key)
        label = key
        if listed:
            alt = alt_of(cast("Place", chosen), below, _UNSCOPED)
            named = key_of(cast("Place", chosen), below, _UNSCOPED)
            label = key if named is None else key_text(named)
            if alt is not None:
                yield f"{at}[{label}]", alt
        yield from _alts(child, below, f"{at}/{label}")


def lasting_ids(root: Object, before: Json, value: Json) -> dict[str, KeyScalar]:
    known = {alt for _, alt in _alts(root_place(root), before, "")}
    return {at: alt for at, alt in _alts(root_place(root), value, "") if alt in known}


def wire_path(path: Path) -> str:
    parts: list[str] = []
    for step in path.steps:
        if isinstance(step, FieldStep):
            parts.append(f".{step.wire}")
        elif isinstance(step, ItemStep | AtStep):
            parts.append("[]")
        else:
            parts.append("{}")
    return "".join(parts) or "."


def _steps_of(nodes: list[Node], part: object) -> tuple[str, list[Node]] | None:
    for node in flat(nodes):
        if isinstance(node, Object) and isinstance(part, str):
            field = node.by_key(part)
            if field is not None:
                return f".{field.wire}", [field.node]
        elif isinstance(node, List):
            return "[]", [node.item]
        elif isinstance(node, Map):
            return "{}", [node.value]
        elif (
            isinstance(node, Tuple) and isinstance(part, int) and part < len(node.items)
        ):
            return "[]", [node.items[part]]
    if isinstance(part, str) and (
        not nodes or any(isinstance(n, Object) for n in flat(nodes))
    ):
        return f".{part}", []
    return None


def _stated(root: Object, patch: object) -> dict[str, list[object]]:
    found: dict[str, list[object]] = {}

    def walk(nodes: list[Node], value: object, at: str) -> None:
        found.setdefault(at or ".", []).append(value)
        if isinstance(value, Mapping):
            parts = cast("Mapping[object, object]", value).items()
        elif isinstance(value, list | tuple):
            parts = enumerate(cast("list[object] | tuple[object, ...]", value))
        else:
            return
        for part, below in parts:
            step = _steps_of(nodes, part)
            if step is not None:
                walk(step[1], below, at + step[0])

    walk([root], patch, "")
    return found


def _stated_at(stated: dict[str, list[object]], path: Path, value: object) -> bool:
    return any(
        type(v) is type(value) and v == value for v in stated.get(wire_path(path), [])
    )


def _is_empty_object(value: object) -> bool:
    return isinstance(value, Mapping) and not value


def _old_item(root: Object, old: BaseException) -> tuple[str, str] | None:
    if not isinstance(old, PatchError):
        return None
    nodes: list[Node] = [root]
    at = ""
    item: tuple[str, str] | None = None
    for part in old.path.parts:
        step = _steps_of(nodes, part)
        if step is None:
            break
        if step[0] in {"[]", "{}"}:
            item = (at or ".", at + step[0])
        at, nodes = at + step[0], step[1]
    return item


_FLAG = "override"
_REF = "ref"


def _old_kind(old: Json | BaseException) -> str | None:
    if isinstance(old, PatchError):
        return old.kind
    return None


def _ends_at_flag(old: BaseException) -> bool:
    return str(cast("PatchError", old).path).rsplit(".", 1)[-1] == _FLAG


@dataclass(frozen=True, slots=True)
class _Case:
    root: Object
    scope: Scope
    patch: object
    before: Json
    reading: Json = None
    added: dict[Path, frozenset[Step]] = field(
        default_factory=dict[Path, frozenset[Step]]
    )
    stated: dict[str, list[object]] = field(default_factory=dict[str, list[object]])

    def stated_paths(self) -> dict[str, list[object]]:
        if not self.stated:
            self.stated.update(_stated(self.root, self.patch))
        return self.stated

    def edits_to(self, value: Json) -> tuple[Edit, ...]:
        blanked = blank_new_ids(self.root, self.before, value)
        return diff(self.root, self.before, blanked, self.scope)


def _below(nodes: list[Node]) -> Iterator[Field]:
    stack = list(nodes)
    seen: set[type] = set()
    while stack:
        node = stack.pop()
        for found in flat([node]):
            if isinstance(found, List):
                stack.append(found.item)
            elif isinstance(found, Map):
                stack.append(found.value)
            elif isinstance(found, Object) and found.cls not in seen:
                seen.add(found.cls)
                yield from found.fields
                stack.extend(f.node for f in found.fields)


def _at_or_below(root: Object, edit: Edit) -> Iterator[Field]:
    fields = fields_at(root, edit.path) if edit.path.steps else []
    yield from fields
    yield from _below([f.node for f in fields] if edit.path.steps else [root])


def _names_an_identity(root: Object, edit: Edit) -> bool:
    return any(names_of(f) is not None for f in _at_or_below(root, edit))


def _fixed(root: Object, edit: Edit) -> bool:
    return any(
        f.annotation(FixedList) is not None
        for f in (*_prefix_fields(root, edit), *_at_or_below(root, edit))
    )


def _prefix_fields(root: Object, edit: Edit) -> Iterator[Field]:
    steps = edit.path.steps
    for depth in range(1, len(steps) + 1):
        yield from fields_at(root, Path(steps[:depth]))


def _flag_sets(edits: tuple[Edit, ...]) -> list[Set]:
    return [e for e in _sets(edits) if e.path.steps[-1:] == (FieldStep(_FLAG),)]


def _flags_as_stated(case: _Case, edits: tuple[Edit, ...]) -> bool:
    stated = _stated(case.root, case.patch)
    flags = _flag_sets(edits)
    return all(_stated_at(stated, e.path, e.after) for e in flags) and all(
        wire_path(e.path) in stated for e in edits if e not in flags
    )


def _within(edit: Edit, item: str) -> bool:
    where = wire_path(edit.path)
    return where == item or where.startswith((f"{item}.", f"{item}[", f"{item}{{"))


def _one_item(
    case: _Case, old: BaseException, new: Reading, edits: tuple[Edit, ...]
) -> Category | None:
    del new
    selected = _old_item(case.root, old)
    if selected is None or any(isinstance(e, Add | Remove) for e in edits):
        return None
    inside = all(_within(e, selected[1]) for e in edits)
    return "key_typed_by_field" if inside else None


def _created_at(edits: tuple[Edit, ...], selected: tuple[str, str]) -> bool:
    holder, item = selected
    return any(
        (isinstance(e, Add) and wire_path(e.path) == holder)
        or (
            isinstance(e, Set)
            and isinstance(e.before, Absent)
            and (wire_path(e.path) == holder or _within(e, item))
        )
        for e in edits
    )


def _no_item(
    case: _Case, old: BaseException, new: Reading, edits: tuple[Edit, ...]
) -> Category | None:
    if any(note.rule == "nothing_to_delete" for note in new.notes):
        removed = any(isinstance(e, Remove) for e in edits)
        return None if removed else "delete_of_nothing_is_a_note"
    selected = _old_item(case.root, old)
    if selected is None or not _created_at(edits, selected):
        return None
    return "missing_name_creates"


def _fixed_list(
    case: _Case, old: BaseException, new: Reading, edits: tuple[Edit, ...]
) -> Category | None:
    del old, new
    return "fixed_list_unchecked" if any(_fixed(case.root, e) for e in edits) else None


type _Check = Callable[
    [_Case, BaseException, Reading, tuple[Edit, ...]], Category | None
]

_OLD_CHECKS: dict[str, _Check] = {
    "fixed_list": _fixed_list,
    "several_items": _one_item,
    "no_item": _no_item,
}


def _states_exact(patch: object, old: BaseException) -> bool:
    here = patch
    for part in (*(old.path.parts if isinstance(old, PatchError) else ()), None):
        if isinstance(here, list) and isinstance(part, int):
            here = cast("list[object]", here)[part] if part < len(here) else None
            continue
        if not isinstance(here, Mapping):
            return False
        entries = cast("Mapping[object, object]", here)
        if "_exact" in entries or entries.get("_op") == "replace":
            return True
        here = None if part is None else entries.get(patch_key(part))
    return False


def _old_refused(old: BaseException, new: Reading, case: _Case) -> Category | None:
    if _states_exact(case.patch, old):
        return "exact_form"
    kind = _old_kind(old)
    edits = case.edits_to(new.value)
    if kind in _OLD_CHECKS:
        return _OLD_CHECKS[kind](case, old, new, edits)
    if kind == "invalid_value" and _ends_at_flag(old):
        return "flag_stated" if _flags_as_stated(case, edits) else None
    if isinstance(old, LookupError):
        named = any(_names_an_identity(case.root, e) for e in edits)
        return "unknown_name_creates" if named else None
    return None


_SYNTAX = re.compile(r"#[0-9]+|\+.*")


def _syntax_lists(
    place: Place, patch: object, held: Value, scope: Scope
) -> Iterator[Path]:
    chosen = variant(
        place, held if is_dict(held) or is_list(held) else cast("Json", patch)
    )
    if chosen is None or not isinstance(patch, Mapping):
        return
    node = chosen.node
    entries = cast("Mapping[object, object]", patch)
    if isinstance(node, Object):
        stored = held if is_dict(held) else {}
        for key, value in entries.items():
            field = node.by_key(key) if isinstance(key, str) else None
            if field is not None:
                below = stored.get(field.wire, ABSENT)
                yield from _syntax_lists(
                    field_place(chosen, field), value, below, scope
                )
    elif isinstance(node, List) and is_list(held):
        texts = {
            text: index
            for index, item in enumerate(held)
            if (k := key_of(chosen, item, scope)) is not None
            for text in {key_text(k), k if isinstance(k, str) else key_text(k)}
        }
        for key, value in entries.items():
            if not isinstance(key, str) or key not in texts:
                continue
            if _SYNTAX.fullmatch(key):
                yield chosen.path
            index = texts[key]
            at = item_place(chosen, AtStep(index))
            yield from _syntax_lists(at, value, held[index], scope)


def _syntax_names_an_item(case: _Case, under: Path | None = None) -> bool:
    found = _syntax_lists(root_place(case.root), case.patch, case.before, case.scope)
    return any(
        under is None or under.steps[: len(path.steps)] == path.steps for path in found
    )


def _sets(edits: tuple[Edit, ...]) -> list[Set]:
    return [edit for edit in edits if isinstance(edit, Set)]


def _null_kept(case: _Case, edits: tuple[Edit, ...]) -> bool:
    sets = _sets(edits)
    stated = _stated(case.root, case.patch)
    return len(sets) == len(edits) > 0 and all(
        isinstance(e.before, Absent)
        and e.after is None
        and _stated_at(stated, e.path, None)
        for e in sets
    )


def _profile_flag_kept(case: _Case, edits: tuple[Edit, ...]) -> bool:
    flags = _flag_sets(edits)
    stated = _stated(case.root, case.patch)
    return (
        case.scope.layer == "profile"
        and len(flags) == len(edits) > 0
        and all(
            isinstance(e.before, Absent) and _stated_at(stated, e.path, e.after)
            for e in flags
        )
    )


def _added(case: _Case, item: Path) -> bool:
    holder = Path(item.steps[:-1])
    if holder not in case.added:
        case.added[holder] = _added_steps(case, holder)
    return item.steps[-1] in case.added[holder]


def _added_steps(case: _Case, holder: Path) -> frozenset[Step]:
    within, listed = _held_at(case.root, case.reading, holder, case.scope)
    chosen = None if within is None or not is_list(listed) else variant(within, listed)
    if chosen is None or not is_list(listed):
        return frozenset()
    stored = _value_at(case.root, case.before, holder, case.scope)
    fresh = (
        range(len(listed))
        if not is_list(stored)
        else pair_document(chosen, stored, listed, case.scope).only_b
    )
    keys = ListKeys(chosen, listed, case.scope)
    return frozenset(keys.step(listed, index) for index in fresh)


def _template_value(rule: Json, wires: tuple[str, ...]) -> Value:
    held: Value = rule
    for wire in wires:
        if not is_dict(held) or wire not in held:
            return ABSENT
        held = held[wire]
    return held


def _unstated(case: _Case, path: Path) -> bool:
    where = wire_path(path)
    return not any(
        at == where or at.startswith((f"{where}.", f"{where}[", f"{where}{{"))
        for at in case.stated_paths()
    )


def _is_template_edit(case: _Case, edit: Edit) -> bool:
    if not isinstance(edit, Set) or not _unstated(case, edit.path):
        return False
    steps = edit.path.steps
    for at in range(1, len(steps)):
        if not isinstance(steps[at], ItemStep | AtStep):
            continue
        row = next(
            (
                row
                for row in TABLE
                if row.module == case.scope.module
                and row.layer in {"both", case.scope.layer}
                and matches(pattern(row.module, row.place), Path(steps[:at]))
            ),
            None,
        )
        below = steps[at + 1 :]
        if row is None or not all(isinstance(s, FieldStep) for s in below):
            continue
        if not _added(case, Path(steps[: at + 1])):
            continue
        wires = tuple(s.wire for s in below if isinstance(s, FieldStep))
        held = _template_value(loaded(row.file).rule, wires)
        return (
            bool(wires)
            and not isinstance(held, Absent)
            and not isinstance(edit.after, Absent)
            and same_json(held, edit.after)
        )
    return False


def _only_template_keys(case: _Case, edits: tuple[Edit, ...]) -> bool:
    return bool(edits) and all(_is_template_edit(case, edit) for edit in edits)


def _value_change(case: _Case, edits: tuple[Edit, ...]) -> Category | None:  # noqa: PLR0911 (one category per check, in order)
    if _only_template_keys(case, edits):
        return "template"
    if case.scope.layer == "edge" and _left_inherited(case, edits):
        return "empty_object_stays_inherited"
    if _all_ref_rows(case.root, edits):
        return "ref_row_unowned"
    if _null_kept(case, edits):
        return "null_sets_null"
    if _profile_flag_kept(case, edits):
        return "profile_flag_kept"
    if _syntax_names_an_item(case):
        return "selector_syntax_over_key"
    return None


def _left_inherited(case: _Case, edits: tuple[Edit, ...]) -> bool:
    stated = _stated(case.root, case.patch)
    empty = {at for at, values in stated.items() if any(map(_is_empty_object, values))}
    return bool(edits) and all(
        not isinstance(edit, Add | Remove | Move)
        and any(
            wire_path(Path(edit.path.steps[:depth])) in empty
            for depth in range(1, len(edit.path.steps) + 1)
        )
        for edit in edits
    )


def _owned(field: Field, path: Path, scope: Scope) -> bool:
    return is_owned(Place(path, field.node, field), scope)


def _under(edits: tuple[Edit, ...], path: Path) -> tuple[Edit, ...]:
    return tuple(e for e in edits if e.path.steps[: len(path.steps)] == path.steps)


def _new_refused(old: Json, new: DocumentError, case: _Case) -> Category | None:
    changed = _under(case.edits_to(old), new.path)
    if new.rule == "server_owned":
        owned = any(
            _owned(f, new.path, case.scope) for f in fields_at(case.root, new.path)
        )
        return "server_owned_refused" if owned else None
    if new.rule == "flag_contradicts":
        turned = [e for e in _sets(changed) if e.path == new.path and e.after is True]
        return "flag_contradicts" if turned else None
    if new.rule == "masked_secret":
        held = _value_at(case.root, case.before, new.path, case.scope)
        return "mask_over_null_refused" if held is None and not changed else None
    if _syntax_names_an_item(case, new.path):
        return "selector_syntax_over_key"
    return None


def classify(  # noqa: PLR0913 (both outcomes, the patch, its edits and where it ran)
    old: Json | BaseException,
    new: Reading | Refusal,
    patch: object,
    edits: tuple[Edit, ...],
    scope: Scope,
    *,
    root: Object,
    before: Json = None,
) -> Category | None:
    reading = new.value if isinstance(new, Reading) else None
    case = _Case(root, scope, patch, before, reading)
    if isinstance(new, Reading) and isinstance(old, BaseException):
        return _old_refused(old, new, case)
    if isinstance(new, DocumentError) and not isinstance(old, BaseException):
        return _new_refused(old, new, case)
    if not isinstance(new, Reading) or isinstance(old, BaseException):
        return None
    return _value_change(case, edits)


def _value_at(root: Object, value: Json, path: Path, scope: Scope) -> Value:
    return _held_at(root, value, path, scope)[1]


def _held_at(
    root: Object, value: Json, path: Path, scope: Scope
) -> tuple[Place | None, Value]:
    place = root_place(root)
    held: Value = value
    for step in path.steps:
        chosen = None if isinstance(held, Absent) else variant(place, held)
        if chosen is None:
            return None, ABSENT
        node = chosen.node
        if isinstance(step, FieldStep) and isinstance(node, Object) and is_dict(held):
            field = node.by_key(step.wire)
            if field is None:
                return None, ABSENT
            place, held = field_place(chosen, field), held.get(step.wire, ABSENT)
        elif (
            isinstance(step, ItemStep | AtStep)
            and isinstance(node, List)
            and is_list(held)
        ):
            index = next(
                (
                    i
                    for i in range(len(held))
                    if item_step(chosen, held, i, scope) == step
                ),
                None,
            )
            if index is None:
                return None, ABSENT
            place, held = item_place(chosen, step), held[index]
        else:
            return None, ABSENT
    return place, held


def _row_only(field: Field) -> bool:
    row = field.annotation(RefRow)
    return row is not None and row.row_only


def _at_ref_row(root: Object, path: Path) -> bool:
    if any(_row_only(field) for field in fields_at(root, path)):
        return True
    last = path.steps[-1] if path.steps else None
    if not isinstance(last, FieldStep) or last.wire != _REF:
        return False
    parent = Path(path.steps[:-1])
    holders: list[Node] = (
        [f.node for f in fields_at(root, parent)] if parent.steps else [root]
    )
    return any(
        isinstance(node, Object) and any(_row_only(f) for f in node.fields)
        for node in flat(holders)
    )


def _all_ref_rows(root: Object, edits: tuple[Edit, ...]) -> bool:
    return bool(edits) and all(_at_ref_row(root, edit.path) for edit in edits)


def _refusal_text(error: BaseException) -> str:
    if isinstance(error, DocumentError):
        return f"{error.rule} at {wire_path(error.path)}"
    kind = _old_kind(error)
    return kind if kind is not None else type(error).__name__


def _reading(
    root: Object, patch: object, before: Json, ctx: Context
) -> Reading | Refusal | Outcome:
    try:
        document = cast("Json", as_json(patch))
    except NoJsonFormError:
        return unlisted("no JSON form")
    try:
        return read_document(root, document, before, ctx=ctx)
    except SchemaError:
        return Outcome("skipped", None, root.cls.__name__)
    except DocumentError as error:
        return error
    except Exception as error:  # noqa: BLE001 (an engine crash is a difference, not a test failure here)
        return unlisted(f"engine raised {type(error).__name__}")


KNOWN_DEFECTS: dict[tuple[str, str], str] = {
    ("DeviceSettingsData", ".models{}.routedInterfaces[].description"): (
        "an edge-only field below the models map is accepted on a profile"
    ),
    ("DeviceSettingsData", ".ntp"): (
        "an edge edit to a section the edge dump leaves out builds it"
    ),
    ("DeviceSettingsData", ".segments[].bgp.filters[]"): (
        "an alt key in another case does not pair with the item that holds it"
    ),
    ("DeviceSettingsData", ".segments[].css.provider.logicalId"): (
        "a UUID given in upper case is kept as written, not as the UUID it parses to"
    ),
    ("Dicty", "old invalid_value"): (
        "a model validator's refusal is not run by the reading"
    ),
    ("FirewallData[Edge]", "new layer at .statefulFirewallSettings"): (
        "a whole module given back on an edge is refused at an edge group it holds"
    ),
    ("Holder", ".uplink.logicalId"): (
        "a name given to a field of an ID is not resolved to the ID"
    ),
    ("Mod[Edge]", ".affinity"): (
        "null on an inheritable object stores null, not the reset it inherits as"
    ),
    ("Mod[Edge]", "new flag_contradicts at .affinity.override"): (
        "a flag-off object given back as stored is refused, not read as no change"
    ),
    ("Nets", "new null_refused at .nets[].opt"): (
        "null on a field of an added item that takes no null is refused"
    ),
    ("QosData[Profile]", "old exists"): (
        "a list value renaming an item onto another item's key is accepted"
    ),
    ("SubOrHop", "old operation"): (
        "an add to a map whose values have no single model type is accepted"
    ),
    ("_Listed[Edge]", ".items[].note"): (
        "an inherited list value drops a profile item's field the value leaves out"
    ),
}


def _model_rewrites(  # noqa: PLR0913 (the class, its schema, both values and the context)
    model_cls: type,
    root: Object,
    *,
    before: Json,
    after: Json | BaseException,
    new: Reading | Refusal,
    ctx: Context,
) -> bool:
    if isinstance(after, BaseException) or not isinstance(new, Reading):
        return False
    try:
        model = cast("type[BaseModel]", model_cls).model_validate(new.value)
    except Exception:  # noqa: BLE001 (any refusal of the model means no rewrite)
        return False
    parsed = cast("Json", model.model_dump(mode="json", by_alias=True))
    return not diff(
        root,
        blank_new_ids(root, before, after),
        blank_new_ids(root, before, parsed),
        ctx.scope,
    )


def compare(
    model_cls: type,
    before: Json,
    patch: object,
    after: Json | BaseException,
    ctx: Context,
) -> Outcome:
    root = schema_of(cast("type[BaseModel]", model_cls))
    new = _reading(root, patch, before, ctx)
    if isinstance(new, Outcome):
        if new.where == "no JSON form" and isinstance(after, BaseException):
            return Outcome(
                "both_refused", None, f"no JSON form; {_refusal_text(after)}"
            )
        return new
    edits: tuple[Edit, ...] = ()
    if isinstance(after, BaseException):
        if not isinstance(new, Reading):
            return Outcome("both_refused", None, _refusal_text(new))
    elif isinstance(new, Reading):
        edits = diff(
            root,
            blank_new_ids(root, before, after),
            blank_new_ids(root, before, new.value),
            ctx.scope,
        )
        if not edits:
            return Outcome("same", None, "")
    category = classify(after, new, patch, edits, ctx.scope, root=root, before=before)
    if (
        category is None
        and edits
        and _model_rewrites(
            model_cls, root, before=before, after=after, new=new, ctx=ctx
        )
    ):
        category = "model_rewrites"
    where = (
        wire_path(edits[0].path)
        if edits
        else (
            f"new {_refusal_text(new)}"
            if not isinstance(new, Reading)
            else f"old {_refusal_text(cast('BaseException', after))}"
        )
    )
    if category is None and (model_cls.__name__, where) in KNOWN_DEFECTS:
        category = "known_defect"
    if category is not None:
        return Outcome("listed", category, where, digest_of(edits, new, where))
    return unlisted(where, digest_of(edits, new, where))


def digest_of(edits: tuple[Edit, ...], new: Reading | Refusal, where: str) -> str:
    if edits:
        text = repr(edits)
    elif isinstance(new, DocumentError):
        text = repr((new.rule, new.path, new.data))
    else:
        text = where
    return hashlib.sha256(text.encode()).hexdigest()[:12]


def _classes(obj: Object, seen: set[type]) -> None:
    if obj.cls in seen:
        return
    seen.add(obj.cls)
    stack = [field.node for field in obj.fields]
    while stack:
        node = stack.pop()
        if isinstance(node, Object):
            _classes(node, seen)
        elif isinstance(node, List):
            stack.append(node.item)
        elif isinstance(node, Map):
            stack.append(node.value)
        elif isinstance(node, Tuple):
            stack.extend(node.items)
        elif isinstance(node, Union):
            stack.extend(node.variants)


def _below_modules() -> dict[type, set[str]]:
    found: dict[type, set[str]] = {}
    for module, cls in MODULE_ROOTS.items():
        seen: set[type] = set()
        _classes(schema_of(cls), seen)
        for klass in seen - {cls}:
            found.setdefault(klass, set()).add(module)
    return found


_BELOW: dict[type, set[str]] = {}


def _origin(cls: type) -> type:
    metadata = cast(
        "dict[str, object] | None", getattr(cls, "__pydantic_generic_metadata__", None)
    )
    origin = None if metadata is None else metadata.get("origin")
    return cls if origin is None else _origin(cast("type", origin))


def module_of(cls: type) -> tuple[str | None, bool]:
    origin = _origin(cls)
    module = next((name for name, root in MODULE_ROOTS.items() if root is origin), None)
    if module is not None:
        return module, True
    if not _BELOW:
        _BELOW.update(_below_modules())
    holders = _BELOW.get(origin, set())
    ruled = holders & MODULE_RULES.keys()
    if len(holders) == 1 or len(ruled) == 1:
        return next(iter(ruled or holders)), True
    return None, not ruled


def _layer(model: VcoModel) -> Layer | None:
    level = model.config_context
    if level is ConfigContext.EDGE:
        return "edge"
    if level is ConfigContext.PROFILE:
        return "profile"
    return None


class _Ready:
    requires_load: ClassVar[bool] = False
    loaded: bool = True


class _Names:
    def __init__(self, inner: IdentityResolver) -> None:
        self.inner: IdentityResolver = inner

    def resolver_for[T](self, identity_type: type[T], /) -> NameTable | None:
        found = self.inner.resolver_for(identity_type)
        if found is None:
            return None
        if hasattr(type(found), "requires_load"):
            return cast("NameTable", found)
        return _Ready()

    def lookup[T](self, key: type[T], name: str, /) -> T:
        return self.inner.lookup(key, name)

    def lookup_by[T](
        self, identity_type: type[T], accessor: Callable[[T], object], value: object, /
    ) -> T:
        return self.inner.lookup_by(identity_type, accessor, value)

    def identities[T](self, identity_type: type[T], /) -> Collection[T]:
        return self.inner.identities(identity_type)


def _part(part: object) -> KeyScalar:
    if isinstance(part, str | int | float | bool):
        return part
    return str(part)


class NoJsonFormError(ValueError):
    pass


def _key(key: object) -> str:
    if key is None or isinstance(key, bool):
        raise NoJsonFormError
    if isinstance(key, tuple):
        return key_text(tuple(_part(p) for p in cast("tuple[object, ...]", key)))
    return key if isinstance(key, str) else key_text(_part(key))


def as_json(patch: object) -> object:
    if type(patch) is dict:
        items = cast("dict[object, object]", patch).items()
        converted = {_key(key): as_json(value) for key, value in items}
        if len(converted) != len(items):
            raise NoJsonFormError
        return converted
    if type(patch) is list:
        return [as_json(value) for value in cast("list[object]", patch)]
    if isinstance(patch, IntEnum | StrEnum):
        return patch.value
    return patch


def _profile(model: VcoModel) -> Value:
    binding = cast("Binding | None", getattr(model, "_binding", None))
    if binding is None or binding.parent is None:
        return ABSENT
    return cast("Json", binding.parent.model_dump(mode="json", by_alias=True))


def context_of(model: VcoModel, resolvers: object) -> Context | None:
    module, comparable = module_of(type(model))
    if not comparable:
        return None
    layer = _layer(model)
    return Context(
        scope=Scope(layer, module),
        profile=_profile(model) if layer == "edge" else ABSENT,
        names=None
        if resolvers is None
        else _Names(cast("IdentityResolver", resolvers)),
    )


_ACTIVE: ContextVar[bool] = ContextVar("target_parity_active", default=False)

type MergePatch = Callable[..., object]


def _harness_raised(error: Exception) -> Outcome:
    return unlisted(f"harness raised {type(error).__name__}")


def _guarded(work: Callable[[], Outcome]) -> Outcome:
    try:
        return work()
    except Exception as error:  # noqa: BLE001 (a harness crash is a difference, never the merge's outcome)
        return _harness_raised(error)


def _dump(model: VcoModel) -> Json:
    return cast("Json", model.model_dump(mode="json", by_alias=True))


def watched(original: MergePatch, outcomes: list[tuple[str, Outcome]]) -> MergePatch:
    def watched_merge_patch(
        self: VcoModel, patch: object, *, resolvers: object = None
    ) -> object:
        if _ACTIVE.get():
            return original(self, patch, resolvers=resolvers)
        token = _ACTIVE.set(True)
        try:
            return _compared(self, patch, resolvers)
        finally:
            _ACTIVE.reset(token)

    def _compared(self: VcoModel, patch: object, resolvers: object) -> object:
        name = type(self).__name__
        try:
            ctx = context_of(self, resolvers)
            before = None if ctx is None else _dump(self)
        except Exception as error:  # noqa: BLE001 (a harness crash is a difference, never the merge's outcome)
            outcomes.append((name, _harness_raised(error)))
            return original(self, patch, resolvers=resolvers)
        if ctx is None:
            outcomes.append((name, Outcome("skipped", None, "below a module")))
            return original(self, patch, resolvers=resolvers)
        try:
            result = original(self, patch, resolvers=resolvers)
        except (DetachedObjectError, UnboundError) as error:
            outcomes.append(
                (name, Outcome("skipped", None, f"guard {type(error).__name__}"))
            )
            raise
        except Exception as error:
            refusal = error
            outcomes.append(
                (
                    name,
                    _guarded(lambda: compare(type(self), before, patch, refusal, ctx)),
                )
            )
            raise
        outcomes.append(
            (
                name,
                _guarded(lambda: compare(type(self), before, patch, _dump(self), ctx)),
            )
        )
        return result

    return watched_merge_patch


SKIPPED = "skipped"
NO_DIGEST = "-"


def golden_order(line: str) -> tuple[bool, str]:
    return line.split("\t")[1:2] == ["known_defect"], line


def lines_of(nodeid: str, outcomes: list[tuple[str, Outcome]]) -> list[str]:
    counts = Counter(
        (o.category, o.where, o.digest)
        if o.kind == "listed"
        else (SKIPPED, o.where, NO_DIGEST)
        for _, o in outcomes
        if o.kind in {"listed", "skipped"}
    )
    return sorted(
        (
            f"{nodeid}\t{category}\t{where}\t{digest}\t{n}"
            for (category, where, digest), n in counts.items()
        ),
        key=golden_order,
    )


_GOLDEN_LINES: dict[str, list[str]] = {}


def _golden() -> dict[str, list[str]]:
    if not _GOLDEN_LINES and GOLDEN.exists():
        for line in GOLDEN.read_text().splitlines():
            _GOLDEN_LINES.setdefault(line.split("\t", 1)[0], []).append(line)
    return _GOLDEN_LINES


def updating() -> bool:
    return os.environ.get("PYVELO_UPDATE_GOLDEN") == "1"


def reporting() -> bool:
    return os.environ.get("PYVELO_PARITY_REPORT") == "1"


SEEN: list[list[str]] = []
RAN: dict[str, list[str]] = {}


def record(nodeid: str, outcomes: list[tuple[str, Outcome]]) -> None:
    SEEN.extend(
        [nodeid, cls, o.kind, o.category or "", o.where, o.digest]
        for cls, o in outcomes
    )
    RAN[nodeid] = lines_of(nodeid, outcomes)


COLLECTED: set[str] = set()


def stale(collected: Collection[str]) -> list[str]:
    return sorted(
        (line for k, v in _golden().items() if k not in collected for line in v),
        key=golden_order,
    )


def write_golden(
    ran: Mapping[str, list[str]], collected: Collection[str] | None = None
) -> None:
    kept = {
        k: v
        for k, v in _golden().items()
        if k not in ran and (collected is None or k in collected)
    }
    lines = sorted(
        (line for group in (*kept.values(), *ran.values()) for line in group),
        key=golden_order,
    )
    _ = GOLDEN.write_text("".join(f"{line}\n" for line in lines))


def report_of(
    seen: list[list[str]],
    ran: Mapping[str, list[str]],
    stale_lines: list[str],
    *,
    unfiltered: bool,
) -> dict[str, object]:
    kinds = Counter(r[2] for r in seen)
    counts: dict[str, int] = {"merges": len(seen)}
    counts.update(sorted(kinds.items()))
    counts.update(
        sorted(
            (f"listed:{category}", n)
            for category, n in Counter(r[3] for r in seen if r[2] == "listed").items()
        )
    )
    changed = [
        {"node": node, "expected": _golden().get(node, []), "produced": lines}
        for node, lines in sorted(ran.items())
        if lines != _golden().get(node, [])
    ]
    if changed:
        counts["golden_changed"] = len(changed)
    if stale_lines:
        counts["golden_stale"] = len(stale_lines)
    return {
        "unfiltered": unfiltered,
        "counts": counts,
        "unlisted": [
            {"node": r[0], "class": r[1], "path": r[4], "digest": r[5]}
            for r in sorted(seen, key=lambda r: (r[0], r[1], r[4], r[5]))
            if r[2] == "unlisted"
        ],
        "golden_changed": changed,
        "golden_stale": stale_lines,
    }


def write_report(path: FilePath, report: Mapping[str, object]) -> None:
    if not path.parent.exists():
        path.parent.mkdir(parents=True)
        _ = (path.parent / ".gitignore").write_text("*\n")
    _ = path.write_text(json.dumps(report, indent=1) + "\n")


def summary_line(label: str, counts: Mapping[str, object], name: str) -> str | None:
    found = {
        key: counts[key]
        for key in ("unlisted", "golden_changed", "golden_stale")
        if counts.get(key)
    }
    if not found:
        return None
    parts = ", ".join(f"{n} {key.replace('_', ' ')}" for key, n in found.items())
    return f"{label}: {parts} (see .pytest_cache/{name})"


def summary(seen: list[list[str]]) -> list[str]:
    out = [f"target parity: {len(seen)} merges"]
    out += [f"  {kind}: {n}" for kind, n in sorted(Counter(r[2] for r in seen).items())]
    listed = Counter((r[3], r[1]) for r in seen if r[2] == "listed")
    out += [f"  listed {c} {cls}: {n}" for (c, cls), n in sorted(listed.items())]
    unlisted_ = Counter((r[1], r[4]) for r in seen if r[2] == "unlisted")
    out += [f"  unlisted {cls} {w}: {n}" for (cls, w), n in sorted(unlisted_.items())]
    skipped = Counter((r[1], r[4]) for r in seen if r[2] == "skipped")
    out += [f"  skipped {cls} {w}: {n}" for (cls, w), n in sorted(skipped.items())]
    return out


def dumps(
    seen: list[list[str]], ran: Mapping[str, list[str]], collected: Collection[str]
) -> str:
    return json.dumps({"seen": seen, "ran": ran, "collected": sorted(collected)})


def loads(text: str) -> tuple[list[list[str]], dict[str, list[str]], list[str]]:
    data = cast("dict[str, object]", json.loads(text))
    return (
        cast("list[list[str]]", data["seen"]),
        cast("dict[str, list[str]]", data["ran"]),
        cast("list[str]", data["collected"]),
    )
