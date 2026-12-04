from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from types import MappingProxyType
from typing import Final, Literal

from pyvelo.engine.contracts import ObjectStep, read_edits
from pyvelo.engine.diff import Add, Edit, Set, apply
from pyvelo.engine.findings import Finding, of_error
from pyvelo.engine.json import ABSENT, Json, copy_json, is_dict, is_list
from pyvelo.engine.normalize import strip_owned, without_stale_derived
from pyvelo.engine.paths import FieldStep, ItemStep, Path
from pyvelo.engine.places import Scope, field_place, root_place
from pyvelo.engine.records import Context, DocumentError
from pyvelo.engine.schema import (
    OBJECTS_ROOT,
    List,
    Node,
    Object,
    SchemaError,
    schema_of,
)

type Family = Literal["service", "object_group", "segment"]


@dataclass(frozen=True, slots=True)
class ObjectKind:
    collection: str
    type_text: str | None
    family: Family
    usage: bool


OBJECT_KINDS: Final[Mapping[str, ObjectKind]] = MappingProxyType(
    {
        "services.dns": ObjectKind("services.dns", "dns", "service", usage=True),
        "services.prefixTag": ObjectKind(
            "services.prefixTag", "prefixTag", "service", usage=True
        ),
        "services.netflowCollector": ObjectKind(
            "services.netflowCollector", "netflowCollector", "service", usage=True
        ),
        "services.netflowFilter": ObjectKind(
            "services.netflowFilter", "netflowFilter", "service", usage=True
        ),
        "object_groups.address": ObjectKind(
            "object_groups.address", "address_group", "object_group", usage=False
        ),
        "object_groups.port": ObjectKind(
            "object_groups.port", "port_group", "object_group", usage=False
        ),
        "segments": ObjectKind("segments", None, "segment", usage=True),
    }
)

_NAME_IN_DATA: Final = frozenset(
    {"services.netflowCollector", "services.netflowFilter"}
)
ROOT: Final = schema_of(OBJECTS_ROOT)
_SCOPE: Final = Scope()


def _steps(kind: str) -> tuple[str, ...]:
    return tuple(OBJECT_KINDS[kind].collection.split("."))


def _row_of(kind: str) -> Object:
    node: Node = ROOT
    for wire in _steps(kind):
        field = node.by_key(wire) if isinstance(node, Object) else None
        if field is None:
            raise SchemaError(f"objects root: no list for {kind}")
        node = field.node
    if not isinstance(node, List) or not isinstance(node.item, Object):
        raise SchemaError(f"objects root: {kind} is not a list of rows")
    return node.item


def _held(value: Json, steps: Sequence[str]) -> Json:
    for wire in steps:
        value = value.get(wire) if is_dict(value) else None
    return value


def _completed(value: Json, rows: Mapping[str, Sequence[Json]]) -> Json:
    copied = copy_json(value)
    out: dict[str, Json] = copied if is_dict(copied) else {}
    for kind in OBJECT_KINDS:
        *outer, last = _steps(kind)
        here = out
        for wire in outer:
            inner = here.get(wire)
            if not is_dict(inner):
                inner = here[wire] = {}
            here = inner
        if kind in rows:
            here[last] = [copy_json(row) for row in rows[kind]]
        elif not is_list(here.get(last)):
            here[last] = []
    return out


def stored_objects(rows: Mapping[str, Sequence[Json]]) -> Json:
    """The root's stored value from the raw listings, one list per kind."""
    return _completed({}, rows)


@dataclass(frozen=True, slots=True)
class ObjectUnit:
    kind: str
    address: str
    stored: Json | None
    end: Json | None
    edits: tuple[Edit, ...]


@dataclass(frozen=True, slots=True)
class ObjectPlan:
    units: Mapping[str, ObjectUnit]
    findings: tuple[Finding, ...]


class _ReadOnly(Exception):  # noqa: N818 (a document entry refused, not an error in it)
    finding: Finding

    def __init__(self, path: Path, kind: str) -> None:
        super().__init__(kind)
        self.finding = Finding(path, path, "kind_read_only", "refusal", {"kind": kind})


def _kind_of(steps: tuple[str, ...]) -> str | None:
    text = ".".join(steps)
    return text if text in OBJECT_KINDS else None


def _wire_of(obj: Object, key: str) -> str | None:
    field = obj.by_key(key)
    return None if field is None else field.wire


def _stored_names(stored: Json, kind: str) -> set[str]:
    held = _held(stored, _steps(kind))
    if not is_list(held):
        return set()
    return {name for row in held if (name := _name(row))}


def _states_fields(body: dict[str, Json]) -> bool:
    return any(not key.startswith("_") for key in body)


def _row_entry(kind: str, name: str, body: Json, names: set[str], where: Path) -> Json:
    if not is_dict(body):
        return body
    row = _row_of(kind)
    out: dict[str, Json] = {}
    data: dict[str, Json] = {}
    for key, value in body.items():
        field = row.by_key(key)
        if key.startswith("_") or (field is not None and field.wire != "data"):
            if field is not None and field.wire == "id":
                raise DocumentError(
                    where.child(ItemStep(name)).child(FieldStep("id")),
                    "server_owned",
                    {"key": "id"},
                )
            out[key] = value
        elif field is not None:
            out["data"] = value
        else:
            data[key] = value
    if data:
        held = out.get("data")
        out["data"] = {**held, **data} if is_dict(held) else data
    if kind in _NAME_IN_DATA and _states_fields(body) and name not in names:
        held = out.get("data")
        named = held if is_dict(held) else {}
        if "name" not in named:
            out["data"] = {**named, "name": name}
    return out


def _rows_document(document: Json, stored: Json) -> Json:
    """The document with each flat entry split into its row and its data."""
    if not is_dict(document):
        return document
    out: dict[str, Json] = {}
    for key, value in document.items():
        field = ROOT.by_key(key)
        if field is None:
            if key.startswith("_"):
                out[key] = value
                continue
            raise _ReadOnly(Path((FieldStep(key),)), key)
        if isinstance(field.node, List):
            out[key] = _kind_entries((field.wire,), value, stored)
            continue
        if not isinstance(field.node, Object) or not is_dict(value):
            out[key] = value
            continue
        inner: dict[str, Json] = {}
        for sub, entries in value.items():
            wire = _wire_of(field.node, sub)
            steps = (field.wire, wire or sub)
            if wire is None or _kind_of(steps) is None:
                if sub.startswith("_"):
                    inner[sub] = entries
                    continue
                path = Path(tuple(FieldStep(s) for s in steps))
                raise _ReadOnly(path, ".".join(steps))
            inner[sub] = _kind_entries(steps, entries, stored)
        out[key] = inner
    return out


def _kind_entries(steps: tuple[str, ...], entries: Json, stored: Json) -> Json:
    kind = _kind_of(steps)
    if kind is None or not is_dict(entries):
        return entries
    where = Path(tuple(FieldStep(s) for s in steps))
    names = _stored_names(stored, kind)
    return {
        name: body
        if name.startswith("_")
        else _row_entry(kind, name, body, names, where)
        for name, body in entries.items()
    }


def _item_key(edit: Edit, depth: int) -> str | None:
    steps = edit.path.steps
    if isinstance(edit, Add) and len(steps) == depth:
        name = edit.item.get("name") if is_dict(edit.item) else None
        return name if isinstance(name, str) else None
    if len(steps) <= depth:
        return None
    step = steps[depth]
    return (
        step.key if isinstance(step, ItemStep) and isinstance(step.key, str) else None
    )


def _logical_id(row: Json) -> Json:
    return row.get("logicalId") if is_dict(row) else None


def _name(row: Json) -> str:
    found = row.get("name") if is_dict(row) else None
    return found if isinstance(found, str) else ""


def _following(unit: ObjectUnit, depth: int) -> ObjectUnit:
    end, held = unit.end, unit.stored
    if unit.kind not in _NAME_IN_DATA or not is_dict(end):
        return unit
    data = end.get("data")
    if not is_dict(data) or data.get("name") == end.get("name"):
        return unit
    if held is not None and _name(held) == _name(end):
        return unit
    named: dict[str, Json] = {**data, "name": end.get("name")}
    fixed: dict[str, Json] = {**end, "data": named}
    if held is None:
        edits = tuple(
            Add(e.path, fixed, e.after)
            if isinstance(e, Add) and len(e.path.steps) == depth
            else e
            for e in unit.edits
        )
    else:
        at = _item_path(unit.kind, _name(held)).child(FieldStep("data"))
        before = data.get("name", ABSENT)
        edits = (*unit.edits, Set(at.child(FieldStep("name")), before, end.get("name")))
    return ObjectUnit(unit.kind, unit.address, held, fixed, edits)


def _item_path(kind: str, name: str) -> Path:
    return Path((*(FieldStep(s) for s in _steps(kind)), ItemStep(name)))


def _rows(value: Json, steps: Sequence[str]) -> list[dict[str, Json]]:
    held = _held(value, steps)
    return [r for r in held if is_dict(r)] if is_list(held) else []


type _Pair = tuple[dict[str, Json] | None, dict[str, Json] | None]


def _kind_units(
    kind: str, stored: Json, end: Json, edits: tuple[Edit, ...]
) -> list[ObjectUnit]:
    steps = _steps(kind)
    depth = len(steps)
    after_rows = _rows(end, steps)
    by_id = {_logical_id(r): r for r in after_rows if _logical_id(r) is not None}
    pairs: list[_Pair] = [(r, by_id.get(_logical_id(r))) for r in _rows(stored, steps)]
    pairs.extend((None, r) for r in after_rows if _logical_id(r) is None)
    by_key: dict[str, int] = {}
    for index, (held, _) in enumerate(pairs):
        if held is not None:
            by_key[_name(held)] = index
    for index, (_, now) in enumerate(pairs):
        if now is not None:
            _ = by_key.setdefault(_name(now), index)
    grouped: dict[int, list[Edit]] = {}
    prefix = tuple(FieldStep(s) for s in steps)
    for edit in edits:
        key = _item_key(edit, depth) if edit.path.steps[:depth] == prefix else None
        if key is not None and key in by_key:
            grouped.setdefault(by_key[key], []).append(edit)
    out: list[ObjectUnit] = []
    for index, mine in sorted(grouped.items()):
        held, now = pairs[index]
        shown = held if now is None else now
        unit = ObjectUnit(kind, f"{kind}[{_name(shown)}]", held, now, tuple(mine))
        out.append(_following(unit, depth))
    return out


def plan_objects(
    stored: Json, document: Json, ctx: Context, *, before: Json | None = None
) -> ObjectPlan:
    """The document read against the stored objects, its edits grouped by object."""
    stored = _completed(stored, {})
    try:
        rows = _rows_document(document, stored)
        was = None if before is None else _rows_document(before, stored)
        edits = read_edits(ROOT, stored, rows, ctx, was)
    except _ReadOnly as refused:
        return ObjectPlan({}, (refused.finding,))
    except DocumentError as error:
        return ObjectPlan({}, (of_error(Path(()), error),))
    end = apply(ROOT, edits, stored, ctx.scope)
    units: dict[str, ObjectUnit] = {}
    for kind in OBJECT_KINDS:
        for unit in _kind_units(kind, stored, end, edits):
            address = unit.address
            if address in units:
                address = f"{address}#{_logical_id(unit.stored)}"
            units[address] = ObjectUnit(
                unit.kind, address, unit.stored, unit.end, unit.edits
            )
    return ObjectPlan(MappingProxyType(units), ())


def object_step(unit: ObjectUnit, data: Json) -> ObjectStep:
    """The unit's write: its row's fields and its data, less stale derived keys."""
    held, end = unit.stored, unit.end
    row_id = held.get("id") if is_dict(held) else None
    if end is None or not is_dict(end):
        return ObjectStep(unit.kind, unit.address, "delete", row_id, None)
    row = _row_of(unit.kind)
    place = field_place(root_place(row), row.field("data"))
    if held is None:
        sent = strip_owned(place, data, _SCOPE)
        op: Literal["insert", "update"] = "insert"
    else:
        stored_data = held.get("data") if is_dict(held) else None
        sent = without_stale_derived(place, stored_data, data)
        op = "update"
    out: dict[str, Json] = {
        "name": end.get("name"),
        "description": end.get("description"),
    }
    if unit.kind == "segments":
        out["type"] = end.get("type")
    out["data"] = sent
    return ObjectStep(unit.kind, unit.address, op, row_id, out)
