from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from types import MappingProxyType
from typing import Final, Literal, cast

from pyvelo.engine.contracts import ObjectStep, read_edits
from pyvelo.engine.diff import Add, Edit, Set, apply
from pyvelo.engine.findings import Finding, of_error
from pyvelo.engine.jobs import EditJob, Pointer
from pyvelo.engine.json import ABSENT, Json, copy_json, is_dict, is_list
from pyvelo.engine.normalize import derived_wires, strip_owned, without_stale_derived
from pyvelo.engine.order import Job
from pyvelo.engine.paths import FieldStep, ItemStep, Path
from pyvelo.engine.places import Scope, field_place, root_place
from pyvelo.engine.records import Context, DocumentError
from pyvelo.engine.requires import Fact, NameFree, ObjectKnown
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

type _Derived = dict[tuple[str, str], dict[str, Json]]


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


def _derived_wires(kind: str) -> frozenset[str]:
    return derived_wires(_row_of(kind).field("data").node)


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
    stored: Json = None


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


def _rows_document(document: Json, stored: Json, derived: _Derived) -> Json:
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
            out[key] = _kind_entries((field.wire,), value, stored, derived)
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
            inner[sub] = _kind_entries(steps, entries, stored, derived)
        out[key] = inner
    return out


def _split_derived(kind: str, name: str, entry: Json, derived: _Derived) -> Json:
    held = entry.get("data") if is_dict(entry) else None
    wires = _derived_wires(kind)
    if not is_dict(entry) or not is_dict(held) or not wires & held.keys():
        return entry
    derived[kind, name] = {k: v for k, v in held.items() if k in wires}
    return {**entry, "data": {k: v for k, v in held.items() if k not in wires}}


def _by_number(entry: Json, name: str, stored: Json, names: set[str]) -> Json:
    if not is_dict(entry) or name in names or "_was" in entry or "logicalId" in entry:
        return entry
    data = entry.get("data")
    number = data.get("segmentId") if is_dict(data) else None
    if number is None:
        return entry
    for row in _rows(stored, ("segments",)):
        held = row.get("data")
        if is_dict(held) and held.get("segmentId") == number:
            return {**entry, "logicalId": _logical_id(row)}
    return entry


def _kind_entries(
    steps: tuple[str, ...], entries: Json, stored: Json, derived: _Derived
) -> Json:
    kind = _kind_of(steps)
    if kind is None or not is_dict(entries):
        return entries
    where = Path(tuple(FieldStep(s) for s in steps))
    names = _stored_names(stored, kind)
    out: dict[str, Json] = {}
    for name, body in entries.items():
        if name.startswith("_"):
            out[name] = body
            continue
        entry = _row_entry(kind, name, body, names, where)
        entry = _split_derived(kind, name, entry, derived)
        if kind == "segments":
            entry = _by_number(entry, name, stored, names)
        out[name] = entry
    return out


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


def _inserted(unit: ObjectUnit, data: dict[str, Json], depth: int) -> ObjectUnit:
    fixed: dict[str, Json] = {**cast("dict[str, Json]", unit.end), "data": data}
    edits = tuple(
        Add(e.path, fixed, e.after)
        if isinstance(e, Add) and len(e.path.steps) == depth
        else e
        for e in unit.edits
    )
    return ObjectUnit(unit.kind, unit.address, None, fixed, edits)


def _with_derived(unit: ObjectUnit, derived: _Derived, depth: int) -> ObjectUnit:
    end = unit.end
    if unit.stored is not None or not is_dict(end):
        return unit
    stated = derived.get((unit.kind, _name(end)))
    data = end.get("data")
    if not stated or not is_dict(data):
        return unit
    return _inserted(unit, {**data, **stated}, depth)


def _following(unit: ObjectUnit, depth: int) -> tuple[ObjectUnit, tuple[Finding, ...]]:
    end, held = unit.end, unit.stored
    if unit.kind not in _NAME_IN_DATA or not is_dict(end):
        return unit, ()
    data = end.get("data")
    if not is_dict(data) or data.get("name") == end.get("name"):
        return unit, ()
    if held is not None and _name(held) == _name(end):
        if "name" not in data:
            return unit, ()
        at = _item_path(unit.kind, _name(end)).child(FieldStep("data"))
        shown = {"stored": data["name"], "name": end.get("name")}
        warning = Finding(
            Path(()), at.child(FieldStep("name")), "data_name_differs", "warning", shown
        )
        return unit, (warning,)
    named: dict[str, Json] = {**data, "name": end.get("name")}
    if held is None:
        return _inserted(unit, named, depth), ()
    fixed: dict[str, Json] = {**end, "data": named}
    at = _item_path(unit.kind, _name(held)).child(FieldStep("data"))
    before = data.get("name", ABSENT)
    edits = (*unit.edits, Set(at.child(FieldStep("name")), before, end.get("name")))
    return ObjectUnit(unit.kind, unit.address, held, fixed, edits), ()


def _item_path(kind: str, name: str) -> Path:
    return Path((*(FieldStep(s) for s in _steps(kind)), ItemStep(name)))


def _rows(value: Json, steps: Sequence[str]) -> list[dict[str, Json]]:
    held = _held(value, steps)
    return [r for r in held if is_dict(r)] if is_list(held) else []


type _Pair = tuple[dict[str, Json] | None, dict[str, Json] | None]


def _kind_units(
    kind: str, stored: Json, end: Json, edits: tuple[Edit, ...], derived: _Derived
) -> tuple[list[ObjectUnit], list[Finding]]:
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
    findings: list[Finding] = []
    for index, mine in sorted(grouped.items()):
        held, now = pairs[index]
        shown = held if now is None else now
        unit = ObjectUnit(kind, f"{kind}[{_name(shown)}]", held, now, tuple(mine))
        unit, found = _following(_with_derived(unit, derived, depth), depth)
        out.append(unit)
        findings.extend(found)
    return out, findings


def plan_objects(
    stored: Json, document: Json, ctx: Context, *, before: Json | None = None
) -> ObjectPlan:
    """The document read against the stored objects, its edits grouped by object."""
    stored = _completed(stored, {})
    derived: _Derived = {}
    try:
        rows = _rows_document(document, stored, derived)
        was = None if before is None else _rows_document(before, stored, {})
        edits = read_edits(ROOT, stored, rows, ctx, was)
    except _ReadOnly as refused:
        return ObjectPlan({}, (refused.finding,), stored)
    except DocumentError as error:
        return ObjectPlan({}, (of_error(Path(()), error),), stored)
    end = apply(ROOT, edits, stored, ctx.scope)
    units: dict[str, ObjectUnit] = {}
    findings: list[Finding] = []
    for kind in OBJECT_KINDS:
        planned, found = _kind_units(kind, stored, end, edits, derived)
        findings.extend(found)
        for unit in planned:
            address = unit.address
            if address in units:
                address = f"{address}#{_logical_id(unit.stored)}"
            units[address] = ObjectUnit(
                unit.kind, address, unit.stored, unit.end, unit.edits
            )
    return ObjectPlan(MappingProxyType(units), tuple(findings), stored)


def stored_rows(plan: ObjectPlan) -> dict[str, list[Json]] | None:
    """The plan's stored rows by kind, or ``None`` when it was made without them."""
    if plan.stored is None:
        return None
    return {kind: list(_rows(plan.stored, _steps(kind))) for kind in OBJECT_KINDS}


def unit_step(unit: ObjectUnit) -> ObjectStep:
    """The unit's write, its data as the document ends it."""
    return object_step(unit, unit.end.get("data") if is_dict(unit.end) else None)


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
        if is_dict(sent) and is_dict(data):
            wires = _derived_wires(unit.kind)
            sent = {**sent, **{k: v for k, v in data.items() if k in wires}}
        op: Literal["insert", "update"] = "insert"
    else:
        stored_data = held.get("data") if is_dict(held) else None
        sent = without_stale_derived(place, stored_data, data)
        op = "update"
    out: dict[str, Json] = {"name": end.get("name")}
    was = held.get("description") if is_dict(held) else None
    if end.get("description") is not None or was is not None:
        out["description"] = end.get("description")
    if unit.kind == "segments":
        out["type"] = end.get("type")
    out["data"] = sent
    return ObjectStep(unit.kind, unit.address, op, row_id, out)


def _known(kind: str, row: Json) -> tuple[Fact, ...]:
    found = _logical_id(row)
    return (
        (ObjectKnown(kind, found.lower()),) if isinstance(found, str) and found else ()
    )


def _object_job(
    unit: ObjectUnit, names: frozenset[str], minted: str | None
) -> Job[Fact, Pointer]:
    kind, held, end = unit.kind, unit.stored, unit.end

    def taken(name: str) -> tuple[Fact, ...]:
        return (NameFree(kind, name),) if name in names else ()

    if held is None:
        free = taken(_name(end))
        known = frozenset(
            _known(kind, end) or ((ObjectKnown(kind, minted),) if minted else ())
        )
        return Job(unit.address, needs_before=free, creates=known, deletes=free)
    if end is None:
        freed = frozenset({NameFree(kind, _name(held))})
        return Job(unit.address, creates=freed, deletes=_known(kind, held))
    old, new = _name(held), _name(end)
    if old == new:
        return Job(unit.address)
    free = taken(new)
    freed = frozenset({NameFree(kind, old)})
    return Job(unit.address, needs_before=free, creates=freed, deletes=free)


def object_jobs(
    plan: ObjectPlan,
    stored_names: Mapping[str, frozenset[str]],
    minted: Mapping[str, str] | None = None,
) -> tuple[EditJob[Edit, Fact], ...]:
    """One job per object write; a name only a stored object holds is waited for."""
    logical = minted or {}
    return tuple(
        EditJob(
            unit.edits[0],
            _item_path(unit.kind, _name(unit.stored if unit.end is None else unit.end)),
            _object_job(
                unit,
                stored_names.get(unit.kind, frozenset()),
                logical.get(unit.address),
            ),
        )
        for unit in plan.units.values()
        if unit.edits
    )
