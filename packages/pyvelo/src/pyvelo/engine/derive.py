from collections.abc import Callable, Mapping
from dataclasses import dataclass

from pyvelo.engine.annotations import RefRow
from pyvelo.engine.json import ABSENT, Absent, Json, Value, is_dict, is_list
from pyvelo.engine.paths import Path
from pyvelo.engine.records import Note
from pyvelo.engine.schema import List, Map, Node, Object, Tuple, Union

SEGMENTS = "segments"
SEGMENT_ID_AT = "segment.segmentId"


@dataclass(frozen=True, slots=True, order=True)
class RowKey:
    ref: str
    logical_id: str
    segment_id: int


type KeyOf = Callable[[str, Json], RowKey | None]
type RowBuilder = Callable[[RowKey], Json]


@dataclass(frozen=True, slots=True)
class RowsPlanned:
    added: frozenset[RowKey]
    removed: frozenset[RowKey]
    findings: tuple[Note, ...]


@dataclass(frozen=True, slots=True)
class RowsSent:
    rows: dict[str, Json]
    dropped: tuple[tuple[RowKey, Json], ...]


def _declared(node: Node, seen: frozenset[type]) -> frozenset[str]:
    match node:
        case Object(cls) as obj if cls not in seen:
            found: set[str] = set()
            for field in obj.fields:
                row = field.annotation(RefRow)
                if row is not None and not row.row_only and row.name is not None:
                    found.add(row.name)
                found |= _declared(field.node, seen | {cls})
            return frozenset(found)
        case List(item) | Map(_, item):
            return _declared(item, seen)
        case Tuple(items):
            return frozenset().union(*(_declared(i, seen) for i in items))
        case Union(variants):
            return frozenset().union(*(_declared(v, seen) for v in variants))
        case _:
            return frozenset()


def client_refs(root: Object) -> frozenset[str]:
    return _declared(root, frozenset())


def _at(value: Value, dotted: str) -> Value:
    for step in dotted.split("."):
        if not is_dict(value):
            return ABSENT
        value = value.get(step, ABSENT)
    return value


def _logical_id(row: RefRow, held: Value) -> str | None:
    holder: Value = ABSENT
    found = held
    if row.value is not None:
        head, _, leaf = row.value.rpartition(".")
        holder = _at(held, head) if head else held
        found = holder.get(leaf, ABSENT) if is_dict(holder) else ABSENT
    if not isinstance(found, str) or not found:
        return None
    if row.types is not None and (
        not is_dict(holder) or holder.get("type") not in row.types
    ):
        return None
    return found.lower()


def _below(node: Node, value: Value) -> list[tuple[Node, Value]]:
    match node:
        case List(item) if is_list(value):
            return [(item, entry) for entry in value]
        case Map(_, item) if is_dict(value):
            return [(item, entry) for entry in value.values()]
        case Tuple(items) if is_list(value):
            return list(zip(items, value, strict=False))
        case Union(variants):
            return [(variant, value) for variant in variants]
        case _:
            return []


def _keys_of(node: Node, value: Value, segment: int, out: set[RowKey]) -> None:
    if not isinstance(node, Object) or not is_dict(value):
        for child, held in _below(node, value):
            _keys_of(child, held, segment, out)
        return
    for field in node.fields:
        held = field.held_value(value)
        if isinstance(held, Absent):
            continue
        row = field.annotation(RefRow)
        if row is not None and not row.row_only and row.name is not None:
            logical_id = _logical_id(row, held)
            if logical_id is not None:
                out.add(RowKey(row.name, logical_id, segment))
        _keys_of(field.node, held, segment, out)


def derive(root: Object, value: Json) -> frozenset[RowKey]:
    field = root.by_wire_or_key.get(SEGMENTS)
    if field is None or not isinstance(field.node, List) or not is_dict(value):
        return frozenset()
    entries = field.held_value(value)
    if not is_list(entries):
        return frozenset()
    found: set[RowKey] = set()
    for entry in entries:
        segment = _at(entry, SEGMENT_ID_AT)
        if isinstance(segment, int) and not isinstance(segment, bool):
            _keys_of(field.node.item, entry, segment, found)
    return frozenset(found)


def _rows(held: Json | None) -> list[Json]:
    if held is None:
        return []
    return list(held) if is_list(held) else [held]


def _held_keys(
    rows_read: Mapping[str, Json], names: frozenset[str], key_of: KeyOf
) -> frozenset[RowKey]:
    keys = (key_of(name, row) for name in names for row in _rows(rows_read.get(name)))
    return frozenset(key for key in keys if key is not None)


def plan_rows(
    root: Object,
    read: Json,
    payload: Json,
    rows_read: Mapping[str, Json],
    key_of: KeyOf,
) -> RowsPlanned:
    before = derive(root, read)
    after = derive(root, payload)
    added, removed = after - before, before - after
    held = _held_keys(rows_read, client_refs(root), key_of)
    findings = tuple(
        Note(Path(()), "ref_row_disagrees", (key.ref, key.logical_id))
        for key in sorted((before ^ held) - added - removed)
    )
    return RowsPlanned(added, removed, findings)


def rows_sent(
    rows_read: Mapping[str, Json],
    planned: RowsPlanned,
    key_of: KeyOf,
    build: RowBuilder,
) -> RowsSent:
    """The rows read less those of removed keys, plus one row per added key."""
    changed = {key.ref for key in planned.added | planned.removed}
    sent: dict[str, Json] = {}
    dropped: list[tuple[RowKey, Json]] = []
    present: set[RowKey] = set()
    for name, held in rows_read.items():
        if name not in changed:
            sent[name] = held
            continue
        kept: list[Json] = []
        for row in _rows(held):
            key = key_of(name, row)
            if key is not None and key in planned.removed:
                dropped.append((key, row))
                continue
            kept.append(row)
            if key is not None:
                present.add(key)
        if kept:
            sent[name] = kept
    for key in sorted(planned.added):
        if key not in present:
            sent[key.ref] = [*_rows(sent.get(key.ref)), build(key)]
            present.add(key)
    return RowsSent(sent, tuple(dropped))
