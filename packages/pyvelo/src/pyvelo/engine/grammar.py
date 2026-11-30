import math
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Literal, cast

from pyvelo.engine.json import (
    ABSENT,
    Absent,
    Json,
    Value,
    copy_json,
    is_dict,
    is_list,
)
from pyvelo.engine.layers import null_reads_as
from pyvelo.engine.pairing import (
    key_fields,
    parsed_key,
    position_of,
)
from pyvelo.engine.parsed import NEW as NEW  # noqa: PLC0414 (grammar still exports it)
from pyvelo.engine.parsed import (
    Choice,
    Edge,
    Entries,
    EntryStatement,
    Exact,
    Fields,
    Given,
    ItemOp,
    Items,
    ItemStatement,
    Mask,
    Null,
    Parsed,
    Pin,
    Position,
    Refused,
    Stated,
    Statement,
)
from pyvelo.engine.paths import (
    AtStep,
    EntryStep,
    FieldStep,
    ItemStep,
    Path,
    Step,
)
from pyvelo.engine.places import (
    Place,
    Scope,
    entry_place,
    field_place,
    item_place,
    root_place,
    variant,
)
from pyvelo.engine.records import DocumentError
from pyvelo.engine.schema import (
    Field,
    List,
    Map,
    Node,
    Object,
    Union,
)
from pyvelo.engine.secrets import MASK, is_mask, is_secret
from pyvelo.engine.text import KeyScalar, KeyValue, key_text


def node_variants(node: Node) -> tuple[Node, ...]:
    return node.variants if isinstance(node, Union) else (node,)


PIN = "_pin"


def unpinned(at: Path, value: Json) -> tuple[bool, Json]:
    if not is_dict(value) or PIN not in value:
        return False, value
    if len(value) != 1:
        raise DocumentError(at, "directive")
    return True, value[PIN]


def selects_items(node: Union, picked: Place | None, value: dict[str, Json]) -> bool:
    return (
        picked is not None
        and isinstance(picked.node, Object)
        and any(isinstance(v, List) for v in node.variants)
        and any(picked.node.by_key(key) is None for key in value)
    )


OP = "_op"


POSITION = "_position"


_DIRECTIVES = frozenset((OP, POSITION))


type _Kind = Literal["plain", "add", "delete"]


@dataclass(frozen=True, slots=True)
class Op:
    kind: _Kind
    body: dict[str, Json]
    position: Json | Absent


@dataclass(frozen=True, slots=True)
class To:
    edge: Edge
    anchor: int | None = None


@dataclass(frozen=True, slots=True)
class Entry:
    where: Path
    op: Op
    slot: int
    new: bool
    key: KeyValue | None = None
    to: To | None = None


def op_of(where: Path, value: Json) -> Op:
    if not is_dict(value):
        raise DocumentError(where, "directive")
    body = {k: v for k, v in value.items() if k not in _DIRECTIVES}
    position = value.get(POSITION, ABSENT)
    match value.get(OP, ABSENT):
        case Absent():
            return Op("plain", body, position)
        case "add":
            return Op("add", body, position)
        case "delete" if len(value) == 1:
            return Op("delete", body, position)
        case _:
            raise DocumentError(where, "directive")


def _anchor_text(where: Path, anchor: Json) -> str:
    if isinstance(anchor, str):
        return anchor
    if is_list(anchor) and anchor:
        parts = [p for p in anchor if isinstance(p, str | int | float)]
        if len(parts) == len(anchor):
            return key_text(parts[0] if len(parts) == 1 else tuple(parts))
    raise DocumentError(where, "directive")


def _side(where: Path, position: dict[str, Json]) -> tuple[Edge, str | None]:
    side, anchor = next(iter(position.items()))
    match side:
        case "before" | "after" if len(position) == 1:
            return side, _anchor_text(where, anchor)
        case _:
            raise DocumentError(where, "directive")


def wanted(where: Path, position: Json) -> tuple[Edge, str | None]:
    match position:
        case "first" | "last":
            return position, None
        case dict() if position:
            return _side(where, position)
        case _:
            raise DocumentError(where, "directive")


def _has_place(order: list[int], slot: int, to: To) -> bool:
    at = order.index(slot)
    match to.edge:
        case "first":
            return at == 0
        case "last":
            return at == len(order) - 1
        case "before":
            return at + 1 < len(order) and order[at + 1] == to.anchor
        case "after":
            return at > 0 and order[at - 1] == to.anchor


def _index_for(order: list[int], to: To) -> int:
    match to.edge:
        case "first":
            return 0
        case "last":
            return len(order)
        case "before":
            return order.index(cast("int", to.anchor))
        case "after":
            return order.index(cast("int", to.anchor)) + 1


def place_slot(order: list[int], slot: int, to: To) -> None:
    if slot in order:
        if _has_place(order, slot, to):
            return
        order.remove(slot)
    order.insert(_index_for(order, to), slot)


def node_objects(node: Node) -> list[Object]:
    return [v for v in node_variants(node) if isinstance(v, Object)]


def _same_part(given: Json, part: KeyScalar, *, fold: bool) -> bool:
    a, b = str(given), str(part)
    return a.casefold() == b.casefold() if fold else a == b


def keyed_body(  # noqa: PLR0913 (the body, its key and how parts compare)
    where: Path,
    body: dict[str, Json],
    chains: tuple[tuple[Field, ...], ...],
    parts: tuple[KeyScalar, ...],
    *,
    fold: bool,
    keep: bool = False,
) -> dict[str, Json]:
    result = copy_json(body)
    for chain, part in zip(chains, parts, strict=True):
        holder = result
        for parent in chain[:-1]:
            key = parent.held_key(holder) or parent.wire
            child = holder.get(key)
            holder[key] = child = dict(child) if is_dict(child) else {}
            holder = child
        leaf = chain[-1]
        key = leaf.held_key(holder)
        if key is None:
            holder[leaf.wire] = part
        elif not keep and not _same_part(holder[key], part, fold=fold):
            raise DocumentError(where.child(FieldStep(leaf.wire)), "duplicate")
    return result


def key_shown(key: KeyValue) -> str:
    return key_text(key) if isinstance(key, tuple) else str(key)


def step_text(step: Step) -> str:
    return key_shown(step.key) if isinstance(step, ItemStep) else ""


def list_result(old: Value, stored: list[Json], result: list[Json]) -> Json:
    if (
        is_list(old)
        and len(result) == len(stored)
        and all(a is b for a, b in zip(result, stored, strict=True))
    ):
        return old
    kept = {id(item) for item in stored}
    return [copy_json(item) if id(item) in kept else item for item in result]


def key_parts(key: KeyValue) -> tuple[KeyScalar, ...]:
    return key if isinstance(key, tuple) else (key,)


def selector_step(selector: str) -> ItemStep | AtStep:
    index = position_of(selector)
    if index is not None:
        return AtStep(index)
    parsed = parsed_key(selector)
    return ItemStep(selector if parsed is None else parsed)


_MAX_DEPTH = 64


def check_json(value: object, path: Path) -> None:
    if value is None or isinstance(value, bool | int | str):
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            raise DocumentError(path, "not_json")
        return
    if not isinstance(value, list | dict) or len(path.steps) >= _MAX_DEPTH:
        raise DocumentError(path, "not_json")
    if isinstance(value, list):
        for index, item in enumerate(cast("list[object]", value)):
            check_json(item, path.child(AtStep(index)))
        return
    for key, item in cast("dict[object, object]", value).items():
        if not isinstance(key, str):
            raise DocumentError(path, "not_json")
        check_json(item, path.child(FieldStep(key)))


def entry_step(node: Map, key: str) -> EntryStep:
    if node.key.types and all(t is int for t in node.key.types) and key.isdigit():
        return EntryStep(int(key))
    return EntryStep(key)


_ITEM_OPS: dict[str, ItemOp] = {"plain": "merge", "add": "add", "delete": "delete"}


def _refused_entry(selector: str, value: Json) -> Refused:
    return Refused("directive", value, selector)


def _position(where: Path, written: Json | Absent) -> Position | Refused | None:
    if isinstance(written, Absent):
        return None
    try:
        edge, anchor = wanted(where, written)
    except DocumentError:
        return Refused("directive", written)
    return Position(edge, anchor)


def _items(
    place: Place, node: List, document: dict[str, Json], scope: Scope | None
) -> Items:
    at = Place(place.path, node, place.field)
    entries: list[ItemStatement | Refused] = []
    for selector, value in document.items():
        step = selector_step(selector)
        where = place.path.child(step)
        try:
            op = op_of(where, value)
        except DocumentError:
            entries.append(_refused_entry(selector, value))
            continue
        body = (
            None
            if op.kind == "delete"
            else parse_value(item_place(at, step), op.body, scope)
        )
        position = _position(where, op.position)
        entries.append(
            ItemStatement(where, selector, _ITEM_OPS[op.kind], body, position)
        )
    return Items(place.path, node, tuple(entries))


def _entries(
    place: Place, node: Map, document: dict[str, Json], scope: Scope | None
) -> Entries:
    at = Place(place.path, node, place.field)
    entries: list[EntryStatement | Refused] = []
    for key, value in document.items():
        step = entry_step(node, key)
        where = place.path.child(step)
        try:
            op = op_of(where, value)
        except DocumentError:
            entries.append(_refused_entry(key, value))
            continue
        if not isinstance(op.position, Absent):
            entries.append(_refused_entry(key, value))
            continue
        body = (
            None
            if op.kind == "delete"
            else parse_value(entry_place(at, step.key), op.body, scope)
        )
        entries.append(EntryStatement(where, key, _ITEM_OPS[op.kind], body))
    return Entries(place.path, node, tuple(entries))


def _fields(
    place: Place, obj: Object, document: dict[str, Json], scope: Scope | None
) -> Fields:
    at = Place(place.path, obj, place.field)
    stated: list[Stated | Refused] = []
    seen: set[str] = set()
    for key, value in document.items():
        field = obj.by_key(key)
        if key.startswith("_"):
            stated.append(Refused("directive", value, key))
        elif field is None:
            stated.append(Refused("unknown_key", value, key))
        elif field.wire in seen:
            stated.append(Refused("duplicate", value, key))
        else:
            seen.add(field.wire)
            there = field_place(at, field)
            stated.append(Stated(key, field, _field(there, field, value, scope)))
    return Fields(place.path, tuple(stated))


def _reading(
    node: Node, place: Place, document: dict[str, Json], scope: Scope | None
) -> Fields | Items | Entries | Given | None:
    at = Place(place.path, node, place.field)
    match node:
        case Object():
            return _fields(at, node, document, scope)
        case List():
            return _items(at, node, document, scope)
        case Map() if node_objects(node.value):
            return _entries(at, node, document, scope)
        case Map():
            return Given(place.path, document)
        case _:
            return None


def _mapping(place: Place, document: dict[str, Json], scope: Scope | None) -> Statement:
    readings = [
        (node, found)
        for node in node_variants(place.node)
        if (found := _reading(node, place, document, scope)) is not None
    ]
    if all(isinstance(found, Given) for _, found in readings):
        return Given(place.path, document)
    if isinstance(place.node, Union):
        return Choice(place.path, tuple(readings))
    return readings[0][1]


def _sequence(place: Place, given: list[Json], scope: Scope | None) -> Statement:
    lists = [node for node in node_variants(place.node) if isinstance(node, List)]
    if not lists:
        return Given(place.path, given)
    picked = variant(place, given)
    node = picked.node if picked is not None else lists[0]
    node = node if isinstance(node, List) else lists[0]
    at = Place(place.path, node, place.field)
    return Exact(
        place.path,
        node,
        tuple(
            parse_value(item_place(at, AtStep(index)), item, scope)
            for index, item in enumerate(given)
        ),
    )


def parse_value(place: Place, value: Json, scope: Scope | None) -> Statement:
    if is_dict(value):
        return _mapping(place, value, scope)
    if is_list(value):
        return _sequence(place, value, scope)
    return Given(place.path, value)


def _field(
    place: Place,
    field: Field,
    value: Json,
    scope: Scope | None,
    *,
    pinned: bool = False,
) -> Statement:
    if not pinned and is_dict(value) and PIN in value:
        if len(value) != 1:
            return Refused("directive", value)
        return Pin(place.path, _field(place, field, value[PIN], scope, pinned=True))
    if is_secret(field) and is_mask(value):
        return Mask(place.path)
    if value is None:
        return Null(place.path, None if scope is None else null_reads_as(field, scope))
    return parse_value(place, value, scope)


def parse_at(place: Place, value: Json, scope: Scope | None) -> Statement:
    if place.field is None:
        return parse_value(place, value, scope)
    return _field(place, place.field, value, scope)


def parse(root: Object, document: Json, scope: Scope | None) -> Parsed:
    check_json(document, Path())
    if not is_dict(document):
        raise DocumentError(Path(), "not_json")
    return Parsed(root, scope, _fields(root_place(root), root, document, scope))


def _mapped(
    item: Stated | Refused | ItemStatement | EntryStatement,
) -> tuple[str, Json]:
    match item:
        case Stated(key=key, value=value):
            return key, unparse(value)
        case Refused(key=str() as key, source=source):
            return key, source
        case Refused():
            raise TypeError("a refusal in a mapping names its key")
        case ItemStatement(selector=key, op=op, body=body, position=position):
            return key, _operation(op, body, position)
        case EntryStatement(key=key, op=op, body=body):
            return key, _operation(op, body, None)


def _operation(
    op: ItemOp, body: Statement | None, position: Position | Refused | None
) -> Json:
    printed: dict[str, Json] = {} if op == "merge" else {OP: op}
    if body is not None:
        shown = unparse(body)
        if not is_dict(shown):
            raise TypeError("an item body prints as an object")
        printed.update(shown)
    match position:
        case None:
            pass
        case Refused(source=source):
            printed[POSITION] = source
        case Position(edge="first" | "last" as edge):
            printed[POSITION] = edge
        case Position(edge=edge, anchor=anchor):
            printed[POSITION] = {edge: anchor}
    return printed


def _composite(statement: Pin | Fields | Items | Entries | Choice | Exact) -> Json:
    match statement:
        case Pin(value=value):
            return {PIN: unparse(value)}
        case Fields(stated=entries) | Items(entries=entries) | Entries(entries=entries):
            return dict(_mapped(entry) for entry in entries)
        case Choice(readings=readings):
            return unparse(readings[0][1])
        case Exact(items=items):
            return [unparse(item) for item in items]


def unparse(statement: Statement | Parsed) -> Json:
    match statement:
        case Parsed(body=body):
            return unparse(body)
        case Given(value=value) | Refused(source=value):
            return value
        case Null():
            return None
        case Mask():
            return MASK
        case _:
            return _composite(statement)


type _Part = Statement | Stated | ItemStatement | EntryStatement | Position | None


def _below(node: Pin | Fields | Items | Entries | Choice | Exact) -> tuple[_Part, ...]:
    match node:
        case Pin(value=value):
            return (value,)
        case Fields(stated=below) | Items(entries=below) | Entries(entries=below):
            return tuple(below)
        case Choice(readings=readings):
            return tuple(reading for _, reading in readings)
        case Exact(items=items):
            return items


def _walk(node: _Part) -> Iterator[Refused]:
    match node:
        case Refused():
            yield node
        case Stated(value=value) | EntryStatement(body=value):
            yield from _walk(value)
        case ItemStatement(body=body, position=position):
            yield from _walk(body)
            yield from _walk(position)
        case Pin() | Fields() | Items() | Entries() | Choice() | Exact():
            for part in _below(node):
                yield from _walk(part)
        case _:
            return


def refusals(parsed: Parsed | Statement) -> tuple[Refused, ...]:
    return tuple(_walk(parsed.body if isinstance(parsed, Parsed) else parsed))


def keyed(  # noqa: PLR0913 (the list place, the body, its key and how parts compare)
    place: Place,
    body: Statement,
    parts: tuple[KeyScalar, ...],
    scope: Scope | None,
    *,
    fold: bool,
    keep: bool = False,
) -> Statement:
    chains = key_fields(place)
    printed = unparse(body)
    if chains is None or not is_dict(printed):
        return body
    step = ItemStep(parts[0] if len(parts) == 1 else parts)
    filled = keyed_body(
        place.path.child(step), printed, chains, parts, fold=fold, keep=keep
    )
    return parse_at(item_place(place, step), filled, scope)
