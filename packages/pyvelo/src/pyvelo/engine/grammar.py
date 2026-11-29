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
from pyvelo.engine.pairing import (
    parsed_key,
    position_of,
)
from pyvelo.engine.paths import (
    AtStep,
    FieldStep,
    ItemStep,
    Path,
    Step,
)
from pyvelo.engine.places import (
    Place,
)
from pyvelo.engine.records import DocumentError
from pyvelo.engine.schema import (
    Field,
    List,
    Node,
    Object,
    Union,
)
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


NEW = "+"


type _Kind = Literal["plain", "add", "delete"]


type _Edge = Literal["first", "last", "before", "after"]


@dataclass(frozen=True, slots=True)
class Op:
    kind: _Kind
    body: dict[str, Json]
    position: Json | Absent


@dataclass(frozen=True, slots=True)
class To:
    edge: _Edge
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


def _side(where: Path, position: dict[str, Json]) -> tuple[_Edge, str | None]:
    side, anchor = next(iter(position.items()))
    match side:
        case "before" | "after" if len(position) == 1:
            return side, _anchor_text(where, anchor)
        case _:
            raise DocumentError(where, "directive")


def wanted(where: Path, position: Json) -> tuple[_Edge, str | None]:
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
