import ipaddress
import json
import math
import re
import uuid
from collections.abc import Hashable, Sequence
from enum import Enum
from functools import cache
from typing import Literal, cast, get_args, get_origin

from pyvelo.core import DottedQuad
from pyvelo.engine.annotations import Equivalent
from pyvelo.engine.json import ABSENT, Absent, Json, Value, is_dict, is_list, same_json
from pyvelo.engine.schema import (
    Field,
    Keyed,
    List,
    Map,
    Node,
    Object,
    Opaque,
    Scalar,
    Tuple,
    Union,
)

type Where = tuple[str | int, ...]


def fixed_values(tp: object) -> list[Json] | None:
    if tp is bool:
        return [False, True]
    if get_origin(tp) is Literal:
        return list(cast("tuple[Json, ...]", get_args(tp)))
    if isinstance(tp, type) and issubclass(tp, Enum):
        return [cast("Json", member.value) for member in tp]
    return None


def finite_values(node: Scalar) -> list[Json] | None:
    pool: list[Json] = []
    for tp in node.types:
        found = fixed_values(tp)
        if found is None:
            return None
        pool.extend(found)
    return pool


def _child(value: Json, step: str | int) -> Value:
    if is_dict(value) and isinstance(step, str):
        return value.get(step, ABSENT)
    if is_list(value) and isinstance(step, int) and 0 <= step < len(value):
        return value[step]
    return ABSENT


def find_at(value: Json, where: Where) -> Value:
    found = value
    for step in where:
        child = _child(found, step)
        if isinstance(child, Absent):
            return ABSENT
        found = child
    return found


def put_at(value: Json, where: Where, new: Json) -> Json:
    if not where:
        return new
    head, rest = where[0], where[1:]
    if is_list(value) and isinstance(head, int):
        return [*value[:head], put_at(value[head], rest, new), *value[head + 1 :]]
    if is_dict(value) and isinstance(head, str):
        return {**value, head: put_at(value[head], rest, new)}
    raise KeyError(where)


def variant_of(node: Union, value: Json) -> int | None:
    if node.tag is not None:
        return node.tag.read(value) if is_dict(value) else None
    return next((i for i, v in enumerate(node.variants) if conforms(v, value)), None)


def item_object(node: Node, item: Json) -> Object | None:
    if isinstance(node, Union):
        index = variant_of(node, item)
        node = node.variants[index] if index is not None else node
    return node if isinstance(node, Object) else None


def _resolve(obj: Object, dotted: str) -> tuple[Where, Scalar] | None:
    wires: list[str] = []
    node: Node = obj
    for attr in dotted.split("."):
        if not isinstance(node, Object):
            return None
        found = next((f for f in node.fields if f.attr == attr), None)
        if found is None:
            return None
        wires.append(found.wire)
        node = found.node
    return (tuple(wires), node) if isinstance(node, Scalar) else None


def key_parts(attrs: Sequence[str], obj: Object) -> list[tuple[Where, Scalar]]:
    return [found for a in attrs if (found := _resolve(obj, a)) is not None]


def attr_paths(identity: Keyed) -> tuple[tuple[str, ...], ...]:
    return tuple(tuple(p.split(".")) for p in identity.key)


def _canon(value: Value, *, fold: bool) -> Hashable:
    if isinstance(value, Absent):
        return ("absent",)
    if isinstance(value, bool):
        return ("bool", value)
    if isinstance(value, int | float):
        return ("number", float(value))
    if isinstance(value, str):
        return ("text", value.lower() if fold else value)
    return ("json", json.dumps(value, sort_keys=True))


def _identity_of(node: List, item: Json) -> tuple[Hashable, Hashable | None]:
    identity = cast("Keyed", node.identity)
    obj = item_object(node.item, item)
    if obj is None:
        return (), None
    key = tuple(
        _canon(find_at(item, wires), fold=identity.fold_case)
        for wires, _ in key_parts(identity.key, obj)
    )
    alt = key_parts([identity.alt], obj) if identity.alt else []
    found = find_at(item, alt[0][0]) if alt else ABSENT
    return key, None if isinstance(found, Absent) else _canon(found, fold=False)


def admits(node: List, siblings: Sequence[Json], item: Json) -> bool:
    key, alt = _identity_of(node, item)
    for sibling in siblings:
        other_key, other_alt = _identity_of(node, sibling)
        if other_key == key or (alt is not None and other_alt == alt):
            return False
    return True


def _is_json(value: object) -> bool:
    if value is None or isinstance(value, bool | int | str):
        return True
    if isinstance(value, float):
        return math.isfinite(value)
    if is_list(value):
        return all(map(_is_json, value))
    if is_dict(value):
        return all(map(_is_json, value.values()))
    return False


def _fits(tp: object, value: Json) -> bool:
    fixed = fixed_values(tp)
    if fixed is not None:
        return any(same_json(value, v) for v in fixed)
    if tp is int:
        return isinstance(value, int) and not isinstance(value, bool)
    if tp is float:
        return (
            isinstance(value, int | float)
            and not isinstance(value, bool)
            and math.isfinite(value)
        )
    if tp is uuid.UUID:
        return isinstance(value, str) and _is_uuid(value)
    if tp is DottedQuad:
        return isinstance(value, str) and _is_dotted_quad(value)
    return isinstance(value, str)


def _is_dotted_quad(text: str) -> bool:
    try:
        _ = ipaddress.IPv4Address(text)
    except ValueError:
        return False
    return True


def _is_uuid(text: str) -> bool:
    try:
        _ = uuid.UUID(text)
    except ValueError:
        return False
    return True


@cache
def _wires(node: Object) -> dict[str, Field]:
    return {f.wire: f for f in node.fields}


def _field_conforms(field: Field, value: Json) -> bool:
    if conforms(field.node, value):
        return True
    equivalent = field.annotation(Equivalent)
    return equivalent is not None and conforms(field.node, equivalent.canon(value))


def _conforms_object(node: Object, value: Json) -> bool:
    if not is_dict(value):
        return False
    wires = _wires(node)
    for key, item in value.items():
        if key.startswith(("extra_", "added_")):
            continue
        f = wires.get(key)
        if f is None or not ((item is None and f.nullable) or _field_conforms(f, item)):
            return False
    return all(f.wire in value for f in node.fields if f.required)


def _conforms_key(node: Scalar, key: str) -> bool:
    for tp in node.types:
        pool = fixed_values(tp)
        if pool is not None:
            if key in map(str, pool):
                return True
        elif tp is not int or re.fullmatch(r"-?\d+", key):
            return True
    return False


def _conforms_scalar(node: Scalar, value: Json) -> bool:
    if not node.types:
        return value is None
    return any(_fits(tp, value) for tp in node.types)


def _conforms_list(node: List, value: Json) -> bool:
    return is_list(value) and all(
        (item is None and node.item_nullable) or conforms(node.item, item)
        for item in value
    )


def _conforms_tuple(node: Tuple, value: Json) -> bool:
    return (
        is_list(value)
        and len(value) == len(node.items)
        and all(conforms(n, v) for n, v in zip(node.items, value, strict=True))
    )


def _conforms_map(node: Map, value: Json) -> bool:
    return is_dict(value) and all(
        _conforms_key(node.key, k)
        and ((v is None and node.value_nullable) or conforms(node.value, v))
        for k, v in value.items()
    )


def _conforms_union(node: Union, value: Json) -> bool:
    index = variant_of(node, value)
    return index is not None and conforms(node.variants[index], value)


def conforms(node: Node, value: Json) -> bool:
    found: bool
    match node:
        case Scalar():
            found = _conforms_scalar(node, value)
        case Opaque():
            found = _is_json(value)
        case Object():
            found = _conforms_object(node, value)
        case List():
            found = _conforms_list(node, value)
        case Tuple():
            found = _conforms_tuple(node, value)
        case Map():
            found = _conforms_map(node, value)
        case Union():
            found = _conforms_union(node, value)
    return found
