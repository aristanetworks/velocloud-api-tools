from typing import Final

from pyvelo.engine.annotations import Secret
from pyvelo.engine.json import Json, Value, copy_json, is_dict, is_list
from pyvelo.engine.paths import AtStep, EntryStep, Path
from pyvelo.engine.places import (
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
from pyvelo.engine.schema import Field, List, Map, Node, Object, Tuple, Union

MASK: Final = "***"


def is_secret(field: Field | None) -> bool:
    return field is not None and field.annotation(Secret) is not None


def is_mask(value: Value) -> bool:
    return isinstance(value, str) and value == MASK


def _walk(place: Place, value: Json) -> Json:
    if is_secret(place.field) and value is not None:
        return MASK
    chosen = variant(place, value)
    if is_list(value) and _objects(place.node) and not _fits_list(chosen):
        return [
            _walk(Place(place.path.child(AtStep(index)), place.node, None), item)
            for index, item in enumerate(value)
        ]
    return copy_json(value) if chosen is None else _below(chosen, value)


def _fits_list(chosen: Place | None) -> bool:
    return chosen is not None and not isinstance(chosen.node, Object)


def _objects(node: Node) -> tuple[Object, ...]:
    if isinstance(node, Object):
        return (node,)
    if isinstance(node, Union):
        return tuple(v for v in node.variants if isinstance(v, Object))
    return ()


def _both_ways(path: Path, node: Node, value: Json) -> Json:
    if is_list(value):
        return [
            _both_ways(path.child(AtStep(index)), node, item)
            for index, item in enumerate(value)
        ]
    if not is_dict(value):
        return _walk(Place(path, node, None), value)
    entries = {
        key: _walk(Place(path.child(EntryStep(key)), node, None), item)
        for key, item in value.items()
    }
    return _walk(Place(path, node, None), entries)


def _entry(chosen: Place, node: Map, key: str, item: Json) -> Json:
    out = _walk(entry_place(chosen, key), item)
    if is_dict(item) or item is None:
        return out
    for obj in _objects(node.value):
        field = obj.by_key(key)
        if field is not None:
            out = _walk(field_place(Place(chosen.path, obj, None), field), out)
    return out


def _list(chosen: Place, value: list[Json]) -> Json:
    return [
        _walk(item_place(chosen, AtStep(index)), item)
        for index, item in enumerate(value)
    ]


def _map(chosen: Place, node: Map, value: Json) -> Json:
    if is_dict(value):
        return {key: _entry(chosen, node, key, item) for key, item in value.items()}
    if is_list(value):
        return [
            _both_ways(chosen.path.child(AtStep(index)), node.value, item)
            for index, item in enumerate(value)
        ]
    return copy_json(value)


def _below(chosen: Place, value: Json) -> Json:
    node = chosen.node
    if isinstance(node, Object) and is_dict(value):
        return {
            key: _walk(child, value[key])
            for key, child in object_children(chosen, value)
        }
    if isinstance(node, List):
        if is_list(value):
            return _list(chosen, value)
        return _both_ways(chosen.path, node.item, value)
    if isinstance(node, Tuple) and is_list(value):
        return [
            _walk(tuple_place(chosen, index), item)
            if index < len(node.items)
            else copy_json(item)
            for index, item in enumerate(value)
        ]
    if isinstance(node, Map):
        return _map(chosen, node, value)
    return copy_json(value)


def masked(root: Object, value: Json, scope: Scope) -> Json:
    del scope
    return _walk(root_place(root), value)
