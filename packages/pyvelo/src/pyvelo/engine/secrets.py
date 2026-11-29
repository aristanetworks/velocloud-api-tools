from typing import Final

from pyvelo.engine.annotations import Secret
from pyvelo.engine.json import Json, Value, copy_json, is_dict, is_list
from pyvelo.engine.paths import AtStep
from pyvelo.engine.places import (
    Place,
    Scope,
    entry_place,
    item_place,
    object_children,
    root_place,
    tuple_place,
    variant,
)
from pyvelo.engine.schema import Field, List, Map, Object, Tuple

MASK: Final = "***"


def is_secret(field: Field | None) -> bool:
    return field is not None and field.annotation(Secret) is not None


def is_mask(value: Value) -> bool:
    return isinstance(value, str) and value == MASK


def _walk(place: Place, value: Json) -> Json:
    if is_secret(place.field) and value is not None:
        return MASK
    chosen = variant(place, value)
    return copy_json(value) if chosen is None else _below(chosen, value)


def _below(chosen: Place, value: Json) -> Json:
    node = chosen.node
    if isinstance(node, Object) and is_dict(value):
        return {
            key: _walk(child, value[key])
            for key, child in object_children(chosen, value)
        }
    if isinstance(node, List) and is_list(value):
        return [
            _walk(item_place(chosen, AtStep(index)), item)
            for index, item in enumerate(value)
        ]
    if isinstance(node, Tuple) and is_list(value):
        return [
            _walk(tuple_place(chosen, index), item)
            if index < len(node.items)
            else copy_json(item)
            for index, item in enumerate(value)
        ]
    if isinstance(node, Map) and is_dict(value):
        return {
            key: _walk(entry_place(chosen, key), item) for key, item in value.items()
        }
    return copy_json(value)


def masked(root: Object, value: Json, scope: Scope) -> Json:
    del scope
    return _walk(root_place(root), value)
