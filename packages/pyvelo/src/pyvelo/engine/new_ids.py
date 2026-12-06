"""Tokens for the IDs a plan makes for new items, each tied to its item's key."""

from collections.abc import Iterator, Mapping

from pyvelo.engine.json import Json, is_dict, is_list
from pyvelo.engine.normalize import new_item_id_field
from pyvelo.engine.pairing import key_of
from pyvelo.engine.paths import AtStep, ItemStep, Path, render
from pyvelo.engine.places import (
    Place,
    Scope,
    entry_place,
    item_place,
    object_children,
    root_place,
    variant,
)
from pyvelo.engine.schema import List, Map, Object


def _new_item_ids(
    place: Place, value: Json, scope: Scope
) -> Iterator[tuple[Path, str]]:
    chosen = variant(place, value)
    if chosen is None:
        return
    node = chosen.node
    if isinstance(node, Object) and is_dict(value):
        field = new_item_id_field(node)
        held = None if field is None else value.get(field.wire)
        if isinstance(held, str):
            yield chosen.path, held
        for key, child in object_children(chosen, value):
            yield from _new_item_ids(child, value[key], scope)
    elif isinstance(node, List) and is_list(value):
        for index, item in enumerate(value):
            key = key_of(chosen, item, scope)
            step = AtStep(index) if key is None else ItemStep(key)
            yield from _new_item_ids(item_place(chosen, step), item, scope)
    elif isinstance(node, Map) and is_dict(value):
        for key, item in value.items():
            yield from _new_item_ids(entry_place(chosen, key), item, scope)


def new_id_tokens(
    root: Object, module: str, stored: Json, data: Json, scope: Scope
) -> dict[str, str]:
    """Each new item ID in *data* that *stored* does not hold, mapped to its token."""
    held = {made for _, made in _new_item_ids(root_place(root), stored, scope)}
    return {
        made: f"<new: {module}.{render(path, root)}>"
        for path, made in _new_item_ids(root_place(root), data, scope)
        if made not in held
    }


def tokened(value: Json, tokens: Mapping[str, str]) -> Json:
    """*value* with each made ID, wherever it is referred to, replaced by its token."""
    if not tokens:
        return value
    if isinstance(value, str):
        return tokens.get(value, value)
    if is_dict(value):
        return {key: tokened(item, tokens) for key, item in value.items()}
    if is_list(value):
        return [tokened(item, tokens) for item in value]
    return value
