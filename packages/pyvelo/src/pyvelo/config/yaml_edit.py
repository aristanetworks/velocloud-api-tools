"""Setting, inserting and deleting the nodes at field paths in a loaded document."""

from collections.abc import Mapping, Sequence

from pydantic import BaseModel

from pyvelo.config.flatten import FieldPath, render_path
from pyvelo.config.model_path import PathRefused, PathStep, is_order, model_steps
from pyvelo.config.ownership import Granular, KeyedMap, Ordered, Set
from pyvelo.config.yaml_comments import Container, Key, Owner, line_span
from pyvelo.config.yaml_nodes import (
    Emptied,
    finish,
    insert_item,
    put_entry,
    remove_entry,
    reorder,
    replace_item,
)
from pyvelo.core.json import Absent, Json, Value, is_dict, is_list


def apply_edits(
    root: dict[str, object],
    model: type[BaseModel],
    edits: Mapping[FieldPath, Value],
) -> None:
    """Set each path in *edits* to its value in *root*, or delete it where absent."""
    steps = {path: model_steps(model, path) for path in edits}
    for path in edits:
        _refuse_nested(path, edits, steps)
    ordered = sorted(edits, key=lambda p: is_order(steps[p], edits[p]))
    records = [_apply(root, p, steps[p], edits[p]) for p in ordered]
    finish([record for record in records if record is not None])


def _refuse_nested(
    path: FieldPath,
    edits: Mapping[FieldPath, Value],
    steps: Mapping[FieldPath, tuple[PathStep, ...]],
) -> None:
    for size in range(1, len(path)):
        outer = path[:size]
        if outer not in edits:
            continue
        if not (size == len(path) - 1 and is_order(steps[outer], edits[outer])):
            raise PathRefused(path, f"it lies under {render_path(outer)}, also edited")


def _apply(
    root: dict[str, object], path: FieldPath, steps: Sequence[PathStep], value: Value
) -> Emptied | None:
    owner: Owner = None
    container: Container = root
    for step in steps[:-1]:
        child = _child(container, step, path)
        if child is None:
            if isinstance(value, Absent):
                return None
            empty: Json = {} if isinstance(step.shape, Granular | KeyedMap) else []
            mapping = _mapping(container, step.segment, path)
            flow = isinstance(step.shape, Set)
            child = put_entry(mapping, step.segment, empty, flow=flow)
        if not isinstance(child, dict | list):
            raise PathRefused(path, f"the file holds a scalar at {step.segment!r}")
        owner, container = (container, step.segment), child
    if not isinstance(value, Absent):
        _set(container, path, steps, value)
        return None
    index = _find(container, steps, path)
    if index is None:
        return None
    return remove_entry(container, index, owner)


def edited_spans(
    root: dict[str, object], model: type[BaseModel], edits: Mapping[FieldPath, Value]
) -> list[range]:
    """The lines of *root*'s text that hold the nodes *edits* replace or delete."""
    spans: list[range] = []
    for path, value in edits.items():
        steps = model_steps(model, path)
        if is_order(steps, value):
            continue
        container: Container = root
        for step in steps[:-1]:
            child = _child(container, step, path)
            if not isinstance(child, dict | list):
                break
            container = child
        else:
            index = _find(container, steps, path)
            if index is not None:
                spans.append(line_span(container, index))
    return spans


def _set(
    container: Container, path: FieldPath, steps: Sequence[PathStep], value: Json
) -> None:
    last = steps[-1]
    if last.role == "member":
        _add_member(container, last.segment, value, path)
    elif last.role == "item":
        _put_item(container, steps, value, path)
    elif isinstance(last.shape, Ordered):
        owner = (container, last.segment)
        _reorder(_child(container, last, path), owner, last.shape.key, value, path)
    else:
        put_entry(_mapping(container, last.segment, path), last.segment, value)


def _mapping(container: Container, segment: str, path: FieldPath) -> dict[str, object]:
    if not isinstance(container, dict):
        raise PathRefused(path, f"the file holds a list where {segment!r} is")
    return container


def _child(container: Container, step: PathStep, path: FieldPath) -> object:
    return _mapping(container, step.segment, path).get(step.segment)


def _find(
    container: Container, steps: Sequence[PathStep], path: FieldPath
) -> Key | None:
    last = steps[-1]
    if last.role in {"field", "entry"}:
        found = last.segment in _mapping(container, last.segment, path)
        return last.segment if found else None
    keys = _list_keys(_list(container, path), steps)
    return keys.index(last.segment) if last.segment in keys else None


def _list(container: Container, path: FieldPath) -> list[object]:
    if not isinstance(container, list):
        raise PathRefused(path, "the file holds a mapping where a list is")
    return container


def _list_keys(container: list[object], steps: Sequence[PathStep]) -> list[str]:
    if steps[-1].role == "member":
        return [str(member) for member in container]
    shape = steps[-2].shape
    return _item_keys(container, shape.key if isinstance(shape, Ordered) else "")


def _item_keys(container: list[object], key: str) -> list[str]:
    return [str(i.get(key)) if isinstance(i, dict) else "" for i in container]


def _add_member(
    container: Container, member: str, value: Json, path: FieldPath
) -> None:
    if value is not True:
        raise PathRefused(path, "a set member is written true or absent")
    items = _list(container, path)
    members = [str(m) for m in items]
    if member not in members:
        insert_item(items, sum(m < member for m in members), member)


def _put_item(
    container: Container, steps: Sequence[PathStep], value: Json, path: FieldPath
) -> None:
    items = _list(container, path)
    keys = _list_keys(items, steps)
    if not is_dict(value):
        raise PathRefused(path, "an ordered-list item is written as a mapping")
    segment = steps[-1].segment
    if segment in keys:
        replace_item(items, keys.index(segment), value)
    else:
        insert_item(items, len(items), value)


def _reorder(
    container: object,
    owner: Owner,
    key: str,
    order: Json,
    path: FieldPath,
) -> None:
    if not isinstance(container, list):
        raise PathRefused(path, "the file holds no list here to order")
    keys = _item_keys(container, key)
    if not is_list(order) or sorted(map(str, order)) != sorted(keys):
        raise PathRefused(path, f"the order must name each item once: {keys}")
    moved = [keys.index(str(k)) for k in order]
    if moved != list(range(len(keys))):
        reorder(container, owner, moved)
