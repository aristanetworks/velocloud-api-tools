"""Setting, inserting and deleting the nodes at field paths in a loaded document."""

from collections.abc import Mapping, Sequence

from pydantic import BaseModel

from pyvelo.core.json import Absent, Json, Value, is_dict, is_list
from pyvelo.manage.flatten import FieldPath, render_path
from pyvelo.manage.model.common import NAME, RENAMED_FROM
from pyvelo.manage.model_path import (
    PathRefused,
    PathStep,
    is_order,
    item_keys,
    model_steps,
)
from pyvelo.manage.ownership import Ordered, Set
from pyvelo.manage.yaml_comments import Container, Key, Owner, line_span, stored_key
from pyvelo.manage.yaml_nodes import (
    Emptied,
    finish,
    insert_item,
    node,
    put_entry,
    remove_entry,
    reorder,
    replace_item,
)


def apply_edits(
    root: dict[Key, object],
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
    root: dict[Key, object], path: FieldPath, steps: Sequence[PathStep], value: Value
) -> Emptied | None:
    owner: Owner = None
    container: Container = root
    for step in steps[:-1]:
        key, child = _entry(container, step.segment, path)
        if key is None or child is None:
            if isinstance(value, Absent):
                return None
            mapping = _mapping(container, step.segment, path)
            flow = isinstance(step.shape, Set)
            key = put_entry(
                mapping, step.written, node(step.empty, step.core, flow=flow)
            )
            child = mapping[key]
        if not isinstance(child, dict | list):
            raise PathRefused(path, f"the file holds a scalar at {step.segment!r}")
        owner, container = (container, key), child
    if not isinstance(value, Absent):
        _set(container, path, steps, value)
        return None
    index = _find(container, steps, path)
    if index is None:
        return None
    return remove_entry(container, index, owner)


def edited_spans(
    root: dict[Key, object], model: type[BaseModel], edits: Mapping[FieldPath, Value]
) -> list[range]:
    """The lines of *root*'s text that hold the nodes *edits* replace or delete."""
    spans: list[range] = []
    for path, value in edits.items():
        steps = model_steps(model, path)
        if is_order(steps, value):
            continue
        container: Container = root
        for step in steps[:-1]:
            _, child = _entry(container, step.segment, path)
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
        _add_member(container, last, value, path)
    elif last.role == "item":
        _put_item(container, steps, value, path)
    elif isinstance(last.shape, Ordered):
        _reorder(container, last.segment, last.shape, value, path)
    else:
        mapping = _mapping(container, last.segment, path)
        after = NAME[-1] if path == RENAMED_FROM else None
        put_entry(mapping, last.written, node(value, last.core), after=after)


def _mapping(container: Container, segment: str, path: FieldPath) -> dict[Key, object]:
    if not isinstance(container, dict):
        raise PathRefused(path, f"the file holds a list where {segment!r} is")
    return container


def _entry(
    container: Container, name: str, path: FieldPath
) -> tuple[Key | None, object]:
    """The key and value of the entry read as *name*; None for both without one."""
    mapping = _mapping(container, name, path)
    key = stored_key(mapping, name)
    return key, None if key is None else mapping[key]


def _find(
    container: Container, steps: Sequence[PathStep], path: FieldPath
) -> Key | None:
    last = steps[-1]
    if last.role in {"field", "entry"}:
        return _entry(container, last.segment, path)[0]
    keys = item_keys(_list(container, path), steps[-2].shape)
    return keys.index(last.segment) if last.segment in keys else None


def _list(container: Container, path: FieldPath) -> list[object]:
    if not isinstance(container, list):
        raise PathRefused(path, "the file holds a mapping where a list is")
    return container


def _add_member(
    container: Container, member: PathStep, value: Json, path: FieldPath
) -> None:
    if value is not True:
        raise PathRefused(path, "a set member is written true or absent")
    items = _list(container, path)
    members = [str(m) for m in items]
    if member.segment not in members:
        at = sum(member.is_after(m) for m in members)
        insert_item(items, at, member.written)


def _put_item(
    container: Container, steps: Sequence[PathStep], value: Json, path: FieldPath
) -> None:
    items = _list(container, path)
    keys = item_keys(items, steps[-2].shape)
    if not is_dict(value):
        raise PathRefused(path, "an ordered-list item is written as a mapping")
    last = steps[-1]
    new = node(value, last.core)
    if last.segment in keys:
        replace_item(items, keys.index(last.segment), new)
    else:
        insert_item(items, len(items), new)


def _reorder(
    container: Container,
    name: str,
    shape: Ordered,
    order: Json,
    path: FieldPath,
) -> None:
    key, items = _entry(container, name, path)
    if key is None or not isinstance(items, list):
        raise PathRefused(path, "the file holds no list here to order")
    keys = item_keys(items, shape)
    if not is_list(order) or sorted(map(str, order)) != sorted(keys):
        raise PathRefused(path, f"the order must name each item once: {keys}")
    moved = [keys.index(str(k)) for k in order]
    if moved != list(range(len(keys))):
        reorder(items, (container, key), moved)
