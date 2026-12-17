"""Which field paths a written file holds otherwise than the edits ask."""

from collections.abc import Mapping, Sequence

from pydantic import BaseModel

from pyvelo.config.flatten import FieldPath, starts_with
from pyvelo.config.model_path import PathStep, is_order, item_keys, model_steps
from pyvelo.config.ownership import Granular, KeyedMap
from pyvelo.core.json import (
    ABSENT,
    Absent,
    Json,
    Value,
    copy_json,
    is_dict,
    is_list,
    same_json,
)

type Leaves = Mapping[FieldPath, Json]


def intended(
    model: type[BaseModel],
    as_written: dict[str, Json],
    edits: Mapping[FieldPath, Value],
) -> dict[str, Json]:
    """*as_written* with each subtree edit made; order edits are left to `misplaced`."""
    document = copy_json(as_written)
    for path, value in edits.items():
        steps = model_steps(model, path)
        if not is_order(steps, value):
            _set(document, steps, value)
    return document


def misplaced(
    model: type[BaseModel],
    before: Leaves,
    expected: Leaves,
    after: Leaves,
    edits: Mapping[FieldPath, Value],
) -> tuple[FieldPath, ...]:
    """The paths whose leaves in *after* differ from what *edits* ask.

    A leaf under an edited path must equal *expected*'s, an order leaf its order
    edit, and any other leaf *before*'s; the order of a list whose items are
    edited but whose order is not is left unchecked.
    """
    steps = {path: model_steps(model, path) for path in edits}
    orders = {p for p in edits if is_order(steps[p], edits[p])}
    subtrees = [p for p in edits if p not in orders]
    reordered = {p[:-1] for p in subtrees if steps[p][-1].role == "item"}
    wrong: list[FieldPath] = []
    for path in sorted(before.keys() | expected.keys() | after.keys() | orders):
        want: Value
        if path in orders:
            want = edits[path]
        elif any(starts_with(path, p) for p in subtrees):
            want = expected.get(path, ABSENT)
        elif path in reordered:
            continue
        else:
            want = before.get(path, ABSENT)
        if not same_json(want, after.get(path, ABSENT)):
            wrong.append(path)
    return tuple(wrong)


def _set(document: dict[str, Json], steps: Sequence[PathStep], value: Value) -> None:
    node: Json = document
    for step in steps[:-1]:
        if not is_dict(node):
            return
        empty: Json = {} if isinstance(step.shape, Granular | KeyedMap) else []
        node = node.setdefault(step.segment, empty)
    last = steps[-1]
    if is_dict(node):
        if isinstance(value, Absent):
            node.pop(last.segment, None)
        else:
            node[last.segment] = value
    elif is_list(node):
        names = item_keys(node, steps[-2].shape)
        if last.segment in names:
            del node[names.index(last.segment)]
        if not isinstance(value, Absent):
            node.append(last.segment if last.role == "member" else value)


def node_at(document: Value, steps: Sequence[PathStep]) -> Value:
    """The node at *steps* in *document*: true for a set member there, or ABSENT."""
    node = document
    for at, step in enumerate(steps):
        if is_dict(node) and step.role in {"field", "entry"}:
            node = node.get(step.segment, ABSENT)
        elif is_list(node) and step.role in {"member", "item"}:
            names = item_keys(node, steps[at - 1].shape)
            if step.segment not in names:
                return ABSENT
            node = True if step.role == "member" else node[names.index(step.segment)]
        else:
            return ABSENT
    return node
