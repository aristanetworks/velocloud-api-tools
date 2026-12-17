"""The edits that give a file the VCO's values at the field paths adopted."""

from collections.abc import Mapping, Sequence

from pydantic import BaseModel, ValidationError

from pyvelo.config.compare import same_value
from pyvelo.config.flatten import FieldPath, flatten, starts_with
from pyvelo.config.model_path import (
    PathRefused,
    PathStep,
    is_order,
    item_key,
    item_keys,
    model_steps,
)
from pyvelo.config.ownership import Atomic, Ordered, Shape
from pyvelo.config.renames import Moved, renamed_value
from pyvelo.config.yaml_check import intended, node_at
from pyvelo.core.json import ABSENT, Absent, Json, Value, is_dict, is_list


def adopted_edits(
    model: type[BaseModel],
    stated: dict[str, Json],
    observed: Mapping[FieldPath, Value],
) -> dict[FieldPath, Value]:
    """The edits that give the files *observed* where they now state *stated*.

    A value the model gives where the files leave a field out is written only
    where the files state that field. A field new to the files is written whole at
    its outermost missing mapping, and each ordered list keeps the VCO's order.
    """
    steps = {path: model_steps(model, path) for path in observed}
    orders = [p for p in observed if is_order(steps[p], observed[p])]
    subtrees = [p for p in observed if p not in orders]
    outermost = sorted(
        p for p in subtrees if not any(q != p and starts_with(p, q) for q in subtrees)
    )
    full = edited_document(
        model, stated, {p: observed[p] for p in [*outermost, *orders]}
    )
    minimal = _minimal(model, full)
    edits: dict[FieldPath, Value] = {}
    for path in outermost:
        if any(starts_with(path, edited) for edited in edits):
            continue
        at = _anchor(stated, steps[path], observed[path])
        nodes = (node_at(full, at), node_at(minimal, at), node_at(stated, at))
        value = _kept(model, path[: len(at)], *nodes)
        if not same_value(value, node_at(stated, at)):
            edits[path[: len(at)]] = value
    for path in orders:
        if any(starts_with(path, edited) for edited in edits):
            continue
        owner = steps[path][-1].shape
        keys = _keys(node_at(full, steps[path]), owner)
        if keys and keys != _keys(node_at(stated, steps[path]), owner):
            edits[path] = list[Json](keys)
    return edits


def edited_document(
    model: type[BaseModel], stated: dict[str, Json], edits: Mapping[FieldPath, Value]
) -> dict[str, Json]:
    """*stated* with *edits* made, each ordered list in its edit's order."""
    steps = {path: model_steps(model, path) for path in edits}
    orders = {p: v for p, v in edits.items() if is_order(steps[p], v)}
    document = intended(model, stated, edits)
    for path, order in orders.items():
        items, owner = node_at(document, steps[path]), steps[path][-1].shape
        if is_list(items) and is_list(order):
            rank = {str(key): at for at, key in enumerate(order)}
            items.sort(key=lambda item: rank.get(item_key(item, owner), len(rank)))
    return document


def with_references_renamed(
    model: type[BaseModel],
    stated: dict[str, Json],
    edits: Mapping[FieldPath, Value],
    moved: Moved,
) -> dict[FieldPath, Value]:
    """*edits* with every reference to a moved resource renamed, inside them or not."""
    if not moved:
        return dict(edits)
    document = edited_document(model, stated, edits)
    try:
        value = model.model_validate(document)
    except ValidationError:
        # The writer refuses these edits, naming the problems.
        return dict(edits)
    before = flatten(value).leaves
    after = flatten(renamed_value(value, moved)).leaves
    changed = {
        p: v for p, v in after.items() if not same_value(before.get(p, ABSENT), v)
    }
    references = adopted_edits(model, document, changed)
    final = edited_document(model, document, references)
    merged = dict(edits)
    for path in references:
        holder = next((q for q in edits if _holds(model, q, edits[q], path)), path)
        merged[holder] = node_at(final, model_steps(model, holder))
    return merged


def _holds(
    model: type[BaseModel], edited: FieldPath, value: Value, path: FieldPath
) -> bool:
    """Whether the subtree edit at *edited* holds *path*; an order edit holds none."""
    return starts_with(path, edited) and not is_order(model_steps(model, edited), value)


def unlike(
    model: type[BaseModel],
    stated: dict[str, Json],
    edits: Mapping[FieldPath, Value],
    observed: Mapping[FieldPath, Value],
) -> tuple[FieldPath, ...]:
    """The paths where the files with *edits* made would differ from *observed*."""
    try:
        leaves = flatten(
            model.model_validate(edited_document(model, stated, edits))
        ).leaves
    except ValidationError:
        # The writer refuses these edits, naming the problems.
        return ()
    return tuple(
        path
        for path, value in observed.items()
        if not _alike(leaves.get(path, ABSENT), value, model_steps(model, path))
    )


def _alike(found: Value, value: Value, steps: Sequence[PathStep]) -> bool:
    """Whether *found* is *value*; an order only over the items both name."""
    if not (is_list(found) and is_list(value) and is_order(steps, value)):
        return same_value(found, value)
    names, wanted = [str(k) for k in found], [str(k) for k in value]
    return [n for n in names if n in wanted] == [w for w in wanted if w in names]


def _anchor(
    stated: dict[str, Json], steps: Sequence[PathStep], value: Value
) -> Sequence[PathStep]:
    """*steps* up to the outermost mapping the files lack, when *value* fills it."""
    if isinstance(value, Absent):
        return steps
    for size in range(1, len(steps)):
        step = steps[size - 1]
        whole = step.role in {"field", "entry"} and not isinstance(step.shape, Ordered)
        if whole and isinstance(node_at(stated, steps[:size]), Absent):
            return steps[:size]
    return steps


def _minimal(model: type[BaseModel], document: dict[str, Json]) -> dict[str, Json]:
    """*document* without what the model gives by default, if it is valid."""
    try:
        valid = model.model_validate(document)
    except ValidationError:
        # The writer refuses these edits, naming the problems.
        return document
    return valid.model_dump(mode="json", exclude_defaults=True)


def _kept(
    model: type[BaseModel], path: FieldPath, full: Value, minimal: Value, stated: Value
) -> Value:
    """*minimal*, with the parts *stated* states taken from *full*."""
    if isinstance(full, Absent):
        return ABSENT
    if isinstance(stated, Absent):
        return minimal
    if is_dict(full) and is_dict(stated):
        base = minimal if is_dict(minimal) else {}
        kept: dict[str, Json] = {}
        for name, value in full.items():
            nodes = (value, base.get(name, ABSENT), stated.get(name, ABSENT))
            part = _kept(model, (*path, name), *nodes)
            if not isinstance(part, Absent):
                kept[name] = part
        return kept
    if is_list(full) and is_list(stated) and is_list(minimal):
        owner = _shape(model, path)
        by_key = dict(zip(item_keys(stated, owner), stated, strict=True))
        parts: list[Json] = []
        for at, item in enumerate(full):
            key = item_key(item, owner)
            if isinstance(owner, Ordered):
                found: Value = by_key.get(key, ABSENT)
            else:
                found = stated[at] if at < len(stated) else ABSENT
            part = _kept(model, (*path, key), item, minimal[at], found)
            if not isinstance(part, Absent):
                parts.append(part)
        return parts
    return full


def _shape(model: type[BaseModel], path: FieldPath) -> Shape:
    """The shape the model gives *path*; atomic under a value written whole."""
    try:
        return model_steps(model, path)[-1].shape
    except PathRefused:
        return Atomic()


def _keys(node: Value, owner: Shape) -> list[str]:
    return (
        item_keys(node, owner) if is_list(node) and isinstance(owner, Ordered) else []
    )
