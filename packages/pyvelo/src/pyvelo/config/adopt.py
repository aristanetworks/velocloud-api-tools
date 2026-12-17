"""Adopt: write the VCO's values at the fields a selection names into the files.

Adopt sends nothing to the VCO and writes no state: the next apply reads the files
equal to the VCO at those fields, and records it.
"""

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Final

from pydantic import BaseModel, ValidationError

from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.config.compare import FieldChange, same_value
from pyvelo.config.drift_report import OUTSIDE
from pyvelo.config.flatten import FieldPath, starts_with
from pyvelo.config.load import Documents
from pyvelo.config.model import RESOURCES
from pyvelo.config.model.common import NAME
from pyvelo.config.model_path import PathStep, is_order, model_steps
from pyvelo.config.ownership import Ordered
from pyvelo.config.plan_run import Planned, plan_unwritten, unix_ms
from pyvelo.config.run_report import RunReport
from pyvelo.config.selection import Selection, SelectionRefused, chosen
from pyvelo.config.yaml_check import intended
from pyvelo.config.yaml_write import write_yaml
from pyvelo.core.json import ABSENT, Absent, Json, Value, is_dict, is_list

_RENAMED: Final = "renamed in the VCO; adopting a rename is not supported yet"


@dataclass(frozen=True)
class Adopted:
    """The files adopt rewrote, each with the field paths it wrote."""

    files: Mapping[PurePosixPath, tuple[FieldPath, ...]]


async def adopt(  # noqa: PLR0913 (the run's inputs, the files' folder, a test knob)
    documents: Documents,
    client: VcoClientProtocol,
    root: Path,
    selection: Selection,
    *,
    directory: Path,
    version: Callable[[], str] = unix_ms,
) -> Adopted | RunReport:
    """Write the VCO's values at what *selection* names into the files in *directory*.

    The selection is checked against a plan of *documents* (loaded from
    *directory*) and the state under *root* that writes nothing; a selection it
    refuses raises `SelectionRefused`, and a run refused before planning is
    returned. A file the writer cannot edit safely raises `WriteRefused`.
    """
    planned = await plan_unwritten(documents, client, root, version=version)
    if planned.plan is None:
        return planned
    guarded = planned.held if isinstance(planned, Planned) else planned.guarded
    picked = chosen(
        selection, verb="adopt", plan=planned.plan, guarded=guarded, documents=documents
    )
    if renamed := [key for key, paths in picked.fields.items() if NAME in paths]:
        raise SelectionRefused(tuple(f"{key.label}: {_RENAMED}" for key in renamed))
    changes = {c.key: c.changes for c in planned.plan.resources}
    written: dict[PurePosixPath, tuple[FieldPath, ...]] = {}
    for key, resource in documents.resources():
        paths = picked.fields.get(key)
        if paths is None:
            continue
        observed = {
            c.path: c.observed for c in _outside(changes[key]) if c.path in paths
        }
        model = RESOURCES[key.kind]
        stated: object = resource.model_dump(mode="json", exclude_unset=True)
        edits = adopted_edits(model, stated if is_dict(stated) else {}, observed)
        if edits:
            file = documents.files[key]
            write_yaml(directory / file, model, edits)
            written[file] = tuple(edits)
    return Adopted(written)


def _outside(changes: Sequence[FieldChange]) -> list[FieldChange]:
    return [c for c in changes if c.outcome in OUTSIDE]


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
    orders = {p: v for p, v in observed.items() if is_order(steps[p], v)}
    subtrees = [p for p in observed if p not in orders]
    outermost = sorted(
        p for p in subtrees if not any(q != p and starts_with(p, q) for q in subtrees)
    )
    full = intended(model, stated, {p: observed[p] for p in outermost})
    for path, order in orders.items():
        _sort(_at(full, steps[path]), steps[path], order)
    minimal = _minimal(model, full)
    edits: dict[FieldPath, Value] = {}
    for path in outermost:
        if any(starts_with(path, edited) for edited in edits):
            continue
        at = _anchor(stated, steps[path], observed[path])
        value = _kept(_at(full, at), _at(minimal, at), _at(stated, at))
        if not same_value(value, _at(stated, at)):
            edits[path[: len(at)]] = value
    for path in orders:
        if any(starts_with(path, edited) for edited in edits):
            continue
        keys = _keys(_at(full, steps[path]), steps[path][-1])
        if keys and keys != _keys(_at(stated, steps[path]), steps[path][-1]):
            edits[path] = list[Json](keys)
    return edits


def _anchor(
    stated: dict[str, Json], steps: Sequence[PathStep], value: Value
) -> Sequence[PathStep]:
    """*steps* up to the outermost mapping the files lack, when *value* fills it."""
    if isinstance(value, Absent):
        return steps
    for size in range(1, len(steps)):
        step = steps[size - 1]
        whole = step.role in {"field", "entry"} and not isinstance(step.shape, Ordered)
        if whole and isinstance(_at(stated, steps[:size]), Absent):
            return steps[:size]
    return steps


def _minimal(model: type[BaseModel], document: dict[str, Json]) -> dict[str, Json]:
    """*document* without what the model gives by default, if it is valid."""
    try:
        dumped: object = model.model_validate(document).model_dump(
            mode="json", exclude_defaults=True
        )
    except ValidationError:
        # The writer refuses these edits, naming the problems.
        return document
    return dumped if is_dict(dumped) else document


def _kept(full: Value, minimal: Value, stated: Value) -> Value:
    """*minimal*, with the parts *stated* states taken from *full*."""
    if isinstance(full, Absent):
        return ABSENT
    if isinstance(stated, Absent):
        return minimal
    if is_dict(full) and is_dict(stated):
        base = minimal if is_dict(minimal) else {}
        kept: dict[str, Json] = {}
        for name, value in full.items():
            part = _kept(value, base.get(name, ABSENT), stated.get(name, ABSENT))
            if not isinstance(part, Absent):
                kept[name] = part
        return kept
    if is_list(full) and is_list(stated) and is_list(minimal):
        parts = (
            _kept(item, minimal[at], stated[at] if at < len(stated) else ABSENT)
            for at, item in enumerate(full)
        )
        return [part for part in parts if not isinstance(part, Absent)]
    return full


def _at(document: Value, steps: Sequence[PathStep]) -> Value:
    """The node at *steps* in *document*, or ABSENT."""
    node = document
    for at, step in enumerate(steps):
        if step.role == "member":
            return True if is_list(node) and step.segment in map(str, node) else ABSENT
        if step.role == "item":
            node = next(
                (
                    i
                    for i in _items(node, steps[at - 1])
                    if _key(i, steps[at - 1]) == step.segment
                ),
                ABSENT,
            )
        else:
            node = node.get(step.segment, ABSENT) if is_dict(node) else ABSENT
    return node


def _items(node: Value, owner: PathStep) -> list[Json]:
    return node if is_list(node) and isinstance(owner.shape, Ordered) else []


def _key(item: Json, owner: PathStep) -> str:
    """The key of the ordered-list *item*, or empty when it has none."""
    shape = owner.shape
    if not (is_dict(item) and isinstance(shape, Ordered)):
        return ""
    return str(item.get(shape.key))


def _keys(node: Value, owner: PathStep) -> list[str]:
    return [_key(item, owner) for item in _items(node, owner)]


def _sort(items: Value, steps: Sequence[PathStep], order: Value) -> None:
    """Put the ordered list *items* in *order*, any others after them."""
    if not (is_list(items) and is_list(order)):
        return
    wanted = [str(k) for k in order]
    rank = {key: at for at, key in enumerate(wanted)}
    items.sort(key=lambda i: rank.get(_key(i, steps[-1]), len(wanted)))
