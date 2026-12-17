"""Adopt: write the VCO's values at the fields a selection names into the files.

Adopt sends nothing to the VCO and writes no state: the next apply reads the files
equal to the VCO at those fields, and records it.
"""

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from types import MappingProxyType
from typing import Final, NamedTuple

from pydantic import BaseModel, ValidationError

from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.config.compare import same_value
from pyvelo.config.drift_report import OUTSIDE
from pyvelo.config.flatten import FieldPath, flatten, starts_with
from pyvelo.config.load import Documents
from pyvelo.config.model import RESOURCES
from pyvelo.config.model.common import NAME
from pyvelo.config.model_path import (
    PathRefused,
    PathStep,
    is_order,
    item_key,
    item_keys,
    model_steps,
)
from pyvelo.config.ownership import Atomic, Ordered, Shape
from pyvelo.config.plan_run import selected, unix_ms
from pyvelo.config.run_report import RunReport
from pyvelo.config.selection import Selection, SelectionRefused
from pyvelo.config.yaml_check import intended, node_at
from pyvelo.config.yaml_write import (
    WriteRefused,
    checked_text,
    read_document,
    replace_text,
)
from pyvelo.core.json import ABSENT, Absent, Json, Value, is_dict, is_list

_RENAMED: Final = "renamed in the VCO; adopting a rename is not supported yet"
_UNLIKE: Final = "the edits would not give the files the VCO's values here"


@dataclass(frozen=True)
class Adopted:
    """The files adopt rewrote, each with the field paths it wrote."""

    files: MappingProxyType[PurePosixPath, tuple[FieldPath, ...]]


class _Checked(NamedTuple):
    file: PurePosixPath
    text: str
    paths: tuple[FieldPath, ...]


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
    returned. Every file is checked before any is replaced: a file the writer
    cannot edit safely raises `WriteRefused` and leaves all of them as they were.
    """
    found = await selected(
        documents, client, root, selection, verb="adopt", version=version
    )
    if isinstance(found, RunReport):
        return found
    plan, picked = found
    if renamed := [key for key, paths in picked.fields.items() if NAME in paths]:
        raise SelectionRefused(tuple(f"{key.label}: {_RENAMED}" for key in renamed))
    checked: list[_Checked] = []
    for comparison in plan.resources:
        paths = picked.fields.get(comparison.key)
        if paths is None:
            continue
        observed = {
            c.path: c.observed
            for c in comparison.changes
            if c.outcome in OUTSIDE and c.path in paths
        }
        file = documents.files[comparison.key]
        model = RESOURCES[comparison.key.kind]
        stated = read_document(directory / file)
        edits = adopted_edits(model, stated, observed)
        if wrong := _unlike(model, stated, edits, observed):
            raise WriteRefused(directory / file, wrong, _UNLIKE)
        if edits:
            text = checked_text(directory / file, model, edits)
            checked.append(_Checked(file, text, tuple(edits)))
    for one in checked:
        replace_text(directory / one.file, one.text)
    return Adopted(MappingProxyType({one.file: one.paths for one in checked}))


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
    full = _document(model, stated, {p: observed[p] for p in [*outermost, *orders]})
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


def _document(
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


def _unlike(
    model: type[BaseModel],
    stated: dict[str, Json],
    edits: Mapping[FieldPath, Value],
    observed: Mapping[FieldPath, Value],
) -> tuple[FieldPath, ...]:
    """The paths where the files with *edits* made would differ from *observed*."""
    try:
        leaves = flatten(model.model_validate(_document(model, stated, edits))).leaves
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
