"""Adopt: write the VCO's values at the fields a selection names into the files.

Adopt sends nothing to the VCO and writes no state. A rename made in the VCO moves
the file to the new name with `renamed_from` and rewrites references to it.
"""

from collections.abc import Callable, Mapping, Sequence
from collections.abc import Set as AbstractSet
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from types import MappingProxyType
from typing import Final, NamedTuple

from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.core.json import ABSENT, Absent, Json, Value, dig, is_dict
from pyvelo.manage.adopt_edits import (
    adopted_edits,
    unlike,
    with_references_renamed,
)
from pyvelo.manage.compare import OUTSIDE, ResourceComparison
from pyvelo.manage.flatten import FieldPath, flatten, starts_with, tagged_member
from pyvelo.manage.load import Documents, document_files
from pyvelo.manage.model import RESOURCES, Resource, ResourceKey
from pyvelo.manage.model.common import NAME, RENAMED_FROM
from pyvelo.manage.model_path import known_steps, needy_entries, retagged
from pyvelo.manage.ownership import Tagged
from pyvelo.manage.plan import Plan
from pyvelo.manage.plan_run import selected, unix_ms
from pyvelo.manage.renames import Moved, renamed_value
from pyvelo.manage.rule_comments import unmanaged_dropped
from pyvelo.manage.run_report import RunReport
from pyvelo.manage.selection import Chosen, Selection
from pyvelo.manage.state import State
from pyvelo.manage.units import moved_units
from pyvelo.manage.validate import validate
from pyvelo.manage.yaml_write import (
    Replacement,
    WriteRefused,
    checked_text,
    read_written,
    replace_files,
    yaml_value,
)

_UNLIKE: Final = "the edits would not give the files the VCO's values here"
_UNFIT: Final = (
    "the files would not fit together: {}; adopt what else changed there with it,"
    " or edit the files"
)
_TAKEN: Final = "a file with the VCO's name exists; move it away to adopt the rename"


@dataclass(frozen=True)
class Adopted:
    """The files adopt rewrote, each with the field paths it wrote."""

    files: MappingProxyType[PurePosixPath, tuple[FieldPath, ...]]
    """Each file written, under the path it has now."""
    moved: MappingProxyType[PurePosixPath, PurePosixPath]
    """Each file moved to the name the VCO gives its resource, to its new path."""


class _Checked(NamedTuple):
    key: ResourceKey
    """The resource by its name in the VCO."""
    file: PurePosixPath
    destination: PurePosixPath
    text: str
    paths: tuple[FieldPath, ...]


async def adopt(  # noqa: PLR0913 (the run's inputs, the files' folder, a test knob)
    documents: Documents,
    client: VcoClientProtocol,
    state: State,
    selection: Selection,
    *,
    directory: Path,
    version: Callable[[], str] = unix_ms,
) -> Adopted | RunReport:
    """Write the VCO's values at what *selection* names into the files in *directory*.

    The selection is checked against a plan of *documents* (loaded from
    *directory*) on *state* that saves nothing; a selection it refuses raises
    `SelectionRefused`, and a run refused before planning is returned. Every file
    is checked and its new text written beside it before any is replaced or
    moved: `WriteRefused`, or a failure writing those texts, leaves every file as
    it was. A failure while replacing can leave the files before it replaced.
    """
    found = await selected(
        documents, client, state, selection, verb="adopt", version=version
    )
    if isinstance(found, RunReport):
        return found
    plan, picked = found.plan, found.chosen
    comparisons = {comparison.key: comparison for comparison in plan.resources}
    moved = _renames(plan, picked)
    checked: list[_Checked] = []
    taken = set(documents.files.values())
    for key, resource in documents.resources():
        paths = picked.fields.get(key, frozenset())
        if not paths and renamed_value(resource, moved) is resource:
            continue
        model, file = RESOURCES[key.kind], documents.files[key]
        written = read_written(directory / file)
        stated = written.document
        edits = (
            _field_edits(resource, stated, comparisons[key], paths, directory / file)
            if paths
            else {}
        )
        if key in moved:
            edits[RENAMED_FROM] = key.name
        edits = with_references_renamed(model, stated, edits, moved)
        if edits:
            text = checked_text(written, model, edits)
            destination = _destination(directory, file, moved.get(key), taken)
            taken.add(destination)
            new = moved.get(key, key)
            checked.append(_Checked(new, file, destination, text, tuple(edits)))
    _refuse_unfit(documents, checked, moved, directory)
    replace_files(
        [
            Replacement(directory / one.file, one.text, directory / one.destination)
            for one in checked
        ]
    )
    return Adopted(
        MappingProxyType({one.destination: one.paths for one in checked}),
        MappingProxyType(
            {
                one.file: one.destination
                for one in checked
                if one.file != one.destination
            }
        ),
    )


def _refuse_unfit(
    documents: Documents, checked: Sequence[_Checked], moved: Moved, directory: Path
) -> None:
    """Raise `WriteRefused` when the files, once *checked* is written, do not fit."""
    resources = {
        moved.get(key, key): resource for key, resource in documents.resources()
    }
    files = {moved.get(key, key): file for key, file in documents.files.items()}
    for one in checked:
        value = yaml_value(one.text, directory / one.file)
        resources[one.key] = RESOURCES[one.key.kind].model_validate(value)
    problems = validate(Documents.of(documents.target, resources, files))
    if problems:
        paths = tuple(path for one in checked for path in one.paths)
        reason = "; ".join(map(str, problems))
        raise WriteRefused(directory / checked[0].file, paths, _UNFIT.format(reason))


def _renames(plan: Plan, picked: Chosen) -> Moved:
    """Each resource whose name is selected, to its key under the VCO's name."""
    return {
        comparison.key: ResourceKey(comparison.key.kind, change.observed)
        for comparison in plan.resources
        if NAME in picked.fields.get(comparison.key, frozenset())
        for change in comparison.changes
        if change.path == NAME and isinstance(change.observed, str)
    }


def _field_edits(
    resource: Resource,
    stated: dict[str, Json],
    comparison: ResourceComparison,
    paths: frozenset[FieldPath],
    file: Path,
) -> dict[FieldPath, Value]:
    """The edits that give *file* the VCO's values at *paths*.

    A unit the VCO moved leaves the side it left whole, not leaf by leaf, with
    any map that then holds nothing.
    """
    model = type(resource)
    outside = [c for c in comparison.changes if c.outcome in OUTSIDE]
    observed = unmanaged_dropped(
        comparison.key, stated, {c.path: c.observed for c in outside if c.path in paths}
    )
    for unit, taken_over in moved_units(comparison.key.kind, outside).items():
        lost = unit.inherited if taken_over else unit.overridden
        if any(unit.covers(p) for p in observed):
            observed = {p: v for p, v in observed.items() if not starts_with(p, lost)}
            observed[_emptied(stated, lost)] = ABSENT
    for entry in _gone_entries(resource, observed):
        observed = {p: v for p, v in observed.items() if not starts_with(p, entry)}
        observed[_emptied(stated, entry)] = ABSENT
    observed = _refitted(resource, observed) | observed
    gone = [p for p, value in observed.items() if isinstance(value, Absent)]
    for whole in retagged(model, gone):
        observed = {p: v for p, v in observed.items() if not starts_with(p, whole)}
        observed[whole] = ABSENT
    edits = adopted_edits(model, stated, observed)
    if wrong := unlike(model, stated, edits, observed):
        raise WriteRefused(file, wrong, _UNLIKE)
    return edits


def _gone_entries(
    resource: Resource, observed: Mapping[FieldPath, Value]
) -> set[FieldPath]:
    """The outermost entries of *resource*'s maps that the VCO no longer has."""
    leaves = flatten(resource).leaves
    gone = {path for path, value in observed.items() if isinstance(value, Absent)}
    return {
        entry
        for path in gone
        if (
            entry := next(
                (
                    entry
                    for entry, _ in needy_entries(type(resource), path)
                    if all(p in gone for p in leaves if starts_with(p, entry))
                ),
                None,
            )
        )
    }


def _refitted(
    resource: Resource, observed: Mapping[FieldPath, Value]
) -> dict[FieldPath, Value]:
    """*resource*'s settings in each union value that *observed* turns to another model.

    One the files leave out can have another default there, or not exist.
    """
    model, leaves = type(resource), flatten(resource).leaves
    found: dict[FieldPath, Value] = {}
    for whole in retagged(model, observed):
        holder = known_steps(model, whole)[-1]
        if not isinstance(holder.shape, Tagged):
            continue
        key = holder.shape.key
        turned = tagged_member(holder.core, key, observed[(*whole, key)])
        for path, value in leaves.items():
            if starts_with(path, whole):
                kept = turned is None or path[len(whole)] in turned.model_fields
                found[path] = value if kept else ABSENT
    return found


def _emptied(stated: dict[str, Json], path: FieldPath) -> FieldPath:
    """*path*, or its outermost ancestor in *stated* that holds nothing else."""
    found = path
    for size in range(len(path) - 1, 0, -1):
        node = dig(stated, *path[:size])
        if not (is_dict(node) and node.keys() == {path[size]}):
            break
        found = path[:size]
    return found


def _destination(
    directory: Path,
    file: PurePosixPath,
    new: ResourceKey | None,
    taken: AbstractSet[PurePosixPath],
) -> PurePosixPath:
    """*file*, or its path under *new*'s name, which must not hold another file.

    *taken* has the file of every resource, and those that renamed ones move to.
    """
    if new is None:
        return file
    others = taken - {file}
    plain, hashed = document_files(new)
    moved = hashed if plain in others else plain
    target = directory / moved
    if moved in others or (target.exists() and not target.samefile(directory / file)):
        raise WriteRefused(target, (NAME,), _TAKEN)
    return moved
