"""Adopt: write the VCO's values at the fields a selection names into the files.

Adopt sends nothing to the VCO and writes no state: the next apply reads the files
equal to the VCO at those fields, and records it. A rename made in the VCO moves
the resource's file to the new name with `renamed_from: <recorded name>`, and
rewrites every reference to it in the files; the next apply re-keys the state.
"""

from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from types import MappingProxyType
from typing import Final, NamedTuple

from pydantic import BaseModel

from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.config.adopt_edits import (
    adopted_edits,
    unlike,
    with_references_renamed,
)
from pyvelo.config.compare import ResourceComparison
from pyvelo.config.drift_report import OUTSIDE
from pyvelo.config.flatten import FieldPath
from pyvelo.config.load import Documents, folder_of
from pyvelo.config.model import RESOURCES, ResourceKey
from pyvelo.config.model.common import NAME
from pyvelo.config.plan import Plan
from pyvelo.config.plan_run import selected, unix_ms
from pyvelo.config.renames import Moved, renamed_value
from pyvelo.config.run_report import RunReport
from pyvelo.config.selection import Chosen, Selection
from pyvelo.config.yaml_write import (
    WriteRefused,
    checked_text,
    read_document,
    replace_text,
)
from pyvelo.core.json import Json, Value

RENAMED_FROM: Final[FieldPath] = ("renamed_from",)
"""The path of a resource's `renamed_from` in its file."""
_UNLIKE: Final = "the edits would not give the files the VCO's values here"
_TAKEN: Final = "a file with the VCO's name exists; move it away to adopt the rename"


@dataclass(frozen=True)
class Adopted:
    """The files adopt rewrote, each with the field paths it wrote."""

    files: MappingProxyType[PurePosixPath, tuple[FieldPath, ...]]
    """Each file written, under the path it has now."""
    moved: MappingProxyType[PurePosixPath, PurePosixPath]
    """Each file moved to the name the VCO gives its resource, to its new path."""


class _Checked(NamedTuple):
    file: PurePosixPath
    destination: PurePosixPath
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
    returned. Every file is checked before any is replaced or moved: a file the
    writer cannot edit safely raises `WriteRefused` and leaves all of them as
    they were.
    """
    found = await selected(
        documents, client, root, selection, verb="adopt", version=version
    )
    if isinstance(found, RunReport):
        return found
    plan, picked = found
    comparisons = {comparison.key: comparison for comparison in plan.resources}
    moved = _renames(plan, picked)
    checked: list[_Checked] = []
    for key, resource in documents.resources():
        paths = picked.fields.get(key, frozenset())
        if not paths and renamed_value(resource, moved) is resource:
            continue
        model, file = RESOURCES[key.kind], documents.files[key]
        stated = read_document(directory / file)
        edits = (
            _field_edits(model, stated, comparisons[key], paths, directory / file)
            if paths
            else {}
        )
        if key in moved:
            edits[RENAMED_FROM] = key.name
        edits = with_references_renamed(model, stated, edits, moved)
        if edits:
            text = checked_text(directory / file, model, edits)
            destination = _destination(directory, file, moved.get(key))
            checked.append(_Checked(file, destination, text, tuple(edits)))
    for one in checked:
        target = directory / one.destination
        replace_text(directory / one.file, one.text, moved_to=target)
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
    model: type[BaseModel],
    stated: dict[str, Json],
    comparison: ResourceComparison,
    paths: frozenset[FieldPath],
    file: Path,
) -> dict[FieldPath, Value]:
    """The edits that give *file* the VCO's values at *paths*."""
    observed = {
        c.path: c.observed
        for c in comparison.changes
        if c.outcome in OUTSIDE and c.path in paths
    }
    edits = adopted_edits(model, stated, observed)
    if wrong := unlike(model, stated, edits, observed):
        raise WriteRefused(file, wrong, _UNLIKE)
    return edits


def _destination(
    directory: Path, file: PurePosixPath, new: ResourceKey | None
) -> PurePosixPath:
    """*file*, or its path under *new*'s name, which must not hold another file."""
    if new is None:
        return file
    moved = folder_of(new.kind) / f"{new.name}.yaml"
    target = directory / moved
    if target.exists() and not target.samefile(directory / file):
        raise WriteRefused(target, (NAME,), _TAKEN)
    return moved
