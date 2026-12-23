"""The drift report: a line per field changed outside the run, and per guarded resource.

drift = a field the VCO changed since the last apply that the files did not change;
conflict = a field the VCO and the files both changed, each differently.
A unit the VCO took over or gave back is one line, not a line per field.
"""

from collections.abc import Iterator, Mapping, Sequence
from pathlib import PurePosixPath
from typing import Final, NamedTuple

from pyvelo.manage.compare import OUTSIDE, RENAMED_OUTSIDE, FieldChange, FieldOutcome
from pyvelo.manage.flatten import FieldPath, render_path, render_value
from pyvelo.manage.guard import Guarded
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.model.common import NAME
from pyvelo.manage.plan import Plan
from pyvelo.manage.steps import binding_field, source_of
from pyvelo.manage.units import Unit, moved_units
from pyvelo.core.json import Value

_GUARDED: Final = (
    "changed outside the run since its last verified step: {}; not overwritten"
)
_WAITS: Final = "waits on {}, which changed outside the run"
_INHERITED: Final = "inherited from the profile"
_OVERRIDDEN: Final = "overridden"


def _shown(value: Value) -> str:
    """*value* as a drift line shows it: a string bare, anything else as JSON."""
    return value if isinstance(value, str) else render_value(value)


def guard_reason(guard: Guarded) -> str:
    """Why *guard*'s resource is held wholly: its outside edits, or what it waits on."""
    if guard.needs is not None:
        return _WAITS.format(guard.needs.label)
    paths = [render_path(p) for p in guard.paths if p != NAME]
    if guard.renamed_to is None:
        return _GUARDED.format(", ".join(paths))
    renamed = f"{RENAMED_OUTSIDE.format(guard.renamed_to)}; not overwritten"
    return renamed if not paths else f"{renamed}; {_GUARDED.format(', '.join(paths))}"


class _Drifted(NamedTuple):
    """A field changed outside the run, as drift or as a conflict."""

    key: ResourceKey
    change: FieldChange


def drifted(plan: Plan | None) -> tuple[_Drifted, ...]:
    """Every drifted or conflicting field in *plan*, in its order."""
    resources = () if plan is None else plan.resources
    return tuple(
        _Drifted(r.key, c) for r in resources for c in r.changes if c.outcome in OUTSIDE
    )


def _where(key: ResourceKey, files: Mapping[ResourceKey, PurePosixPath]) -> str:
    file = files.get(key)
    return key.label if file is None else str(file)


def _module(key: ResourceKey, path: FieldPath) -> str:
    source = source_of(key.kind, binding_field(path))
    return "" if source is None else f" ({source})"


def _drift_line(drift: _Drifted, files: Mapping[ResourceKey, PurePosixPath]) -> str:
    """*drift* as its owning file (or resource), field, module and three values."""
    key, change = drift
    where = _where(key, files)
    previous, desired, observed = (
        _shown(v) for v in (change.previous, change.desired, change.observed)
    )
    if change.outcome is FieldOutcome.DRIFT:
        if change.path == NAME:
            return f"{where} name: {RENAMED_OUTSIDE.format(observed)}, was {previous}"
        values = f"last applied and files {previous}, VCO {observed}"
    else:
        values = f"last applied {previous}, files {desired}, VCO {observed}"
    return f"{where} {render_path(change.path)}{_module(key, change.path)}: {values}"


def _unit_line(
    key: ResourceKey,
    unit: Unit,
    files: Mapping[ResourceKey, PurePosixPath],
    *,
    taken_over: bool,
) -> str:
    """The one line of *unit*, which the VCO took over or gave back."""
    stated, vco = (_INHERITED, _OVERRIDDEN) if taken_over else (_OVERRIDDEN, _INHERITED)
    at = f"{render_path(unit.inherited)}{_module(key, unit.inherited)}"
    return f"{_where(key, files)} {at}: last applied and files {stated}, VCO {vco}"


def _resource_lines(
    found: Sequence[_Drifted], files: Mapping[ResourceKey, PurePosixPath]
) -> Iterator[str]:
    """The lines of one resource's drifted fields, a moved unit's in one line."""
    key = found[0].key
    moved = moved_units(key.kind, (d.change for d in found))
    shown: set[Unit] = set()
    for drift in found:
        unit = next((u for u in moved if u.covers(drift.change.path)), None)
        if unit is None:
            yield _drift_line(drift, files)
        elif unit not in shown:
            shown.add(unit)
            yield _unit_line(key, unit, files, taken_over=moved[unit])


def drift_lines(
    plan: Plan | None,
    guarded: Sequence[Guarded],
    files: Mapping[ResourceKey, PurePosixPath],
) -> Iterator[str]:
    """A line per guarded resource, then one per drifted or conflicting field."""
    yield from (f"{g.key.label}: {guard_reason(g)}" for g in guarded)
    by_resource: dict[ResourceKey, list[_Drifted]] = {}
    for drift in drifted(plan):
        by_resource.setdefault(drift.key, []).append(drift)
    for found in by_resource.values():
        yield from _resource_lines(found, files)
