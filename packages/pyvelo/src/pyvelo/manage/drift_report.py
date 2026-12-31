"""The drift report: a line per field changed outside the run, and per guarded resource.

drift = a field the VCO changed since the last apply that the files did not change;
conflict = a field the VCO and the files both changed, each differently.
A unit the VCO took over or gave back is one line, not a line per field. An order is
a line per item that is new, gone or moved since the last apply. What cannot be read
cannot be compared, so it has a line of its own.
"""

from collections.abc import Iterator, Mapping, Sequence
from pathlib import PurePosixPath
from typing import Final, NamedTuple

from pyvelo.manage.bindings.base import is_module
from pyvelo.manage.changes import names_in
from pyvelo.manage.compare import OUTSIDE, RENAMED_OUTSIDE, FieldChange, FieldOutcome
from pyvelo.manage.flatten import (
    FieldPath,
    in_path_order,
    render_bare,
    render_path,
    starts_with,
)
from pyvelo.manage.guard import Guarded
from pyvelo.manage.listed import MOST_LINES, moves, place, too_many_moves
from pyvelo.manage.model import RESOURCES, ResourceKey
from pyvelo.manage.model.common import NAME
from pyvelo.manage.model_path import is_ordered
from pyvelo.manage.operations.roles import is_hub_role
from pyvelo.manage.plan import Plan, resource_order
from pyvelo.manage.read import Seen, role_differences
from pyvelo.manage.schedule import Schedule
from pyvelo.manage.snapshot import MODULE_NAMES
from pyvelo.manage.steps import Call, binding_field, render_step, source_of
from pyvelo.manage.units import Unit, moved_units

_GUARDED: Final = (
    "changed outside the run since its last verified step: {}; not overwritten"
)
_WAITS: Final = "waits on {}, which changed outside the run"
_INHERITED: Final = "inherited from the profile"
_OVERRIDDEN: Final = "overridden"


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
    return f" ({MODULE_NAMES[source]})" if is_module(source) else ""


def _at(
    key: ResourceKey, path: FieldPath, files: Mapping[ResourceKey, PurePosixPath]
) -> str:
    """Where *path* is: its owning file (or resource), field and any module."""
    return f"{_where(key, files)} {render_path(path)}{_module(key, path)}"


def _drift_line(drift: _Drifted, files: Mapping[ResourceKey, PurePosixPath]) -> str:
    """*drift* as its owning file (or resource), field, module and three values."""
    key, change = drift
    previous, desired, observed = (
        render_bare(v) for v in (change.previous, change.desired, change.observed)
    )
    if change.outcome is FieldOutcome.DRIFT:
        if change.path == NAME:
            renamed = RENAMED_OUTSIDE.format(observed)
            return f"{_where(key, files)} name: {renamed}, was {previous}"
        values = f"last applied and files {previous}, VCO {observed}"
    else:
        values = f"last applied {previous}, files {desired}, VCO {observed}"
    return f"{_at(key, change.path, files)}: {values}"


def _order_phrases(before: Sequence[str], after: Sequence[str]) -> Iterator[str]:
    """What is new in, gone from or moved in the list *before* to make it *after*."""
    new = [
        f"{name} is new, {place(after, position)}"
        for position, name in enumerate(after, 1)
        if name not in before
    ]
    gone = [f"{name} is gone" for name in before if name not in after]
    yield from new if len(new) <= MOST_LINES else [f"{len(new)} rules are new"]
    yield from gone if len(gone) <= MOST_LINES else [f"{len(gone)} rules are gone"]
    found = moves(before, after)
    if found is None:
        yield too_many_moves(before, after)
        return
    yield from (move.text(str) for move in found)


def _order_lines(
    drift: _Drifted, files: Mapping[ResourceKey, PurePosixPath]
) -> Iterator[str]:
    """How the VCO changed an order, and how the files did when both did."""
    key, change = drift
    at = _at(key, change.path, files)
    before = names_in(change.previous)
    sides = {"files": change.desired, "VCO": change.observed}
    for side, value in sides.items():
        for phrase in _order_phrases(before, names_in(value)):
            yield f"{at}: in the {side}, {phrase}"


def _unit_line(
    key: ResourceKey,
    unit: Unit,
    files: Mapping[ResourceKey, PurePosixPath],
    *,
    taken_over: bool,
) -> str:
    """The one line of *unit*, which the VCO took over or gave back."""
    stated, vco = (_INHERITED, _OVERRIDDEN) if taken_over else (_OVERRIDDEN, _INHERITED)
    at = _at(key, unit.inherited, files)
    return f"{at}: last applied and files {stated}, VCO {vco}"


def _resource_lines(
    found: Sequence[_Drifted], files: Mapping[ResourceKey, PurePosixPath]
) -> Iterator[str]:
    """The lines of one resource's drifted fields, a moved unit's in one line."""
    key = found[0].key
    moved = moved_units(key.kind, (d.change for d in found))
    shown: set[Unit] = set()
    for drift in found:
        unit = next((u for u in moved if u.covers(drift.change.path)), None)
        if unit is None and is_ordered(RESOURCES[key.kind], drift.change.path):
            yield from _order_lines(drift, files)
        elif unit is None:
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


def unread_lines(
    seen: Seen, files: Mapping[ResourceKey, PurePosixPath]
) -> Iterator[str]:
    """A line per setting of the files' resources that cannot be read, with why."""
    for key in sorted(files.keys() & seen.keys(), key=resource_order):
        for path, reason in in_path_order(seen[key].held):
            at = _at(key, path, files) if path else _where(key, files)
            yield f"{at}: cannot be read: {reason}"


def _relisted(change: FieldChange, at: FieldPath, hub: str) -> bool:
    """Whether the run puts *hub* on, or takes it off, a list of the VPN *at*."""
    before, after = names_in(change.observed), names_in(change.desired)
    return (
        change.outcome is FieldOutcome.APPLY
        and starts_with(change.path, at)
        and (hub in before) != (hub in after)
    )


def role_lines(
    plan: Plan,
    schedule: Schedule,
    seen: Seen,
    files: Mapping[ResourceKey, PurePosixPath],
) -> Iterator[str]:
    """A line per hub whose role differs from a VPN list that the run leaves alone."""
    changes = {r.key: r.changes for r in plan.resources}
    calls = {
        (s.resource, s.operation.segment, s.operation.hub.name): render_step(s)
        for s in schedule.steps
        if isinstance(s, Call) and is_hub_role(s.operation)
    }
    for key in sorted(files.keys() & seen.keys(), key=resource_order):
        for segment, hub, _ in role_differences(key, seen[key]):
            at: FieldPath = ("segments", segment, "vpn")
            if any(_relisted(change, at, hub) for change in changes.get(key, ())):
                continue
            call = calls.get((key, segment, hub))
            sends = "" if call is None else f"; an apply sends: {call}"
            yield (
                f"{_at(key, at, files)}: the role of {hub} differs from the list{sends}"
            )
