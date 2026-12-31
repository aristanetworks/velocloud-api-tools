"""Whether each write of a run fits what the VCO holds, checked before any call.

merged value = the VCO's values with the changes of one write, as the write sends it;
left = a field changed in the VCO that the run neither settles nor writes.
"""

from collections.abc import Collection, Iterable, Iterator, Mapping, Sequence
from dataclasses import replace
from typing import NamedTuple

from pyvelo.manage.bindings.base import Names
from pyvelo.manage.compare import OUTSIDE, FieldChange, ResourceComparison
from pyvelo.manage.execute_context import Context, comparison_of, new_resources
from pyvelo.manage.flatten import (
    FieldPath,
    entry_of,
    overlaps,
    render_bare,
    render_path,
    starts_with,
    within,
)
from pyvelo.manage.model import RESOURCES, Edge, Resource, ResourceKey
from pyvelo.manage.model.common import FieldProblem
from pyvelo.manage.model.edge_overrides import OWN_PORTS, VLAN_OVERRIDES
from pyvelo.manage.model_path import known_steps
from pyvelo.manage.operations.change import AssignProfile
from pyvelo.manage.outgrown_take_overs import showing
from pyvelo.manage.overlay import UnfitValue, written
from pyvelo.manage.ownership import KeyedMap, Kind
from pyvelo.manage.read import Observation, read_resource
from pyvelo.manage.safety import ScheduleRefused
from pyvelo.manage.steps import Call, Step, Write
from pyvelo.manage.units import unit_of


def released_by(step: Write, held: Iterable[FieldPath]) -> frozenset[FieldPath]:
    """The *held* paths *step* writes: only a held unit rolled back is planned so."""
    return frozenset(
        h for h in held if any(starts_with(c.path, h) for c in step.changes)
    )


def merged_value(
    step: Write, reading: Observation, context: Context, *, new: bool
) -> Resource:
    """The value *step* sends over *reading*; `UnfitValue` when it is not valid."""
    desired = context.desired[step.resource]
    return written(reading.value, desired, step, new=new, held=reading.held)


def _after(step: Write, reading: Observation, value: Resource) -> Observation:
    """*reading* once *step*, which sends *value*, is verified."""
    released = released_by(step, reading.held)
    held = {path: why for path, why in reading.held.items() if path not in released}
    return replace(reading, value=value, held=held)


def _overrides_written(step: Write) -> set[int]:
    """The profile VLANs of which *step* changes an edge's take-over."""
    entries = (entry_of(change.path, VLAN_OVERRIDES) for change in step.changes)
    return {int(entry) for entry in entries if entry is not None}


def _refreshed(change: FieldPath) -> tuple[FieldPath, ...]:
    """What the VCO may rewrite on an edge when its profile's field *change* does."""
    match change:
        case ("models", _, "interfaces", port, *_):
            inherited: FieldPath = (*OWN_PORTS, port)
        case _:
            inherited = change
    return unit_of("Edge", inherited) or ()


def _profile_paths(
    resource: Resource, refreshed: Mapping[str, Collection[FieldPath]]
) -> Collection[FieldPath]:
    """What the VCO may rewrite on *resource*, an edge, after its profile's writes."""
    return refreshed.get(resource.profile, ()) if isinstance(resource, Edge) else ()


class _Left(NamedTuple):
    changes: list[FieldChange]
    """Each field left that may be why a value is not valid."""
    certain: bool
    """Whether they are why, not only near it."""


def _left(kind: Kind, at: FieldPath, plan: ResourceComparison) -> _Left:
    """The fields of *plan* left that *at* does not fit: at it, else near it."""
    left = [c for c in plan.changes if c.outcome in OUTSIDE]
    if found := [c for c in left if overlaps(c.path, at)]:
        steps = known_steps(RESOURCES[kind], at)
        is_map = len(steps) == len(at) > 0 and isinstance(steps[-1].shape, KeyedMap)
        return _Left(found, certain=not is_map)
    unit = unit_of(kind, at)
    near = [c for c in left if unit is not None and unit.covers(c.path)]
    return _Left(near or left, certain=len(near) == 1)


def _why_left(left: _Left) -> str:
    if not left.changes:
        return ""
    fields = ", ".join(
        f"{render_path(c.path)} (files {render_bare(c.desired)},"
        f" VCO {render_bare(c.observed)})"
        for c in left.changes
    )
    if left.certain:
        return (
            f", because it keeps what was changed in the VCO: {fields}; roll that back"
            " too, or make the files state what the VCO holds"
        )
    return f"; one or more of these changes made in the VCO may be the cause: {fields}"


def _told(key: ResourceKey, problem: FieldProblem, context: Context) -> str:
    at, why = problem
    comparison = comparison_of(context, key)
    cause = "" if comparison is None else _why_left(_left(key.kind, at, comparison))
    return (
        f"{key.label} {render_path(at)}: the run would leave a value that is not valid"
        f" ({why}){cause}"
    )


def _problems(steps: Sequence[Step], context: Context) -> Iterator[str]:
    names = Names.of(context.snapshot)
    readings: dict[ResourceKey, Observation] = {}
    refreshed: dict[str, set[FieldPath]] = {}
    unknown = new_resources(context)
    for step in steps:
        key = step.resource
        if isinstance(step, Call):
            if isinstance(step.operation, AssignProfile):
                unknown.add(key)
            continue
        if key.kind == "Profile":
            paths = refreshed.setdefault(key.name, set())
            paths.update(p for c in step.changes for p in _refreshed(c.path))
        if key in unknown or step.removes:
            continue
        reading = readings.get(key) or read_resource(context.snapshot, key, names)
        if reading is None:
            continue
        # The VCO leaves these rows as they are when it writes the profile.
        kept = [
            (*VLAN_OVERRIDES, str(vlan_id))
            for vlan_id in reading.outgrown.keys() & _overrides_written(step)
        ]
        reading = showing(reading, _overrides_written(step))
        try:
            value = merged_value(step, reading, context, new=False)
        except UnfitValue as error:
            unknown.add(key)
            may_change = _profile_paths(context.desired[key], refreshed)
            yield from (
                _told(key, problem, context)
                for problem in error.problems
                if within(problem[0], kept)
                or not any(overlaps(problem[0], path) for path in may_change)
            )
        else:
            readings[key] = _after(step, reading, value)


def check_merged(steps: Sequence[Step], context: Context) -> None:
    """Refuse *steps*, with `ScheduleRefused`, when a write's merged value is not valid.

    What an earlier step may change on the VCO first is left to the write's own check:
    a new resource, an edge moved to another profile, and an edge's port or VLAN whose
    row in its profile the run writes.
    """
    if found := tuple(_problems(steps, context)):
        raise ScheduleRefused("refused", found)
