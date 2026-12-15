"""The run's context, and the state written as each step verifies.

context = what a run carries from step to step; recorded = a resource with a
previous state; new = created this run, or engine-created with no state;
building = a new resource's reading, kept until its last build step.
"""

from collections.abc import Awaitable, Callable, Collection, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Final

from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.config import operations as ops
from pyvelo.config.compare import (
    Action,
    FieldChange,
    FieldOutcome,
    ResourceComparison,
    same_value,
)
from pyvelo.config.flatten import FieldPath, Flat, flatten, starts_with
from pyvelo.config.model import ResourceKey, Wanted
from pyvelo.config.operations import Operation
from pyvelo.config.plan import Plan, resource_order
from pyvelo.config.read import Observation, Seen, observed_flat
from pyvelo.config.snapshot import Module, Snapshot
from pyvelo.config.state import Building, StateStore, state_after, with_changes
from pyvelo.config.steps import Call, Step, binding_field, holding, source_of
from pyvelo.core.json import ABSENT

_CALL_FIELDS: Final[Mapping[type, FieldPath]] = {
    ops.AssignProfile: ("profile",),
    ops.UpdateAddressGroup: ("prefixes",),
}
_SETTLED: Final = frozenset({FieldOutcome.CONVERGED, FieldOutcome.RELEASED})


@dataclass
class Context:
    """What a run carries from step to step."""

    client: VcoClientProtocol
    reread: Callable[[], Awaitable[Snapshot]]
    snapshot: Snapshot
    desired: Wanted
    """D with defaults, as the plan compared it."""
    plan: Plan
    previous: dict[ResourceKey, Flat]
    new: set[ResourceKey]
    version: Callable[[], str]
    holds: Mapping[ResourceKey, Mapping[FieldPath, str]]
    """The paths the plan's reading held, by resource."""
    scheduled: frozenset[ResourceKey]
    """The resources the schedule has steps for."""
    changed: set[tuple[ResourceKey, Module]] = field(default_factory=set)


def call_fields(op: Operation) -> frozenset[FieldPath]:
    """The binding fields *op*'s call writes; none for most calls."""
    found = _CALL_FIELDS.get(type(op))
    return frozenset() if found is None else frozenset({found})


def _comparison(context: Context, key: ResourceKey) -> ResourceComparison | None:
    return next((c for c in context.plan.resources if c.key == key), None)


def _held(context: Context, key: ResourceKey) -> set[FieldPath]:
    holds = context.holds.get(key, {})
    held = set(holds)
    comparison = _comparison(context, key)
    for change in comparison.changes if comparison is not None else ():
        if change.outcome in _SETTLED:
            continue
        source = source_of(key.kind, binding_field(change.path))
        if (
            change.outcome is not FieldOutcome.APPLY
            or holding(key.kind, holds, source) is not None
        ):
            held.add(change.path)
    return held


def _changes(step: Step, context: Context) -> tuple[FieldChange, ...]:
    if not isinstance(step, Call):
        return step.changes
    fields = call_fields(step.operation)
    comparison = _comparison(context, step.resource)
    return tuple(
        c
        for c in (comparison.changes if comparison is not None else ())
        if c.outcome is FieldOutcome.APPLY
        and any(starts_with(c.path, f) for f in fields)
    )


def new_resources(context: Context) -> set[ResourceKey]:
    """The scheduled resources with no state: created this run or planned new."""
    planned = {c.key for c in context.plan.resources if c.new}
    return {
        key
        for key in (context.new | planned) & context.scheduled
        if key not in context.previous
    }


def _drop(key: ResourceKey, context: Context, store: StateStore) -> None:
    store.drop_id(key)
    store.drop_resource(key)
    store.drop_building(key)
    _ = context.previous.pop(key, None)


def _record(key: ResourceKey, flat: Flat, context: Context, store: StateStore) -> None:
    store.write_resource(key, flat)
    context.previous[key] = flat


def record_step(
    step: Step, *, last: bool, context: Context, store: StateStore, observations: Seen
) -> None:
    """Write the state a verified *step* leaves; *last* for its resource's last."""
    key = step.resource
    deleted = isinstance(step, Call) and isinstance(step.operation, ops.DELETES)
    building = new_resources(context)
    for other in sorted(building, key=resource_order):
        if other in observations and not ((last or deleted) and other == key):
            reading = observed_flat(observations[other]).leaves
            store.write_building(other, Building(reading))
    desired = context.desired.get(key)
    if deleted:
        _drop(key, context, store)
    elif desired is None or (key in building and not last):
        return
    elif key in building:
        _record(
            key,
            state_after(None, flatten(desired), _held(context, key)),
            context,
            store,
        )
        store.drop_building(key)
    elif last:
        previous = context.previous[key]
        _record(
            key,
            state_after(previous, flatten(desired), _held(context, key)),
            context,
            store,
        )
    else:
        _record(
            key,
            with_changes(context.previous[key], _changes(step, context)),
            context,
            store,
        )


def _settled(
    changes: Sequence[FieldChange], found: Observation | None
) -> set[FieldPath]:
    leaves = {} if found is None else observed_flat(found).leaves
    return {
        c.path
        for c in changes
        if c.outcome in _SETTLED
        or (
            c.outcome is FieldOutcome.APPLY
            and found is not None
            and not any(starts_with(c.path, h) for h in found.held)
            and same_value(leaves.get(c.path, ABSENT), c.desired)
        )
    }


def record_unstepped(
    context: Context,
    store: StateStore,
    stepped: Collection[ResourceKey],
    observations: Seen,
) -> None:
    """Record each resource with no steps: forgotten, converged, reached or built."""
    for comparison in context.plan.resources:
        key, changes = comparison.key, comparison.changes
        if key in stepped:
            continue
        desired, found = context.desired.get(key), observations.get(key)
        settled = _settled(changes, found)
        if comparison.action is Action.FORGET:
            _drop(key, context, store)
        elif desired is None:
            continue
        elif comparison.new and not changes and key not in context.previous:
            _record(key, state_after(None, flatten(desired), ()), context, store)
            store.drop_building(key)
        elif settled:
            held = {c.path for c in changes if c.path not in settled}
            flat = state_after(context.previous.get(key), flatten(desired), held)
            _record(key, flat, context, store)
