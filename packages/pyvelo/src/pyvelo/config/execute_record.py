"""The run's context, and the state written as each step verifies.

context = what a run carries from step to step; recorded = a resource with a
previous state; new = created this run, or engine-created with no state;
building = a new resource's reading, kept until its last build step.
"""

from collections.abc import Awaitable, Callable, Collection, Mapping
from dataclasses import dataclass, field
from typing import Final

from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.config import operations as ops
from pyvelo.config.compare import FieldChange, FieldOutcome, ResourceComparison
from pyvelo.config.flatten import FieldPath, Flat, flatten, starts_with
from pyvelo.config.load import Documents
from pyvelo.config.model import ResourceKey
from pyvelo.config.operations import Operation
from pyvelo.config.plan import Plan, resource_order
from pyvelo.config.read import Observation, Seen, observed_flat
from pyvelo.config.snapshot import Module, Snapshot
from pyvelo.config.state import Building, StateStore, state_after, with_changes
from pyvelo.config.steps import Call, Step, binding_field, holding, source_of

_CALL_FIELDS: Final[Mapping[type, FieldPath]] = {
    ops.AssignProfile: ("profile",),
    ops.UpdateAddressGroup: ("prefixes",),
}


@dataclass
class Context:
    """What a run carries from step to step."""

    client: VcoClientProtocol
    reread: Callable[[], Awaitable[Snapshot]]
    snapshot: Snapshot
    desired: Documents
    plan: Plan
    previous: dict[ResourceKey, Flat]
    new: set[ResourceKey]
    version: Callable[[], str]
    changed: set[tuple[ResourceKey, Module]] = field(default_factory=set)


def call_fields(op: Operation) -> frozenset[FieldPath]:
    """The binding fields *op*'s call writes; none for most calls."""
    found = _CALL_FIELDS.get(type(op))
    return frozenset() if found is None else frozenset({found})


def _comparison(context: Context, key: ResourceKey) -> ResourceComparison | None:
    return next((c for c in context.plan.resources if c.key == key), None)


def _held(
    comparison: ResourceComparison | None, observation: Observation | None
) -> set[FieldPath]:
    holds = observation.held if observation is not None else {}
    held = set(holds)
    if comparison is None:
        return held
    kind = comparison.key.kind
    for change in comparison.changes:
        if change.outcome is FieldOutcome.CONVERGED:
            continue
        source = source_of(kind, binding_field(change.path))
        if (
            change.outcome is not FieldOutcome.APPLY
            or holding(kind, holds, source) is not None
        ):
            held.add(change.path)
    return held


def _changes(
    step: Step, comparison: ResourceComparison | None
) -> tuple[FieldChange, ...]:
    if not isinstance(step, Call):
        return step.changes
    fields = call_fields(step.operation)
    return tuple(
        c
        for c in (comparison.changes if comparison is not None else ())
        if c.outcome is FieldOutcome.APPLY
        and any(starts_with(c.path, f) for f in fields)
    )


def _unrecorded(context: Context) -> set[ResourceKey]:
    planned = {c.key for c in context.plan.resources if c.new}
    return {key for key in context.new | planned if key not in context.previous}


def _drop(key: ResourceKey, context: Context, store: StateStore) -> None:
    store.drop_id(key)
    store.drop_resource(key)
    store.drop_building(key)
    _ = context.previous.pop(key, None)


def record_step(
    step: Step, *, last: bool, context: Context, store: StateStore, observations: Seen
) -> None:
    """Write the state a verified *step* leaves; *last* for its resource's last."""
    key = step.resource
    if isinstance(step, Call) and isinstance(step.operation, ops.DELETES):
        _drop(key, context, store)
        return
    building = _unrecorded(context)
    if key not in context.previous:
        building.add(key)
    for other in sorted(building, key=resource_order):
        if other in observations and not (last and other == key):
            reading = observed_flat(observations[other]).leaves
            store.write_building(other, Building(reading))
    desired = context.desired.get(key)
    if desired is None or (key in building and not last):
        return
    comparison = _comparison(context, key)
    held = _held(comparison, observations.get(key))
    if key in building:
        flat = state_after(None, flatten(desired), held)
        store.write_resource(key, flat)
        store.drop_building(key)
    elif last:
        flat = state_after(context.previous[key], flatten(desired), held)
        store.write_resource(key, flat)
    else:
        flat = with_changes(context.previous[key], _changes(step, comparison))
        store.write_resource(key, flat)
    context.previous[key] = flat


def record_unstepped(
    context: Context, store: StateStore, stepped: Collection[ResourceKey]
) -> None:
    """Record each resource with no steps whose plan has converged leaves."""
    for comparison in context.plan.resources:
        key = comparison.key
        desired = context.desired.get(key)
        outcomes = {c.outcome for c in comparison.changes}
        if key in stepped or desired is None or FieldOutcome.CONVERGED not in outcomes:
            continue
        held = {
            c.path
            for c in comparison.changes
            if c.outcome is not FieldOutcome.CONVERGED
        }
        flat = state_after(context.previous.get(key), flatten(desired), held)
        store.write_resource(key, flat)
        context.previous[key] = flat
