"""The run's context, and the state written as each step verifies.

context = what a run carries from step to step; recorded = a resource with a
previous state; new = created this run, or engine-created with no state;
building = a new resource's reading, kept until its last build step;
decisions = the completion table's decision for each profile module the fill covers.
"""

from collections.abc import Awaitable, Callable, Collection, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, date, datetime
from typing import Final, NamedTuple

from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.config.bindings.base import Source
from pyvelo.config.compare import (
    FieldChange,
    FieldOutcome,
    ResourceComparison,
    compare_resource,
    same_value,
)
from pyvelo.config.completion import Decision, FillAction, Record
from pyvelo.config.flatten import FieldPath, Flat, flatten, starts_with, within
from pyvelo.config.life import UNDER_CONSTRUCTION, Life
from pyvelo.config.lifecycle import LifecycleError, planned_life, possible
from pyvelo.config.model import ResourceKey, Wanted
from pyvelo.config.operations import Operation, is_create, is_delete
from pyvelo.config.plan import Plan, resource_order
from pyvelo.config.read import Holds, Observation, Seen, observed_flat
from pyvelo.config.snapshot import Module, Snapshot
from pyvelo.config.state import (
    Building,
    Completion,
    ModuleKey,
    StateStore,
    forget,
    state_after,
    with_changes,
)
from pyvelo.config.steps import Call, Step, Write, binding_field, holding, source_of
from pyvelo.config.store_writes import (
    StepKind,
    StoreWrite,
    after_unsent,
    after_verify,
    before_send,
    unstepped,
)
from pyvelo.core.json import ABSENT
from pyvelo.wire.fills import Fill, FilledModule, is_filled_module

_SETTLED: Final = frozenset({FieldOutcome.CONVERGED, FieldOutcome.RELEASED})


class Filling(NamedTuple):
    """A filled module and the fill its write carries."""

    module: FilledModule
    fill: Fill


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
    version: Callable[[], str]
    holds: Holds
    """The paths the plan's reading held, by resource."""
    scheduled: frozenset[ResourceKey]
    """The resources the schedule has steps for."""
    changed: set[tuple[ResourceKey, Module]] = field(default_factory=set)
    decisions: Mapping[ModuleKey, Decision] = field(
        default_factory=dict[ModuleKey, Decision]
    )
    fill: Fill | None = None
    """The fill of the VCO's release, when one is known."""
    today: date = field(default_factory=lambda: datetime.now(UTC).date())
    """The UTC date a completion is recorded on."""
    written: set[ModuleKey] = field(default_factory=set[ModuleKey])
    """The filled modules whose writes verified this run."""

    def filling(self, key: ResourceKey, source: Source) -> Filling | None:
        """The module and fill a write of *key*'s *source* carries; None for none."""
        if self.fill is None or not is_filled_module(source):
            return None
        decision = self.decisions.get(ModuleKey(key, source))
        if decision is None or decision.fill is FillAction.NONE:
            return None
        return Filling(source, self.fill)


def call_fields(op: Operation) -> frozenset[FieldPath]:
    """The binding fields *op*'s call writes; none for most calls."""
    return frozenset() if op.writes is None else frozenset({op.writes})


def _comparison(context: Context, key: ResourceKey) -> ResourceComparison | None:
    return next((c for c in context.plan.resources if c.key == key), None)


def _held(
    context: Context, key: ResourceKey, comparison: ResourceComparison | None
) -> set[FieldPath]:
    holds = context.holds.get(key, {})
    held = set(holds)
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


def _changes(
    step: Step, comparison: ResourceComparison | None
) -> tuple[FieldChange, ...]:
    if not isinstance(step, Call):
        return step.changes
    fields = call_fields(step.operation)
    return tuple(
        c
        for c in (comparison.changes if comparison is not None else ())
        if c.outcome is FieldOutcome.APPLY and within(c.path, fields)
    )


def _life(
    context: Context, key: ResourceKey, comparison: ResourceComparison | None
) -> Life:
    return planned_life(comparison, recorded=key in context.previous)


def new_resources(context: Context) -> set[ResourceKey]:
    """The scheduled resources under construction with no state yet."""
    return {
        c.key
        for c in context.plan.resources
        if c.key in context.scheduled and _life(context, c.key, c) in UNDER_CONSTRUCTION
    }


def _drop(key: ResourceKey, context: Context, store: StateStore) -> None:
    forget(store, key)
    _ = context.previous.pop(key, None)


def _record(key: ResourceKey, flat: Flat, context: Context, store: StateStore) -> None:
    store.write_resource(key, flat)
    context.previous[key] = flat


def _carry_out(  # noqa: PLR0913 (the write, its resource and what it records)
    write: StoreWrite,
    key: ResourceKey,
    context: Context,
    store: StateStore,
    *,
    held: Collection[FieldPath],
    changes: Sequence[FieldChange],
) -> None:
    desired = context.desired.get(key)
    if write is StoreWrite.FORGET:
        _drop(key, context, store)
    elif write is StoreWrite.RECORD_CHANGES:
        _record(key, with_changes(context.previous[key], changes), context, store)
    elif write is not StoreWrite.NOTHING:
        if desired is None:
            message = f"{key.label}: {write} needs the files to state it"
            raise LifecycleError(message)
        whole = write is StoreWrite.RECORD_WHOLE
        previous = None if whole else context.previous.get(key)
        after = state_after(previous, flatten(desired), held)
        _record(key, with_changes(after, changes), context, store)
        if whole:
            store.drop_building(key)


def _kind(step: Step) -> StepKind:
    if not isinstance(step, Call):
        return StepKind.WRITE
    if is_create(step.operation):
        return StepKind.CREATE
    return StepKind.DELETE if is_delete(step.operation) else StepKind.CALL


def store_write_before(step: Step, context: Context) -> StoreWrite:
    """What the store gets before *step* is sent."""
    key = step.resource
    life = _life(context, key, _comparison(context, key))
    return possible(before_send(life, _kind(step)), key)


def store_write_unsent(step: Step, context: Context) -> StoreWrite:
    """What the store gets when *step* failed with nothing sent."""
    key = step.resource
    life = _life(context, key, _comparison(context, key))
    return possible(after_unsent(life, _kind(step)), key)


_RECORDS: Final = frozenset({StoreWrite.RECORD_WHOLE, StoreWrite.RECORD_AFTER})


def record_step(
    step: Step, *, last: bool, context: Context, store: StateStore, observations: Seen
) -> None:
    """Write the state a verified *step* leaves; *last* for its resource's last."""
    key = step.resource
    comparison = _comparison(context, key)
    life = _life(context, key, comparison)
    write = possible(after_verify(life, _kind(step), last=last), key)
    for other in sorted(new_resources(context), key=resource_order):
        if other in observations and not (last and other == key):
            reading = observed_flat(observations[other]).leaves
            store.write_building(other, Building(reading))
    changes: tuple[FieldChange, ...]
    match write:
        case StoreWrite.RECORD_CHANGES:
            changes = _changes(step, comparison)
        case StoreWrite.RECORD_WHOLE | StoreWrite.RECORD_AFTER:
            found = observations.get(key)
            changes = (
                *_unshown(key, comparison, found, context),
                *_released(comparison),
            )
        case _:
            changes = ()
    _carry_out(
        write,
        key,
        context,
        store,
        held=_held(context, key, comparison) if write in _RECORDS else (),
        changes=changes,
    )
    _record_written_completions(step, last=last, context=context, store=store)


def _released(comparison: ResourceComparison | None) -> tuple[FieldChange, ...]:
    """The released changes: they drop their paths even under a read hold."""
    changes = () if comparison is None else comparison.changes
    return tuple(c for c in changes if c.outcome is FieldOutcome.RELEASED)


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
            and not within(c.path, found.held)
            and same_value(leaves.get(c.path, ABSENT), c.desired)
        )
    }


def _unshown(
    key: ResourceKey,
    comparison: ResourceComparison | None,
    found: Observation | None,
    context: Context,
) -> tuple[FieldChange, ...]:
    desired = context.desired.get(key)
    if comparison is None or desired is None:
        return ()
    applied = [c for c in comparison.changes if c.outcome is FieldOutcome.APPLY]
    if not applied:
        return ()
    open_: list[FieldPath] = [c.path for c in applied]
    if found is not None:
        again = compare_resource(
            key,
            context.previous.get(key),
            flatten(desired),
            observed_flat(found),
            engine_created=True,
            life=comparison.life,
            held=found.held,
        )
        open_ = [c.path for c in again.changes if c.outcome not in _SETTLED]
    return tuple(
        replace(c, desired=c.previous)
        for c in applied
        if any(
            starts_with(c.path, other) or starts_with(other, c.path) for other in open_
        )
    )


def record_unstepped(
    context: Context,
    store: StateStore,
    stepped: Collection[ResourceKey],
    observations: Seen,
) -> None:
    """Record each resource with no steps: converged, reached or built."""
    for comparison in context.plan.resources:
        key, changes = comparison.key, comparison.changes
        if key in stepped:
            continue
        settled = _settled(changes, observations.get(key))
        life = _life(context, key, comparison)
        write = unstepped(life, changes=bool(changes), settled=bool(settled))
        held = {c.path for c in changes if c.path not in settled}
        _carry_out(
            possible(write, key),
            key,
            context,
            store,
            held=held,
            changes=_released(comparison),
        )


def _record_completion(key: ModuleKey, context: Context, store: StateStore) -> None:
    release = context.snapshot.release
    if context.decisions[key].record is Record.NONE or release is None:
        return
    store.set_completed(key, Completion(release, context.today))


def _record_written_completions(
    step: Step, *, last: bool, context: Context, store: StateStore
) -> None:
    key = step.resource
    if (
        isinstance(step, Write)
        and key.kind == "Profile"
        and is_filled_module(step.source)
    ):
        context.written.add(ModuleKey(key, step.source))
    if last:
        for module in context.decisions:
            if module.resource == key and module in context.written:
                _record_completion(module, context, store)


def check_completions(context: Context) -> None:
    """Refuse completion decisions with no release to record them under."""
    if context.decisions and context.snapshot.release is None:
        message = "completion decisions need the VCO's release; nothing sent"
        raise LifecycleError(message)


def unwritten_fill(context: Context) -> ModuleKey | None:
    """A module the table fills in a write that this run did not verify."""
    return next(
        (
            key
            for key, decision in context.decisions.items()
            if decision.fill is not FillAction.NONE and key not in context.written
        ),
        None,
    )


def record_unwritten_completions(context: Context, store: StateStore) -> None:
    """Record each module completed with no write, after a run that did every step."""
    for key in context.decisions:
        if key not in context.written:
            _record_completion(key, context, store)
