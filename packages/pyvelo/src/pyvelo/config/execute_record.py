"""The state written as each step verifies (terms as in `execute_context`)."""

from collections.abc import Collection, Mapping, Sequence
from dataclasses import replace
from typing import Final

from pyvelo.config.compare import (
    FieldChange,
    FieldOutcome,
    ResourceComparison,
    compare_resource,
    same_value,
)
from pyvelo.config.execute_completion import record_written_completions
from pyvelo.config.execute_context import (
    Context,
    call_fields,
    comparison_of,
    life_of,
    new_resources,
)
from pyvelo.config.flatten import FieldPath, Flat, flatten, overlaps, within
from pyvelo.config.lifecycle import LifecycleError, possible
from pyvelo.config.model import ResourceKey
from pyvelo.config.operations import is_create, is_delete, is_rename
from pyvelo.config.plan import resource_order
from pyvelo.config.read import Observation, Seen, building_of, observed_flat
from pyvelo.config.state import (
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
from pyvelo.core.json import ABSENT, Value

_SETTLED: Final = frozenset({FieldOutcome.CONVERGED, FieldOutcome.RELEASED})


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
    if is_rename(step.operation):
        return StepKind.RENAME
    return StepKind.DELETE if is_delete(step.operation) else StepKind.CALL


def store_write_before(step: Step, context: Context) -> StoreWrite:
    """What the store gets before *step* is sent."""
    key = step.resource
    life = life_of(context, key, comparison_of(context, key))
    return possible(before_send(life, _kind(step)), key)


def store_write_unsent(step: Step, context: Context) -> StoreWrite:
    """What the store gets when *step* failed with nothing sent."""
    key = step.resource
    life = life_of(context, key, comparison_of(context, key))
    return possible(after_unsent(life, _kind(step)), key)


_RECORDS: Final = frozenset({StoreWrite.RECORD_WHOLE, StoreWrite.RECORD_AFTER})


def record_rename(
    store: StateStore,
    old: ResourceKey,
    new: ResourceKey,
    referrers: Mapping[ResourceKey, Flat],
) -> None:
    """Move *old*'s stored state to *new*, then store each rewritten referrer."""
    store.rename(old, new)
    for key in sorted(referrers, key=resource_order):
        store.write_resource(key, referrers[key])


def _record_renaming(key: ResourceKey, context: Context, store: StateStore) -> None:
    if key not in context.renaming:
        return
    renaming = context.renaming.pop(key)
    referrers = {
        context.renaming[k].old if k in context.renaming else k: context.previous[k]
        for k in renaming.referrers
    }
    record_rename(store, renaming.old, key, referrers)


def record_step(
    step: Step, *, last: bool, context: Context, store: StateStore, observations: Seen
) -> None:
    """Write the state a verified *step* leaves; *last* for its resource's last."""
    key = step.resource
    comparison = comparison_of(context, key)
    life = life_of(context, key, comparison)
    kind = _kind(step)
    write = possible(after_verify(life, kind, last=last), key)
    if kind is StepKind.RENAME:
        _record_renaming(key, context, store)
    for other in sorted(new_resources(context), key=resource_order):
        if other in observations and not (last and other == key):
            store.write_building(other, building_of(observations[other]))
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
    if isinstance(step, Write) and step.resent and key in context.previous:
        _restore(key, step, context)
    _carry_out(
        write,
        key,
        context,
        store,
        held=_held(context, key, comparison) if write in _RECORDS else (),
        changes=changes,
    )
    record_written_completions(step, last=last, context=context, store=store)


def _restore(key: ResourceKey, step: Write, context: Context) -> None:
    stored = context.stored.get(key)
    before = {} if stored is None else stored.leaves
    leaves = {
        p: v for p, v in context.previous[key].leaves.items() if p not in step.resent
    }
    leaves |= {p: before[p] for p in step.resent if p in before}
    context.previous[key] = replace(context.previous[key], leaves=leaves)


def record_effects(
    later: Sequence[Step], context: Context, store: StateStore, observations: Seen
) -> None:
    """Record what a verified step did to the leaves each *later* rewrite resends."""
    for step in later:
        if not isinstance(step, Write) or not step.resent:
            continue
        key = step.resource
        previous, found = context.previous.get(key), observations.get(key)
        if previous is None or found is None:
            continue
        now = observed_flat(found).leaves
        leaves = {p: v for p, v in previous.leaves.items() if p not in step.resent}
        leaves |= {p: now[p] for p in step.resent if p in now}
        if leaves != previous.leaves:
            _record(key, replace(previous, leaves=leaves), context, store)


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


def _kept(change: FieldChange, stored: Flat | None) -> Value:
    """The last applied value at *change*'s path as the run found it stored."""
    return change.previous if stored is None else stored.leaves.get(change.path, ABSENT)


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
    stored = context.stored.get(key)
    return tuple(
        replace(c, desired=_kept(c, stored))
        for c in applied
        if any(overlaps(c.path, other) for other in open_)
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
        life = life_of(context, key, comparison)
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
