"""The state written as each step verifies (terms as in `execute_context`)."""

from collections.abc import Collection, Iterable, Mapping, Sequence
from dataclasses import replace
from typing import Final

from pyvelo.core.json import ABSENT, Json, Value
from pyvelo.manage.compare import (
    FieldChange,
    FieldOutcome,
    ResourceComparison,
    compare_resource,
    same_value,
)
from pyvelo.manage.execute_completion import record_written_completions
from pyvelo.manage.execute_context import (
    Context,
    call_fields,
    comparison_of,
    life_of,
    new_resources,
)
from pyvelo.manage.flatten import FieldPath, Flat, flatten, overlaps, within
from pyvelo.manage.lifecycle import LifecycleError, possible
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.operations import is_create, is_delete, is_rename
from pyvelo.manage.plan import resource_order
from pyvelo.manage.read import Observation, Seen, building_of, observed_flat
from pyvelo.manage.state import (
    StateStore,
    forget,
    state_after,
    taken_at,
    with_changes,
)
from pyvelo.manage.steps import Call, Step, Write, binding_field, holding, source_of
from pyvelo.manage.store_writes import (
    StepKind,
    StoreWrite,
    after_unsent,
    after_verify,
    before_send,
    unstepped,
)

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
    if isinstance(step, Write) and step.resent and key in context.previous:
        context.previous[key] = _resent_as_stored(key, step, context)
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
    record_written_completions(step, last=last, context=context, store=store)


def _resent_as_stored(key: ResourceKey, step: Write, context: Context) -> Flat:
    stored = context.stored.get(key)
    before = {} if stored is None else stored.leaves
    return taken_at(context.previous[key], before, step.resent.keys())


def record_effects(
    later: Sequence[Step],
    context: Context,
    store: StateStore,
    *,
    before: Seen,
    after: Seen,
) -> None:
    """Record each in-sync leaf a *later* rewrite resends that the step changed."""
    for step in later:
        if not isinstance(step, Write) or not step.resent:
            continue
        key = step.resource
        previous = context.previous.get(key)
        if previous is None or key not in before or key not in after:
            continue
        was = observed_flat(before[key]).leaves
        now = observed_flat(after[key]).leaves
        changed = [
            p
            for p in step.resent
            if _same(was, previous.leaves, p) and not _same(was, now, p)
        ]
        if not changed:
            continue
        flat = taken_at(previous, now, changed)
        context.previous[key] = flat
        renaming = context.renaming.get(key)
        store.write_resource(key if renaming is None else renaming.old, flat)


def _same(
    one: Mapping[FieldPath, Json], other: Mapping[FieldPath, Json], path: FieldPath
) -> bool:
    return same_value(one.get(path, ABSENT), other.get(path, ABSENT))


def _released(comparison: ResourceComparison | None) -> tuple[FieldChange, ...]:
    """The released changes: they drop their paths even under a read hold."""
    changes = () if comparison is None else comparison.changes
    return tuple(c for c in changes if c.outcome is FieldOutcome.RELEASED)


def read_back(
    changes: Iterable[FieldChange], found: Observation | None
) -> tuple[FieldChange, ...]:
    """The *changes* to apply whose new value the reading *found* shows."""
    if found is None:
        return ()
    leaves = observed_flat(found).leaves
    return tuple(
        c
        for c in changes
        if c.outcome is FieldOutcome.APPLY
        and not within(c.path, found.held)
        and same_value(leaves.get(c.path, ABSENT), c.desired)
    )


def _settled(
    changes: Sequence[FieldChange], found: Observation | None
) -> set[FieldPath]:
    settled = {c.path for c in changes if c.outcome in _SETTLED}
    return settled | {c.path for c in read_back(changes, found)}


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
