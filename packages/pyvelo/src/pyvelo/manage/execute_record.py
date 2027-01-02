"""The state written as each step verifies (terms as in `execute_context`)."""

from collections.abc import Collection, Iterable, Mapping, Sequence
from dataclasses import replace
from typing import Final

from pyvelo.core.json import ABSENT, Value
from pyvelo.manage.compare import (
    FieldChange,
    FieldOutcome,
    ResourceComparison,
    compare_resource,
    same_at,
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
from pyvelo.manage.model import Edge, Profile, ResourceKey
from pyvelo.manage.operations import is_create, is_delete, is_rename
from pyvelo.manage.plan import resource_order
from pyvelo.manage.profile_effects import (
    EdgeEffect,
    effects_of_write,
    landing,
    record_landing,
)
from pyvelo.manage.read import Observation, Seen, building_of, observed_flat
from pyvelo.manage.snapshot import Snapshot
from pyvelo.manage.state import Building, has_line, state_after, taken_at, with_changes
from pyvelo.manage.state_store import Store
from pyvelo.manage.steps import Call, Step, Write, holding_field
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
        if (
            change.outcome is not FieldOutcome.APPLY
            or holding_field(key.kind, change.path, holds) is not None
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


def _drop(key: ResourceKey, context: Context, store: Store) -> None:
    store.forget(key)
    _ = context.previous.pop(key, None)


def _record(
    key: ResourceKey,
    flat: Flat,
    context: Context,
    store: Store,
    rest: Building | None,
) -> None:
    store.record(key, flat, rest=rest)
    context.previous[key] = flat


def _carry_out(  # noqa: PLR0913 (the write, its resource and what it records)
    write: StoreWrite,
    key: ResourceKey,
    context: Context,
    store: Store,
    *,
    held: Collection[FieldPath],
    changes: Sequence[FieldChange],
    rest: Building | None,
) -> None:
    desired = context.desired.get(key)
    if write is StoreWrite.FORGET:
        _drop(key, context, store)
    elif write is StoreWrite.RECORD_CHANGES:
        flat = with_changes(context.previous[key], changes)
        _record(key, flat, context, store, rest)
    elif write is not StoreWrite.NOTHING:
        if desired is None:
            message = f"{key.label}: {write} needs the files to state it"
            raise LifecycleError(message)
        previous = (
            None if write is StoreWrite.RECORD_WHOLE else context.previous.get(key)
        )
        after = state_after(previous, flatten(desired), held)
        _record(key, with_changes(after, changes), context, store, rest)


def _kind(step: Step) -> StepKind:
    if not isinstance(step, Call):
        return StepKind.IN_BETWEEN if step.stage == "keeps" else StepKind.WRITE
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


def _record_renaming(key: ResourceKey, context: Context, store: Store) -> None:
    if key not in context.renaming:
        return
    renaming = context.renaming.pop(key)
    # A referrer that the run deleted before the rename is no longer recorded.
    referrers = {
        context.renaming[k].old if k in context.renaming else k: context.previous[k]
        for k in renaming.referrers
        if k in context.previous
    }
    store.rename(renaming.old, key, referrers)


def record_step(  # noqa: PLR0913 (the step, where it is and what it leaves)
    step: Step,
    *,
    last: bool,
    context: Context,
    store: Store,
    observations: Seen,
    earlier: Building | None = None,
) -> None:
    """Write the state a verified *step* leaves; *last* for its resource's last.

    *earlier* is what waited in the store before *step*, the first of two writes.
    """
    key = step.resource
    comparison = comparison_of(context, key)
    life = life_of(context, key, comparison)
    kind = _kind(step)
    write = possible(after_verify(life, kind, last=last), key)
    if kind is StepKind.RENAME:
        _record_renaming(key, context, store)
    lines = store.id_lines()
    for other in sorted(new_resources(context), key=resource_order):
        made = other in observations and has_line(other, lines)
        if made and not (last and other == key):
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
        rest=earlier if kind is StepKind.IN_BETWEEN else waiting(key, context, store),
    )
    record_written_completions(step, last=last, context=context, store=store)


def _resent_as_stored(key: ResourceKey, step: Write, context: Context) -> Flat:
    stored = context.stored.get(key)
    before = {} if stored is None else stored.leaves
    return taken_at(context.previous[key], before, step.resent.keys())


def _stored_as(key: ResourceKey, context: Context) -> ResourceKey:
    """The key the store has *key* under: the old one until its rename is verified."""
    renaming = context.renaming.get(key)
    return key if renaming is None else renaming.old


def waiting(key: ResourceKey, context: Context, store: Store) -> Building | None:
    """What an edge on record still has to record of an earlier write."""
    if key.kind != "Edge" or key not in context.previous:
        return None
    return store.building(_stored_as(key, context))


def store_profile_effects(
    step: Write,
    value: Profile | Edge | None,
    fetched: Snapshot,
    context: Context,
    store: Store,
) -> Mapping[ResourceKey, EdgeEffect]:
    """Store what *step*, about to be sent, does to the edges of its profile, if any."""
    if not isinstance(value, Profile) or step.source != "deviceSettings":
        return {}
    effects = effects_of_write(
        step.resource,
        value,
        fetched,
        context.previous,
        lambda edge: waiting(edge, context, store),
    )
    for key, effect in effects.items():
        store.write_building(_stored_as(key, context), effect.entry)
    return effects


def drop_profile_effects(
    effects: Mapping[ResourceKey, EdgeEffect], context: Context, store: Store
) -> None:
    """Put back each edge's entry as it was before a write that was not made."""
    for key, effect in effects.items():
        if effect.earlier is None:
            store.drop_building(_stored_as(key, context))
        else:
            store.write_building(_stored_as(key, context), effect.earlier)


def record_profile_effects(
    effects: Mapping[ResourceKey, EdgeEffect],
    context: Context,
    store: Store,
    *,
    after: Seen,
) -> None:
    """Record what a verified profile's write did to its edges, as *after* shows it."""
    for key, (entry, _) in effects.items():
        stored_as, found = _stored_as(key, context), after.get(key)
        if found is None:
            store.drop_building(stored_as)
            continue
        context.previous[key] = record_landing(
            store,
            stored_as,
            context.previous[key],
            entry,
            landing(entry, found, after),
        )


def record_effects(
    later: Sequence[Step],
    context: Context,
    store: Store,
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
            if same_at(p, was, previous.leaves) and not same_at(p, was, now)
        ]
        if not changed:
            continue
        flat = taken_at(previous, now, changed)
        context.previous[key] = flat
        rest = waiting(key, context, store)
        store.record(_stored_as(key, context), flat, rest=rest)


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
        previous = context.previous.get(key)
        again = compare_resource(
            key,
            previous,
            flatten(desired),
            observed_flat(found),
            unfinished=previous is None,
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
    store: Store,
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
            rest=waiting(key, context, store),
        )
