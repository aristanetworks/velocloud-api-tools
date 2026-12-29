"""A run's renames: resolved after the claim, then re-keyed in memory until sent."""

from collections.abc import Mapping
from dataclasses import replace
from typing import NamedTuple

from pyvelo.manage.execute_context import PendingRename
from pyvelo.manage.flatten import Flat
from pyvelo.manage.identity import followed
from pyvelo.manage.load import Documents
from pyvelo.manage.markers import references
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.plan import resource_order
from pyvelo.manage.read import Observation, Seen
from pyvelo.manage.recorded_ports import recorded_resource
from pyvelo.manage.renames import (
    Moved,
    Renames,
    moved_key,
    rekeyed,
    renamed_flat,
    renamed_observation,
    resolve,
)
from pyvelo.manage.snapshot import Snapshot
from pyvelo.manage.state import ModuleKey, State
from pyvelo.manage.state_store import Store


class Referrers(NamedTuple):
    """The stored states that name moved resources."""

    keys: Mapping[ResourceKey, frozenset[ResourceKey]]
    """Per moved resource, by its old key, the keys of the states naming it."""
    values: Mapping[ResourceKey, Flat]
    """Those states, naming the new keys."""


def referrers_of(previous: Mapping[ResourceKey, Flat], moved: Moved) -> Referrers:
    """The states in *previous* that name a *moved* resource."""
    if not moved:
        return Referrers({}, {})
    named = {
        key: references(recorded_resource(key.kind, flat))
        for key, flat in previous.items()
    }
    return Referrers(
        {
            old: frozenset(k for k, refs in named.items() if old in refs)
            for old in moved
        },
        {
            key: renamed_flat(previous[key], key.kind, moved)
            for key, refs in named.items()
            if refs & moved.keys()
        },
    )


class RenameError(ValueError):
    """The renames the files state refuse the run, one reason per line."""


def resolved(
    documents: Documents, state: State, store: Store, snapshot: Snapshot
) -> Renames:
    """The files' renames; call it before the forget. Refusals raise `RenameError`.

    A rename the VCO already shows (its answer was lost) is recorded in the store.
    """
    found = resolve(documents, state, snapshot)
    if isinstance(found, tuple):
        raise RenameError("\n".join(found))
    shown = {old: new for old, new in found.moved.items() if new in found.shown}
    if not shown:
        return found
    referrers = referrers_of(state.previous, shown)
    left = set(shown)
    for old in sorted(shown, key=resource_order):
        left.remove(old)
        store.rename(
            old,
            shown[old],
            {
                k if k in left else moved_key(k, shown): referrers.values[k]
                for k in referrers.keys[old]
            },
        )
    return found


class Rekeyed(NamedTuple):
    """The run's inputs with each moved resource under its new key."""

    state: State
    seen: Seen
    snapshot: Snapshot
    """The snapshot read, with each object still to rename under its new name."""
    renaming: dict[ResourceKey, PendingRename]


def rekeyed_run(
    renames: Renames, state: State, seen: Seen, snapshot: Snapshot
) -> Rekeyed:
    """*state*, *seen* and *snapshot* with *renames* made, and the renames to send."""
    moved = renames.moved
    referrers = referrers_of(state.previous, moved)
    renaming = {
        new: PendingRename(
            old, frozenset(moved_key(k, moved) for k in referrers.keys[old])
        )
        for old, new in moved.items()
        if old in state.ids
    }
    ids = rekeyed(state.ids, moved)
    after = replace(
        state,
        ids=ids,
        previous=rekeyed({**state.previous, **referrers.values}, moved),
        building=rekeyed(state.building, moved),
        completed={
            ModuleKey(moved_key(m.resource, moved), m.module): done
            for m, done in state.completed.items()
        },
    )
    return Rekeyed(after, rekeyed_seen(seen, moved), followed(snapshot, ids), renaming)


def rekeyed_seen(seen: Seen, moved: Moved) -> dict[ResourceKey, Observation]:
    """*seen* under the moved keys, with references to moved resources re-keyed."""
    return {
        key: renamed_observation(found, moved)
        for key, found in rekeyed(seen, moved).items()
    }
