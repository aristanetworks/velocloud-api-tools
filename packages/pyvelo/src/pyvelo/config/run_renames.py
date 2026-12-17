"""A run's renames: resolved after the claim, then re-keyed in memory until sent."""

from collections.abc import Mapping
from dataclasses import replace
from typing import NamedTuple

from pyvelo.config.execute_context import PendingRename
from pyvelo.config.execute_record import record_rename
from pyvelo.config.flatten import Flat
from pyvelo.config.identity import followed
from pyvelo.config.load import Documents
from pyvelo.config.markers import references
from pyvelo.config.model import ResourceKey
from pyvelo.config.overlay import resource_of
from pyvelo.config.plan import resource_order
from pyvelo.config.read import Observation, Seen
from pyvelo.config.renames import (
    Moved,
    Renames,
    moved_key,
    rekeyed,
    renamed_flat,
    renamed_observation,
    resolve,
)
from pyvelo.config.snapshot import Snapshot
from pyvelo.config.state import ModuleKey, State, StateStore


def _referrers(
    previous: Mapping[ResourceKey, Flat], moved: Moved
) -> dict[ResourceKey, frozenset[ResourceKey]]:
    """The keys of the stored states naming each *moved* resource, by its old key."""
    if not moved:
        return {}
    named = {
        key: references(resource_of(key.kind, flat.leaves))
        for key, flat in previous.items()
    }
    return {
        old: frozenset(k for k, refs in named.items() if old in refs) for old in moved
    }


def _rewritten(
    previous: Mapping[ResourceKey, Flat], moved: Moved
) -> dict[ResourceKey, Flat]:
    return {key: renamed_flat(flat, key.kind, moved) for key, flat in previous.items()}


class RenameError(ValueError):
    """The renames the files state refuse the run, one reason per line."""


def resolved(
    documents: Documents, state: State, store: StateStore, snapshot: Snapshot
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
    referrers = _referrers(state.previous, shown)
    rewritten = _rewritten(
        {k: state.previous[k] for keys in referrers.values() for k in keys}, shown
    )
    left = set(shown)
    for old in sorted(shown, key=resource_order):
        left.remove(old)
        record_rename(
            store,
            old,
            shown[old],
            {
                k if k in left else moved_key(k, shown): rewritten[k]
                for k in referrers[old]
            },
        )
    return found


class Rekeyed(NamedTuple):
    """The run's inputs with each moved resource under its new key."""

    state: State
    seen: Seen
    snapshot: Snapshot
    """The snapshot read, plus each object still to rename under its new name too."""
    renaming: dict[ResourceKey, PendingRename]


def rekeyed_run(
    renames: Renames, state: State, seen: Seen, snapshot: Snapshot
) -> Rekeyed:
    """*state*, *seen* and *snapshot* with *renames* made, and the renames to send."""
    moved = renames.moved
    referrers = _referrers(state.previous, moved)
    renaming = {
        new: PendingRename(old, frozenset(moved_key(k, moved) for k in referrers[old]))
        for old, new in moved.items()
        if old in state.ids
    }
    ids = rekeyed(state.ids, moved)
    after = replace(
        state,
        ids=ids,
        previous=_rewritten(rekeyed(state.previous, moved), moved),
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
