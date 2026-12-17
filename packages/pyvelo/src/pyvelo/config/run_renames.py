"""A run's renames: resolved after the claim, then re-keyed in memory until sent."""

from collections.abc import Mapping
from dataclasses import replace
from typing import NamedTuple

from pyvelo.config.execute_context import Renaming
from pyvelo.config.execute_record import record_rename
from pyvelo.config.flatten import Flat
from pyvelo.config.identity import Renamed, followed, locate_all
from pyvelo.config.load import Documents
from pyvelo.config.model import ResourceKey
from pyvelo.config.plan import resource_order
from pyvelo.config.read import Seen
from pyvelo.config.renames import (
    Moved,
    Renames,
    rekeyed,
    renamed_flat,
    renamed_observation,
    resolve,
)
from pyvelo.config.snapshot import Snapshot
from pyvelo.config.state import ModuleKey, State, StateStore


def _referrers(
    previous: Mapping[ResourceKey, Flat], moved: Moved
) -> dict[ResourceKey, Flat]:
    """Each stored state naming a *moved* resource, with those references rewritten."""
    found: dict[ResourceKey, Flat] = {}
    for key, flat in previous.items():
        rewritten = renamed_flat(flat, key.kind, moved)
        if rewritten != flat:
            found[key] = rewritten
    return found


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
    located = locate_all(found.moved, snapshot, state.ids)
    previous = dict(state.previous)
    for old in sorted(found.moved, key=resource_order):
        new = found.moved[old]
        if located[old] == Renamed(old.name, new.name):
            moved = {old: new}
            referrers = _referrers(previous, moved)
            record_rename(store, old, new, referrers)
            previous = rekeyed(previous, moved) | referrers
    return found


class Rekeyed(NamedTuple):
    """The run's inputs with each moved resource under its new key."""

    state: State
    seen: Seen
    snapshot: Snapshot
    """The snapshot read, plus each object still to rename under its new name too."""
    renaming: dict[ResourceKey, Renaming]


def rekeyed_run(
    renames: Renames, state: State, seen: Seen, snapshot: Snapshot
) -> Rekeyed:
    """*state*, *seen* and *snapshot* with *renames* made, and the renames to send."""
    moved = renames.moved
    renaming = {
        new: Renaming(
            old,
            frozenset(moved.get(k, k) for k in _referrers(state.previous, {old: new})),
        )
        for old, new in moved.items()
        if old in state.ids
    }
    ids = rekeyed(state.ids, moved)
    after = replace(
        state,
        ids=ids,
        previous={
            key: renamed_flat(flat, key.kind, moved)
            for key, flat in rekeyed(state.previous, moved).items()
        },
        building=rekeyed(state.building, moved),
        completed={
            ModuleKey(moved.get(m.resource, m.resource), m.module): done
            for m, done in state.completed.items()
        },
    )
    observations = {
        key: renamed_observation(found, moved)
        for key, found in rekeyed(seen, moved).items()
    }
    return Rekeyed(after, observations, followed(snapshot, ids), renaming)
