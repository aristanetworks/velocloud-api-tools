"""The objects a run stops managing: out of its state first, then out of the store.

leaving = an object the state holds that `stop_managing` lists; it stays in the VCO.
"""

from collections.abc import Mapping
from dataclasses import dataclass, replace

from pyvelo.manage.flatten import Flat
from pyvelo.manage.identity import Found, Renamed, locate_all
from pyvelo.manage.load import Documents
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.plan import resource_order
from pyvelo.manage.run_renames import referrers_of, rewritten
from pyvelo.manage.snapshot import Snapshot
from pyvelo.manage.state import State
from pyvelo.manage.state_store import Store


class UnfinishedError(ValueError):
    """Listed objects whose creates have not finished, one per line."""


@dataclass(frozen=True)
class Leaving:
    """The objects a run stops managing, and the state it plans on without them."""

    state: State
    referrers: Mapping[ResourceKey, Mapping[ResourceKey, Flat]]
    """Per leaving object, the values naming it, with the name the VCO now shows."""

    @property
    def keys(self) -> tuple[ResourceKey, ...]:
        """The leaving objects, in order."""
        return tuple(self.referrers)

    def forget_in(self, store: Store) -> None:
        """Forget each leaving object in *store*, which then agrees with `state`."""
        for key, values in self.referrers.items():
            store.forget(key, values)


def _unfinished(key: ResourceKey) -> str:
    return (
        f"{key.label}: its create has not finished; apply the files that state it, or"
        " list it under retire to delete it"
    )


def leaving(documents: Documents, state: State, snapshot: Snapshot) -> Leaving:
    """What the run stops managing; an unfinished create raises `UnfinishedError`.

    An unfinished create whose object is gone or replaced has nothing left to finish.
    """
    listed = documents.target.stop_managing.keys() & state.ids.keys()
    keys = sorted(listed, key=resource_order)
    located = locate_all(keys, snapshot, state.ids)
    if unfinished := [
        key
        for key in keys
        if key in state.unfinished and isinstance(located[key], Found | Renamed)
    ]:
        raise UnfinishedError("\n".join(map(_unfinished, unfinished)))
    rest = state.without(listed)
    shown = {
        key: ResourceKey(key.kind, found.new)
        for key, found in located.items()
        if isinstance(found, Renamed)
    }
    named = referrers_of(rest.previous, shown)
    values = rewritten(
        {k: rest.previous[k] for found in named.values() for k in found}, shown
    )
    return Leaving(
        replace(rest, previous={**rest.previous, **values}),
        {key: {k: values[k] for k in named.get(key, ())} for key in keys},
    )
