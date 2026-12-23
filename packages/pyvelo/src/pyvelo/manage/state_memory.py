"""A target's state held in memory, for a run that keeps nothing afterwards."""

from collections.abc import Mapping
from typing import final

from pyvelo.manage.flatten import Flat
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.state import Building, Completion, ModuleKey, State
from pyvelo.manage.state_rename import moved_completions


@final
class MemoryStore:
    """The `StateStore` of objects read from the VCO, as if last applied that way."""

    def __init__(
        self, ids: Mapping[ResourceKey, int], previous: Mapping[ResourceKey, Flat]
    ) -> None:
        """Hold each object's VCO ID and its reading."""
        self._ids: dict[ResourceKey, int | None] = dict(ids)
        self._previous = {key: _leaves(flat) for key, flat in previous.items()}
        self._building: dict[ResourceKey, Building] = {}
        self._completed: dict[ModuleKey, Completion] = {}
        self._applied: str | None = None
        self._changes = 0

    @property
    def changes(self) -> int:
        """How many writes were made."""
        return self._changes

    def load(self) -> State:
        """The state held."""
        return State(
            self._applied,
            {key: number for key, number in self._ids.items() if number is not None},
            frozenset(key for key, number in self._ids.items() if number is None),
            dict(self._previous),
            dict(self._building),
            dict(self._completed),
        )

    def id_lines(self) -> Mapping[ResourceKey, int | None]:
        """Each VCO ID, or None for a pending create."""
        return dict(self._ids)

    def set_pending(self, key: ResourceKey) -> None:
        """Record a create about to be sent."""
        self._changes += 1
        self._ids[key] = None

    def set_id(self, key: ResourceKey, vco_id: int) -> None:
        """Record the ID the VCO gave *key*."""
        self._changes += 1
        self._ids[key] = vco_id

    def drop_id(self, key: ResourceKey) -> None:
        """Forget *key*'s ID or pending line."""
        self._changes += 1
        _ = self._ids.pop(key, None)

    def write_resource(self, key: ResourceKey, flat: Flat) -> None:
        """Replace *key*'s state."""
        self._changes += 1
        self._previous[key] = _leaves(flat)

    def drop_resource(self, key: ResourceKey) -> None:
        """Remove *key*'s state."""
        self._changes += 1
        _ = self._previous.pop(key, None)

    def write_building(self, key: ResourceKey, building: Building) -> None:
        """Replace *key*'s reading so far."""
        self._changes += 1
        self._building[key] = building

    def drop_building(self, key: ResourceKey) -> None:
        """Remove *key*'s reading so far."""
        self._changes += 1
        _ = self._building.pop(key, None)

    def set_applied(self, commit: str) -> None:
        """Record the commit last applied."""
        self._changes += 1
        self._applied = commit

    def set_completed(self, key: ModuleKey, completion: Completion) -> None:
        """Record that the engine completed *key*."""
        self._changes += 1
        self._completed[key] = completion

    def drop_completed(self, key: ResourceKey) -> None:
        """Forget every module of *key* recorded complete."""
        self._changes += 1
        self._completed = {
            k: v for k, v in self._completed.items() if k.resource != key
        }

    def rename(self, old: ResourceKey, new: ResourceKey) -> None:
        """Move what is held for *old* to *new*, of its kind."""
        self._changes += 1
        _move(self._ids, old, new)
        _move(self._previous, old, new)
        _move(self._building, old, new)
        self._completed |= moved_completions(self._completed, old, new)
        self.drop_completed(old)


def _leaves(flat: Flat) -> Flat:
    """*flat* as a state folder keeps it: its values only."""
    return Flat(flat.leaves, frozenset())


def _move[V](held: dict[ResourceKey, V], old: ResourceKey, new: ResourceKey) -> None:
    if old in held:
        held[new] = held.pop(old)
