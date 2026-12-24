"""Legend for the stored state.

applied = commit last applied; ids = VCO IDs the engine created;
pending = a create sent, ID not yet known; previous = last applied leaves;
building = a new resource's reading so far; sending = the step in flight;
completed = the profile modules the engine completed with a release's fill.
"""

from collections.abc import Callable, Collection, Iterable, Mapping
from dataclasses import dataclass, field, replace
from datetime import date
from typing import Final, NamedTuple, Protocol

from pyvelo.core.json import Absent, Json, same_json
from pyvelo.manage.compare import FieldChange
from pyvelo.manage.flatten import FieldPath, Flat, within
from pyvelo.manage.model import ResourceKey
from pyvelo.wire.fills import FilledModule


class StateError(ValueError):
    """State that is refused: a malformed file, or a change that breaks a rule."""


class StateSaveError(StateError):
    """A save that failed, or a write after one."""


@dataclass(frozen=True)
class Sending:
    """The fields a step writes and the leaves it intends there."""

    fields: frozenset[FieldPath]
    leaves: Mapping[FieldPath, Json]


@dataclass(frozen=True)
class Building:
    """The reading of a new resource, and the step in flight on it."""

    reading: Mapping[FieldPath, Json]
    sending: Sending | None = None


class ModuleKey(NamedTuple):
    """One module of one resource."""

    resource: ResourceKey
    module: FilledModule

    @property
    def label(self) -> str:
        """The resource's label and the module, as a line of the state names them."""
        return f"{self.resource.label} {self.module}"


class Completion(NamedTuple):
    """The release whose fill completed a module, the day it did, and which fill."""

    release: str
    on: date
    fill_captured: date | None
    """The `captured` day of the fill completed; None on records older than it."""


@dataclass(frozen=True)
class State:
    """Everything the store holds for one target."""

    applied: str | None
    ids: Mapping[ResourceKey, int]
    pending: frozenset[ResourceKey]
    previous: Mapping[ResourceKey, Flat]
    building: Mapping[ResourceKey, Building]
    completed: Mapping[ModuleKey, Completion] = field(
        default_factory=dict[ModuleKey, Completion]
    )

    @property
    def engine_created(self) -> frozenset[ResourceKey]:
        """The resources the engine created: those with a recorded ID."""
        return frozenset(self.ids)

    @property
    def created_not_applied(self) -> frozenset[ResourceKey]:
        """The engine-created resources with no previous state recorded."""
        return self.engine_created - self.previous.keys()

    def id_lines(self) -> dict[ResourceKey, int | None]:
        """Each VCO ID, or None for a pending create."""
        return {**self.ids, **dict.fromkeys(self.pending)}

    def contents(self) -> "State":
        """This state without its commit."""
        return replace(self, applied=None)


EMPTY: Final = State(None, {}, frozenset(), {}, {})


def _same_entries[K, V](
    a: Mapping[K, V], b: Mapping[K, V], same: Callable[[V, V], bool]
) -> bool:
    return a.keys() == b.keys() and all(
        value is b[key] or same(value, b[key]) for key, value in a.items()
    )


def _same_leaves(a: Mapping[FieldPath, Json], b: Mapping[FieldPath, Json]) -> bool:
    return a is b or _same_entries(a, b, same_json)


def _same_sending(a: Sending | None, b: Sending | None) -> bool:
    if a is None or b is None:
        return a is b
    return a.fields == b.fields and _same_leaves(a.leaves, b.leaves)


def same_state(a: State, b: State) -> bool:
    """Whether *a* and *b* hold the same, their values compared by `same_json`."""
    return (
        a.applied == b.applied
        and a.ids == b.ids
        and a.pending == b.pending
        and a.completed == b.completed
        and _same_entries(
            a.previous, b.previous, lambda x, y: _same_leaves(x.leaves, y.leaves)
        )
        and _same_entries(
            a.building,
            b.building,
            lambda x, y: (
                _same_leaves(x.reading, y.reading)
                and _same_sending(x.sending, y.sending)
            ),
        )
    )


class StateStore(Protocol):
    """Where a target's state lives."""

    @property
    def changes(self) -> int:
        """How many writes changed what is stored."""
        ...

    def load(self) -> State:
        """The stored state, or `EMPTY`."""
        ...

    def id_lines(self) -> Mapping[ResourceKey, int | None]:
        """The ids lines: a VCO ID, or None for a pending create."""
        ...

    def set_pending(self, key: ResourceKey) -> None:
        """Record a create about to be sent."""
        ...

    def set_id(self, key: ResourceKey, vco_id: int) -> None:
        """Record the ID the VCO gave *key*."""
        ...

    def drop_id(self, key: ResourceKey) -> None:
        """Forget *key*'s ID or pending line."""
        ...

    def write_resource(self, key: ResourceKey, flat: Flat) -> None:
        """Replace *key*'s state."""
        ...

    def drop_resource(self, key: ResourceKey) -> None:
        """Remove *key*'s state."""
        ...

    def write_building(self, key: ResourceKey, building: Building) -> None:
        """Replace *key*'s building files."""
        ...

    def drop_building(self, key: ResourceKey) -> None:
        """Remove *key*'s building files."""
        ...

    def set_applied(self, commit: str) -> None:
        """Record the commit last applied."""
        ...

    def set_completed(self, key: ModuleKey, completion: Completion) -> None:
        """Record that the engine completed *key*."""
        ...

    def drop_completed(self, key: ResourceKey) -> None:
        """Forget every module of *key* recorded complete."""
        ...

    def rename(self, old: ResourceKey, new: ResourceKey) -> None:
        """Move *old*'s ids line, files and completed lines to *new*, of its kind."""
        ...


def forget(store: StateStore, key: ResourceKey) -> None:
    """Drop *key*'s completed lines, building files, state, then its ids line."""
    store.drop_completed(key)
    store.drop_building(key)
    store.drop_resource(key)
    store.drop_id(key)


def state_after(
    previous: Flat | None, desired: Flat, held: Collection[FieldPath]
) -> Flat:
    """Desired leaves outside *held* paths, plus previous leaves under them."""
    leaves = {
        path: value for path, value in desired.leaves.items() if not within(path, held)
    }
    if previous is not None:
        leaves.update(
            (path, value)
            for path, value in previous.leaves.items()
            if within(path, held)
        )
    return Flat(leaves, frozenset())


def taken_at(
    flat: Flat, source: Mapping[FieldPath, Json], paths: Collection[FieldPath]
) -> Flat:
    """*flat* with each of *paths* as *source* holds it; a path *source* lacks drops."""
    leaves = {p: v for p, v in flat.leaves.items() if p not in paths}
    leaves |= {p: source[p] for p in paths if p in source}
    return Flat(leaves, flat.fixed)


def with_changes(previous: Flat, changes: Iterable[FieldChange]) -> Flat:
    """*previous* with each change's path set to its desired value; absent removes."""
    leaves = dict(previous.leaves)
    for change in changes:
        if isinstance(change.desired, Absent):
            leaves.pop(change.path, None)
        else:
            leaves[change.path] = change.desired
    return Flat(leaves, previous.fixed)
