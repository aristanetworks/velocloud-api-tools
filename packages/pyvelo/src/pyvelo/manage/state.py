"""Legend for the stored state.

applied = commit last applied; ids = the VCO ID of each resource;
pending = a create sent, ID not yet known; previous = last applied leaves;
unfinished = a create with an ID but no applied leaves yet;
claimed = an unfinished create whose ID was found only by its name;
building = a resource's reading before the step in flight, kept for a new resource,
    for the first write of a hub swap, and for an edge whose VLANs the write of its
    profile changes; sending = the step in flight, for such an edge what it does there;
completed = the profile modules the engine completed with a release's fill;
enterprise = the logical ID of the enterprise the state belongs to.
"""

import uuid
from collections.abc import Callable, Collection, Container, Iterable, Mapping
from dataclasses import dataclass, field, replace
from datetime import date
from typing import Final, NamedTuple, final

from pyvelo.core.json import Absent, same_json
from pyvelo.manage.compare import FieldChange
from pyvelo.manage.flatten import FieldPath, Flat, Leaves, within
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.ownership import Kind
from pyvelo.wire.fills import FilledModule


class StateError(ValueError):
    """State that is refused: a malformed file, or a change that breaks a rule."""


@final
class StateSaveError(StateError):
    """A save that failed, or a write after one."""

    def __init__(self, reason: str, what: str = "the state could not be saved") -> None:
        """Say *what* went wrong, then the *reason*, which is also kept apart."""
        super().__init__(f"{what}: {reason}")
        self.reason = reason


@dataclass(frozen=True)
class Sending:
    """The fields a step writes and the leaves it intends there."""

    fields: frozenset[FieldPath]
    leaves: Leaves


@dataclass(frozen=True)
class Building:
    """The reading of a resource, and the step in flight on it."""

    reading: Leaves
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


def less[K, V](held: Mapping[K, V], keys: Container[K]) -> dict[K, V]:
    """*held* without its entries for *keys*."""
    return {key: value for key, value in held.items() if key not in keys}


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
    enterprise: uuid.UUID | None = None
    unfinished: frozenset[ResourceKey] = frozenset()
    claimed: frozenset[ResourceKey] = frozenset()

    def id_lines(self) -> dict[ResourceKey, int | None]:
        """Each VCO ID, or None for a pending create."""
        return {**self.ids, **dict.fromkeys(self.pending)}

    def contents(self) -> "State":
        """This state without its commit and its enterprise."""
        return replace(self, applied=None, enterprise=None)

    def without(self, keys: Collection[ResourceKey]) -> "State":
        """This state with nothing held for *keys*."""
        return replace(
            self,
            ids=less(self.ids, keys),
            pending=self.pending.difference(keys),
            previous=less(self.previous, keys),
            building=less(self.building, keys),
            completed={
                m: done for m, done in self.completed.items() if m.resource not in keys
            },
            unfinished=self.unfinished.difference(keys),
            claimed=self.claimed.difference(keys),
        )


EMPTY: Final = State(None, {}, frozenset(), {}, {})


NO_LINE: Final = "no ID line"
"""Why something held for a resource with neither an ID nor a pending create fails."""


def has_line(key: ResourceKey, lines: Container[ResourceKey]) -> bool:
    """Whether *lines*, the resources with an ID or a pending create, include *key*."""
    return key in lines


def unfinished_fault(
    key: ResourceKey, *, ids: Container[ResourceKey], recorded: Container[ResourceKey]
) -> str | None:
    """Why *key* cannot be marked unfinished or claimed, if it cannot.

    *ids* = the resources with an ID; *recorded* = those with recorded values.
    """
    if key not in ids:
        return "marked unfinished or claimed, but it has no ID"
    if key in recorded:
        return "marked unfinished or claimed, but it has recorded values"
    return None


def is_completable(key: ModuleKey) -> bool:
    """Whether a completion of *key* may be recorded: only a profile's module."""
    return key.resource.kind == "Profile"


class SharedId(NamedTuple):
    """A VCO ID given to *key* that *holder*, of its kind, already has."""

    key: ResourceKey
    vco_id: int
    holder: ResourceKey

    @property
    def reason(self) -> str:
        """Why *key* cannot have the ID."""
        return f"{self.vco_id} is already the ID of {self.holder.label}"


def shared_id(ids: Iterable[tuple[ResourceKey, int]]) -> SharedId | None:
    """The first of *ids* that an earlier resource of the same kind has, if any."""
    holders = dict[tuple[Kind, int], ResourceKey]()
    for key, vco_id in ids:
        holder = holders.setdefault((key.kind, vco_id), key)
        if holder != key:
            return SharedId(key, vco_id, holder)
    return None


def _same_entries[K, V](
    a: Mapping[K, V], b: Mapping[K, V], same: Callable[[V, V], bool]
) -> bool:
    return a.keys() == b.keys() and all(
        value is b[key] or same(value, b[key]) for key, value in a.items()
    )


def _same_leaves(a: Leaves, b: Leaves) -> bool:
    return a is b or _same_entries(a, b, same_json)


def _same_sending(a: Sending | None, b: Sending | None) -> bool:
    if a is None or b is None:
        return a is b
    return a.fields == b.fields and _same_leaves(a.leaves, b.leaves)


def same_state(a: State, b: State) -> bool:
    """Whether *a* and *b* hold the same, their values compared by `same_json`."""
    return (
        a.applied == b.applied
        and a.enterprise == b.enterprise
        and a.ids == b.ids
        and a.pending == b.pending
        and a.unfinished == b.unfinished
        and a.claimed == b.claimed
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


def lacks_enterprise(state: State) -> bool:
    """Whether *state* holds something but not which enterprise it belongs to."""
    return state.enterprise is None and not same_state(state, EMPTY)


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


def taken_at(flat: Flat, source: Leaves, paths: Collection[FieldPath]) -> Flat:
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
