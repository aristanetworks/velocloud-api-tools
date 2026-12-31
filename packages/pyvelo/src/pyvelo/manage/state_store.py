"""The one holder of a target's state, with every rule about what it may hold.

layer = what keeps the state outside memory; a store without one keeps nothing;
line = a resource's entry among the IDs: its VCO ID, or a pending create.
"""

import json
import uuid
from collections.abc import Callable, Collection, Container, Generator, Mapping
from contextlib import contextmanager
from dataclasses import replace
from types import MappingProxyType
from typing import Final, Protocol, final

from pyvelo.core.json import Json, copy_json, whole
from pyvelo.manage.flatten import FieldPath, Flat, Leaves, render_path
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.state import (
    EMPTY,
    NO_LINE,
    Building,
    Completion,
    ModuleKey,
    Sending,
    State,
    StateError,
    StateSaveError,
    has_line,
    is_completable,
    lacks_enterprise,
    less,
    same_state,
    shared_id,
    unfinished_fault,
)
from pyvelo.manage.state_text import check_key
from pyvelo.wire.fills import FILLED_MODULES

_NO_REFERRERS: Final[Mapping[ResourceKey, Flat]] = MappingProxyType({})


class Layer(Protocol):
    """Where a store's state is kept outside memory."""

    def save(self, before: State, after: State) -> None:
        """Keep *after* in place of *before*, whole or not at all."""
        ...


@contextmanager
def saving() -> Generator[None]:
    """Raise a disk error inside it as a `StateSaveError`."""
    try:
        yield
    except OSError as error:
        raise StateSaveError(str(error)) from error


@contextmanager
def refusals_as_failed_saves() -> Generator[None]:
    """Raise a store refusal inside it as a failed save: steps may have been sent."""
    try:
        yield
    except StateSaveError:
        raise
    except StateError as error:
        raise StateSaveError(str(error)) from error


@final
class Store:
    """A target's state; each operation is saved first, then held."""

    def __init__(self, state: State = EMPTY, layer: Layer | None = None) -> None:
        """Start from *state*, which *layer* already holds."""
        _check_state(state)
        self._state = _mapped(state, _stored_leaves)
        self._saved = self._state
        self._layer = layer
        self._failure: str | None = None

    @property
    def state(self) -> State:
        """A copy of what is held."""
        return _mapped(self._state, _copied_leaves)

    def id_lines(self) -> Mapping[ResourceKey, int | None]:
        """Each VCO ID, or None for a pending create."""
        return self._state.id_lines()

    def assign_enterprise(self, enterprise: uuid.UUID) -> None:
        """Make this the state of *enterprise*; refuse the state of another.

        It is saved with the next change, not by itself.
        """
        if self._state.enterprise not in (None, enterprise):
            raise StateError(
                "this state belongs to another enterprise; to configure this one, give"
                " the target a new name and start with empty state"
            )
        self._state = replace(self._state, enterprise=enterprise)

    def set_pending(self, key: ResourceKey) -> None:
        """Record a create about to be sent."""
        self._change(lambda state: _with_pending(state, key))

    def drop_pending(self, key: ResourceKey) -> None:
        """Forget *key* if it is a pending create."""
        self._change(
            lambda state: state.without((key,)) if key in state.pending else state
        )

    def set_id(self, key: ResourceKey, vco_id: int) -> None:
        """Record the ID the VCO gave *key*, whose create is now unfinished.

        A resource that already has an ID or values keeps its mark, or its lack of one.
        """
        self._change(lambda state: _with_id(state, key, vco_id))

    def claim(self, key: ResourceKey, vco_id: int) -> None:
        """Record the ID found by name for *key*, whose create's answer was lost."""
        self._change(lambda state: _with_claim(state, key, vco_id))

    def building(self, key: ResourceKey) -> Building | None:
        """A copy of *key*'s reading so far and its step in flight, if it has any."""
        found = self._state.building.get(key)
        return None if found is None else _mapped_building(key, found, _copied_leaves)

    def write_building(self, key: ResourceKey, building: Building) -> None:
        """Replace *key*'s reading so far and its step in flight."""
        self._change(lambda state: _with_building(state, key, building))

    def drop_building(self, key: ResourceKey) -> None:
        """Forget *key*'s reading so far and its step in flight."""
        self._change(
            lambda state: replace(state, building=less(state.building, (key,)))
        )

    def record(
        self, key: ResourceKey, flat: Flat, *, rest: Building | None = None
    ) -> None:
        """Replace *key*'s values, which finishes its create and ends its building.

        *rest* is the part of its building that is still to record, which is kept.
        """
        self._change(lambda state: _recorded(state, key, flat, rest))

    def set_completed(self, key: ModuleKey, completion: Completion) -> None:
        """Record that the engine completed *key*, a profile's module."""
        self._change(lambda state: _with_completion(state, key, completion))

    def rename(
        self, old: ResourceKey, new: ResourceKey, referrers: Mapping[ResourceKey, Flat]
    ) -> None:
        """Move all of *old* to *new* and replace each referrer's values.

        A referrer is named by its key once this rename is made.
        """
        self._change(lambda state: _renamed(state, old, new, referrers))

    def forget(
        self,
        key: ResourceKey,
        referrers: Mapping[ResourceKey, Flat] = _NO_REFERRERS,
    ) -> None:
        """Drop everything held for *key* and replace each referrer's values."""
        self._change(lambda state: _with_values(state.without((key,)), referrers))

    def set_applied(self, commit: str) -> None:
        """Record the commit last applied."""
        self._change(lambda state: _with_commit(state, commit))

    def _change(self, changed: Callable[[State], State]) -> None:
        if self._failure is not None:
            raise StateSaveError(
                self._failure, "nothing more is saved after this failure"
            )
        after = changed(self._state)
        if same_state(self._state, after):
            return
        _check_enterprise(after)
        if self._layer is not None:
            self._save(self._layer, after)
        self._state = self._saved = after

    def _save(self, layer: Layer, after: State) -> None:
        try:
            with saving():
                layer.save(self._saved, after)
        except BaseException as error:
            self._failure = str(error) or type(error).__name__
            raise


def _with_readable_keys(entries: dict[str, Json]) -> dict[str, Json]:
    for key in entries:
        check_key(key)
    return entries


def _as_stored(value: Json, what: str) -> Json:
    """*value* as its text in a file gives it back; *what* names it when refused."""
    try:
        text = json.dumps(value, allow_nan=False, ensure_ascii=False, sort_keys=True)
        stored: Json = json.loads(text.encode(), object_hook=_with_readable_keys)
    except (TypeError, ValueError) as error:
        raise StateError(f"{what} cannot be stored: {error}") from error
    return stored


def _check_path(key: ResourceKey, path: FieldPath) -> None:
    what = f"{key.label}: the path {path!r}"
    try:
        text = render_path(path)
    except TypeError as error:
        raise StateError(f"{what} cannot be stored: {error}") from error
    _ = _as_stored({text: None}, what)


def _stored_leaves(key: ResourceKey, leaves: Leaves) -> dict[FieldPath, Json]:
    for path in leaves:
        _check_path(key, path)
    return {
        path: _as_stored(value, f"{key.label}: the value at {path!r}")
        for path, value in leaves.items()
    }


def _copied_leaves(_key: ResourceKey, leaves: Leaves) -> dict[FieldPath, Json]:
    return {path: copy_json(value) for path, value in leaves.items()}


type _MapLeaves = Callable[[ResourceKey, Leaves], dict[FieldPath, Json]]


def _mapped_building(
    key: ResourceKey, building: Building, leaves: _MapLeaves
) -> Building:
    sending = building.sending
    return Building(
        leaves(key, building.reading),
        None
        if sending is None
        else Sending(sending.fields, leaves(key, sending.leaves)),
    )


def _mapped(state: State, leaves: _MapLeaves) -> State:
    """*state* in new containers, each resource's values passed through *leaves*."""
    return State(
        state.applied,
        dict(state.ids),
        state.pending,
        {
            key: Flat(leaves(key, flat.leaves), frozenset())
            for key, flat in state.previous.items()
        },
        {
            key: _mapped_building(key, building, leaves)
            for key, building in state.building.items()
        },
        dict(state.completed),
        state.enterprise,
        state.unfinished,
        state.claimed,
    )


def _check_enterprise(state: State) -> None:
    if lacks_enterprise(state):
        raise StateError("the state has contents, but no enterprise is assigned to it")


def _check_line(key: ResourceKey, lines: Container[ResourceKey]) -> None:
    if not has_line(key, lines):
        raise StateError(f"{key.label}: {NO_LINE}")


def _check_ids(ids: Collection[tuple[ResourceKey, int]]) -> None:
    for key, vco_id in ids:
        if whole(vco_id) is None:
            raise StateError(f"{key.label}: {vco_id!r} is not an ID")
    if (shared := shared_id(ids)) is not None:
        raise StateError(f"{shared.key.label}: {shared.reason}")


def _check_no_id(key: ResourceKey, ids: Mapping[ResourceKey, int]) -> None:
    if key in ids:
        raise StateError(
            f"{key.label}: a create is pending, but it has the ID {ids[key]}"
        )


def _check_completable(key: ModuleKey) -> None:
    if not is_completable(key):
        raise StateError(
            f"{key.resource.label}: only a profile's modules are completed"
        )


def _check_state(state: State) -> None:
    _check_enterprise(state)
    lines = state.id_lines()
    for key in lines:
        _check_name(key)
    for key in state.pending:
        _check_no_id(key, state.ids)
    _check_ids(state.ids.items())
    for key in state.unfinished:
        fault = unfinished_fault(key, ids=state.ids, recorded=state.previous)
        if fault is not None:
            raise StateError(f"{key.label}: {fault}")
    for key in state.claimed - state.unfinished:
        raise StateError(f"{key.label}: claimed, but it is not unfinished")
    for key in (*state.previous, *state.building):
        _check_line(key, lines)
    for module in state.completed:
        _check_completable(module)
        _check_line(module.resource, lines)


def _check_name(key: ResourceKey) -> None:
    if not key.name:
        raise StateError(
            f"{key.kind} {key.name!r}: the name cannot be stored: it is empty"
        )
    lines = [ModuleKey(key, module).label for module in FILLED_MODULES]
    _ = _as_stored(dict.fromkeys(lines), f"{key.kind} {key.name!r}: the name")


def _with_pending(state: State, key: ResourceKey) -> State:
    _check_name(key)
    _check_no_id(key, state.ids)
    return replace(state, pending=state.pending | {key})


def _with_id(state: State, key: ResourceKey, vco_id: int) -> State:
    _check_name(key)
    ids = {**less(state.ids, (key,)), key: vco_id}
    _check_ids(ids.items())
    known = key in state.ids or key in state.previous
    return replace(
        state,
        ids=ids,
        pending=state.pending - {key},
        unfinished=state.unfinished if known else state.unfinished | {key},
    )


def _with_claim(state: State, key: ResourceKey, vco_id: int) -> State:
    after = _with_id(state, key, vco_id)
    return replace(after, claimed=after.claimed | (after.unfinished & {key}))


def _with_building(state: State, key: ResourceKey, building: Building) -> State:
    _check_line(key, state.id_lines())
    if building.sending is not None:
        for path in building.sending.fields:
            _check_path(key, path)
    stored = _mapped_building(key, building, _stored_leaves)
    return replace(state, building={**state.building, key: stored})


def _with_values(state: State, values: Mapping[ResourceKey, Flat]) -> State:
    lines = state.id_lines()
    for key in values:
        _check_line(key, lines)
    stored = {
        key: Flat(_stored_leaves(key, flat.leaves), frozenset())
        for key, flat in values.items()
    }
    return replace(
        state,
        previous={**state.previous, **stored},
        unfinished=state.unfinished - stored.keys(),
        claimed=state.claimed - stored.keys(),
    )


def _recorded(
    state: State, key: ResourceKey, flat: Flat, rest: Building | None
) -> State:
    after = _with_values(state, {key: flat})
    if rest is not None:
        return _with_building(after, key, rest)
    return replace(after, building=less(after.building, (key,)))


def _with_completion(state: State, key: ModuleKey, completion: Completion) -> State:
    _check_completable(key)
    _check_line(key.resource, state.id_lines())
    what = f"{key.label}: the release {completion.release!r}"
    if not completion.release:
        raise StateError(f"{what} cannot be stored: it is empty")
    _ = _as_stored(completion.release, what)
    return replace(state, completed={**state.completed, key: completion})


def _check_rename(state: State, old: ResourceKey, new: ResourceKey) -> None:
    lines = state.id_lines()
    refusals = (
        (old.kind != new.kind, "a rename keeps the kind"),
        (not has_line(old, lines), f"{old.label} has {NO_LINE}"),
        (has_line(new, lines), f"{new.label} already has an ID line"),
    )
    for refused, reason in refusals:
        if refused:
            raise StateError(f"{old.label} cannot become {new.label}: {reason}")


def _renamed(
    state: State,
    old: ResourceKey,
    new: ResourceKey,
    referrers: Mapping[ResourceKey, Flat],
) -> State:
    _check_name(new)
    _check_rename(state, old, new)

    def named(key: ResourceKey) -> ResourceKey:
        return new if key == old else key

    moved = replace(
        state,
        ids={named(key): number for key, number in state.ids.items()},
        pending=frozenset(map(named, state.pending)),
        previous={named(key): flat for key, flat in state.previous.items()},
        building={named(key): built for key, built in state.building.items()},
        completed={
            ModuleKey(named(key.resource), key.module): completion
            for key, completion in state.completed.items()
        },
        unfinished=frozenset(map(named, state.unfinished)),
        claimed=frozenset(map(named, state.claimed)),
    )
    return _with_values(moved, referrers)


def _with_commit(state: State, commit: str) -> State:
    _ = _as_stored(commit, f"the commit {commit!r}")
    return replace(state, applied=commit)
