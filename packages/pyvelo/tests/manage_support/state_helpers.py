import os
from collections.abc import Callable, Generator, Mapping
from concurrent.futures import Future
from contextlib import AbstractContextManager, contextmanager
from dataclasses import replace
from datetime import date
from itertools import count
from pathlib import Path
from threading import Thread
from typing import Final

import pytest
from lab_vco import LOGICAL_ID
from pyvelo.core.json import Json
from pyvelo.manage.flatten import FieldPath, Flat
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.state import Building, Completion, ModuleKey, Sending, State
from pyvelo.manage.state_files import opened_store, read_state
from pyvelo.manage.state_store import Store
from schedule_helpers import HUB, SPOKE

type Act = Callable[[Store], None]

LIMIT: Final = 30.0
AFTER_FIRST_SAVE: Final = 5
needs_permissions: Final = pytest.mark.skipif(
    os.geteuid() == 0, reason="root reads and writes whatever the permissions say"
)

HELD_EDGE: Final = ResourceKey("Edge", "ut1-spoke-2")
HELD_EDGE_ID: Final = 8
NEW: Final = ResourceKey("Profile", "ut1-new")
ON: Final = Completion("7.0.1.2", date(2026, 12, 16), None)
STEP: Final = Building({("a",): 1}, Sending(frozenset({("a",)}), {("a",): 2}))


def flat(leaves: Mapping[FieldPath, Json]) -> Flat:
    return Flat(leaves, frozenset())


def owned(state: State) -> State:
    return replace(state, enterprise=LOGICAL_ID)


def unfinished(state: State, *keys: ResourceKey) -> State:
    return replace(owned(state), unfinished=frozenset(keys or state.ids))


def unrecorded(state: State, *keys: ResourceKey) -> State:
    return replace(
        state, previous={k: f for k, f in state.previous.items() if k not in keys}
    )


def assigned(store: Store) -> Store:
    store.assign_enterprise(LOGICAL_ID)
    return store


def hold(store: Store) -> None:
    store.set_id(HELD_EDGE, HELD_EDGE_ID)
    store.set_id(SPOKE, 1)
    store.set_id(HUB, 2)


def fill(store: Store) -> None:
    hold(store)
    for key in (SPOKE, HUB, HELD_EDGE):
        store.record(key, flat({("a",): 1}))
        store.write_building(key, STEP)
    for key in (SPOKE, HUB):
        store.set_completed(ModuleKey(key, "QOS"), ON)


def stored(root: Path, target: str = "lab") -> State:
    return read_state(root, target)


def contents(root: Path) -> dict[str, tuple[bytes, int]]:
    return {
        str(p.relative_to(root)): (p.read_bytes(), p.stat().st_mtime_ns)
        for p in sorted(root.rglob("*"))
        if p.is_file()
    }


def started[T](act: Callable[[], T]) -> Future[T]:
    future = Future[T]()

    def run() -> None:
        try:
            future.set_result(act())
        except BaseException as error:  # noqa: BLE001  # the waiting test raises it
            future.set_exception(error)

    Thread(target=run, daemon=True).start()
    return future


@contextmanager
def _in_memory(_root: Path) -> Generator[Store]:
    yield assigned(Store())


@contextmanager
def _in_folder(root: Path) -> Generator[Store]:
    with opened_store(root, "lab") as store:
        yield assigned(store)
        assert stored(root) == store.state


type OpenStore = Callable[[Path], AbstractContextManager[Store]]
STORES: Final[Mapping[str, OpenStore]] = {"memory": _in_memory, "folder": _in_folder}


@contextmanager
def stopped_before(
    operation: int, failure: type[BaseException] | BaseException = KeyboardInterrupt
) -> Generator[None]:
    calls = count(1)

    def stopping[**P, R](real: Callable[P, R]) -> Callable[P, R]:
        def call(*args: P.args, **kwargs: P.kwargs) -> R:
            if next(calls) >= operation:
                raise failure
            return real(*args, **kwargs)

        return call

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(os, "replace", stopping(os.replace))
        patch.setattr(Path, "unlink", stopping(Path.unlink))
        yield


def stops_of(
    act: Callable[[Store], None], prepare: Callable[[Store], None], root: Path
) -> list[State]:
    states: list[State] = []
    for operation in count(1):
        home = root / str(operation)
        with opened_store(home, "lab") as store:
            prepare(assigned(store))
        try:
            with opened_store(home, "lab") as store, stopped_before(operation):
                act(assigned(store))
        except KeyboardInterrupt:
            states.append(stored(home))
            with opened_store(home, "lab") as store:
                assert store.state == states[-1]
            assert stored(home) == states[-1]
        else:
            break
    return states
