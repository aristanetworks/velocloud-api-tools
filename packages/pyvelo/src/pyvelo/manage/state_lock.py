"""The two locks on a target's state folder.

run lock = held by one run from before it reads the state until it ends;
save lock = held alone for one save, and shared by those who read the files.
"""

import os
from collections.abc import Callable, Generator
from contextlib import ExitStack, contextmanager
from pathlib import Path
from typing import Final

from pyvelo.manage.durable_folders import make_folder, sync_folder
from pyvelo.manage.file_lock import LocksUnsupportedError, locked
from pyvelo.manage.state import StateError

_RUN_LOCK: Final = "run.lock"


@contextmanager
def run_lock(home: Path) -> Generator[None]:
    """Hold the state in *home*, which is created, for one run; refuse a second."""

    def opened() -> int:
        make_folder(home)
        # A run stopped after creating the folder may not have synced it.
        sync_folder(home.parent)
        # Never deleted: a run could lock the deleted file while another locks a new.
        return os.open(home / _RUN_LOCK, os.O_RDONLY | os.O_CREAT, 0o666)

    with ExitStack() as held:
        # Only taking the lock is translated, not an error of the run that holds it.
        try:
            held.enter_context(_state_locked(opened, shared=False, wait=False))
        except BlockingIOError as error:
            raise StateError(
                f"another run is using the state of {home.name}; wait for it to finish"
            ) from error
        except OSError as error:
            raise StateError(f"{home.name}: {error.strerror}") from error
        yield


@contextmanager
def save_lock(home: Path, *, shared: bool) -> Generator[None]:
    """Wait for the files in *home*, to change them alone or to read them *shared*.

    Raises `OSError` when *home* is missing or cannot be locked.
    """
    with _state_locked(
        lambda: os.open(home, os.O_RDONLY | os.O_DIRECTORY), shared=shared, wait=True
    ):
        yield


@contextmanager
def _state_locked(
    opened: Callable[[], int], *, shared: bool, wait: bool
) -> Generator[None]:
    try:
        with locked(opened, shared=shared, wait=wait):
            yield
    except LocksUnsupportedError as error:
        raise StateError("state folders need Linux or macOS") from error
