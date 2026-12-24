"""The two locks on a target's state folder.

run lock = held by one run from before it reads the state until it ends;
save lock = held alone for one save, and shared by those who read the files.
"""

import os
from collections.abc import Callable, Generator
from contextlib import contextmanager
from pathlib import Path
from typing import Final

from pyvelo.manage.durable_folders import make_folder, sync_folder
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

    try:
        descriptor = _locked(opened, shared=False, wait=False)
    except BlockingIOError as error:
        raise StateError(
            f"another run is using the state of {home.name}; wait for it to finish"
        ) from error
    except OSError as error:
        raise StateError(f"{home.name}: {error.strerror}") from error
    with _closing(descriptor):
        yield


@contextmanager
def save_lock(home: Path, *, shared: bool) -> Generator[None]:
    """Wait for the files in *home*, to change them alone or to read them *shared*.

    Raises `OSError` when *home* is missing or cannot be locked.
    """
    descriptor = _locked(
        lambda: os.open(home, os.O_RDONLY | os.O_DIRECTORY), shared=shared, wait=True
    )
    with _closing(descriptor):
        yield


@contextmanager
def _closing(descriptor: int) -> Generator[None]:
    try:
        yield
    finally:
        os.close(descriptor)


def _locked(opened: Callable[[], int], *, shared: bool, wait: bool) -> int:
    """The descriptor *opened* returns, locked until it is closed."""
    try:
        import fcntl  # noqa: PLC0415  # absent on Windows, where drafts still work
    except ImportError as error:
        raise StateError("state folders need Linux or macOS") from error
    operation = fcntl.LOCK_SH if shared else fcntl.LOCK_EX
    descriptor = opened()
    try:
        try:
            fcntl.flock(descriptor, operation if wait else operation | fcntl.LOCK_NB)
        except BlockingIOError:
            raise
        except OSError as error:
            reason = f"the file system cannot lock it: {error.strerror}"
            raise OSError(error.errno, reason) from error
    except BaseException:
        os.close(descriptor)
        raise
    return descriptor
