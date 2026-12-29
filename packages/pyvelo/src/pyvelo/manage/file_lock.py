"""A lock on an open file or folder, which goes when its process ends."""

import os
from collections.abc import Callable, Generator
from contextlib import contextmanager


class LocksUnsupportedError(Exception):
    """This system has no file locks."""


@contextmanager
def locked(opened: Callable[[], int], *, shared: bool, wait: bool) -> Generator[None]:
    """Hold a lock on the descriptor *opened* returns, which is closed after.

    Raises `BlockingIOError` when another holds it and *wait* is false.
    """
    try:
        import fcntl  # noqa: PLC0415  # absent on Windows, where drafts still work
    except ImportError as error:
        raise LocksUnsupportedError("file locks need Linux or macOS") from error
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
        yield
    finally:
        os.close(descriptor)
