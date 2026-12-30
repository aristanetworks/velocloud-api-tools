"""The lock on each saved token, for the commands that use it and its renewal."""

import os
from collections.abc import Callable, Generator
from contextlib import ExitStack, contextmanager
from hashlib import sha256
from pathlib import Path
from typing import Final

from pyvelo.manage.durable_folders import make_folder
from pyvelo.manage.file_lock import LocksUnsupportedError, locked
from pyvelo.manage.tokens.messages import note, refusal
from pyvelo.manage.tokens.saved.file import TokenFileError
from pyvelo.manage.tokens.vco.levels import Level, OwnedLevel

_FOLDER: Final = "in-use"
_LONGEST_HOST: Final = 200
"""A longer host would leave too little of the 255 bytes of a file name."""


def tell_renewal() -> None:
    """Say that the renewal of a token is waited for."""
    note("a saved token is being renewed; waiting for that to end\n")


@contextmanager
def token_used(
    path: Path, host: str, level: Level, *, waiting: Callable[[], None] = tell_renewal
) -> Generator[None]:
    """Keep the token of *level* in the tokens file *path* from being renewed.

    Waits for a renewal to end, after a call of *waiting*. Holds nothing where the lock
    is not possible. Never enter it with the tokens file held: a renewal holds that.
    """
    file = _lock_file(path, host, level)
    with ExitStack() as held:
        # Only taking the lock is excused, not an error of the command that holds it.
        try:
            try:
                held.enter_context(
                    locked(lambda: _opened(file), shared=True, wait=False)
                )
            except BlockingIOError:
                waiting()
                held.enter_context(
                    locked(lambda: _opened(file), shared=True, wait=True)
                )
        except (LocksUnsupportedError, OSError):
            pass
        yield


@contextmanager
def token_not_used(
    path: Path, host: str, level: Level, *, named: str
) -> Generator[None]:
    """Hold the token of *level* in the tokens file *path* alone, to renew it.

    Never waits: raises the refusal of the token, *named* so, when a command uses it,
    and `TokenFileError` when that cannot be found out.
    """
    file = _lock_file(path, host, level)
    with ExitStack() as held:
        try:
            held.enter_context(locked(lambda: _opened(file), shared=False, wait=False))
        except BlockingIOError as error:
            raise refusal(
                f"{named} is in use by a running command, which could not go on without"
                " it; wait for that command to end, then run this one again"
            ) from error
        except OSError as error:
            raise TokenFileError(
                f"{file}: cannot be locked: {error.strerror}"
            ) from error
        yield


def _lock_file(path: Path, host: str, level: Level) -> Path:
    # No host has a part as long as this hash, so it cannot be taken for one.
    name = host if len(host) <= _LONGEST_HOST else sha256(host.encode()).hexdigest()
    owner = f"-{level.owner_id}" if isinstance(level, OwnedLevel) else ""
    return path.resolve().parent / _FOLDER / f"{name}-{level.word}{owner}.lock"


def _opened(file: Path) -> int:
    make_folder(file.parent, mode=0o700)
    # Never deleted: a command could lock the deleted file while another locks a new.
    return os.open(file, os.O_RDONLY | os.O_CREAT, 0o600)
