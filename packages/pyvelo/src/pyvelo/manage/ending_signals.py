"""Ending a command by a signal the way Ctrl-C does, with its clean-up."""

import signal
import sys
import threading
from collections.abc import Generator
from contextlib import contextmanager
from types import FrameType
from typing import Final

_ENDING: Final = frozenset({"SIGTERM", "SIGHUP"})
"""The signals of a service that is stopped and of a terminal that is closed."""


@contextmanager
def ending_like_ctrl_c() -> Generator[list[int]]:
    """Let the signals of `_ENDING` do what Ctrl-C does; yields the one that came.

    One that is ignored stays ignored.
    """
    came: list[int] = []

    def stop(number: int, frame: FrameType | None) -> None:
        # A closed terminal can send its signal twice, and a second Ctrl-C would end
        # the clean-up.
        if came:
            return
        came.append(number)
        # asyncio puts a handler of its own there.
        ctrl_c = signal.getsignal(signal.SIGINT)
        act = ctrl_c if callable(ctrl_c) else signal.default_int_handler
        act(signal.SIGINT, frame)

    if threading.current_thread() is not threading.main_thread():
        yield came
        return
    former = {
        one: handler
        for one in signal.Signals
        if one.name in _ENDING
        and (handler := signal.getsignal(one)) not in (signal.SIG_IGN, None)
    }
    with _ctrl_c_handled():
        try:
            for one in former:
                _ = signal.signal(one, stop)
            yield came
        finally:
            for one, handler in former.items():
                _ = signal.signal(one, handler)


@contextmanager
def _ctrl_c_handled() -> Generator[None]:
    """Give Ctrl-C a handler where it is ignored, as in the background of a script.

    asyncio stops its work in order only then. Ctrl-C itself is blocked meanwhile.
    """
    if sys.platform == "win32" or signal.getsignal(signal.SIGINT) != signal.SIG_IGN:
        yield
        return
    mask = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGINT})
    _ = signal.signal(signal.SIGINT, signal.default_int_handler)
    try:
        yield
    finally:
        # Ignored first, so that one that is still waiting is dropped.
        _ = signal.signal(signal.SIGINT, signal.SIG_IGN)
        _ = signal.pthread_sigmask(signal.SIG_SETMASK, mask)
