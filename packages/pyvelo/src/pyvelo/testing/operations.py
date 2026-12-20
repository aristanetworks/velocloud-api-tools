"""Operation doubles for clients with in-memory answers."""

from collections.abc import Callable
from functools import partial
from types import SimpleNamespace


class StubRead:
    """An in-memory read that passes choices to its test handler."""

    def __init__(self, handler: Callable[..., object]) -> None:
        """Use *handler* to answer the supplied requests."""
        self.send: Callable[..., object] = handler

    def where(self, **choices: object) -> "StubRead":
        """Pass these filter choices to the handler."""
        return StubRead(partial(self.send, **choices))


def stub_group(**handlers: Callable[..., object]) -> SimpleNamespace:
    """Bind the named reads to in-memory answers."""
    return SimpleNamespace(**{name: StubRead(fn) for name, fn in handlers.items()})
