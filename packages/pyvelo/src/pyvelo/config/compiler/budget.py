"""Bound actual dispatch attempts across readers, writers and verification."""

from collections import defaultdict
from collections.abc import Awaitable, Callable, Generator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from time import time
from typing import Literal, override

import anyio
import httpx2

from pyvelo.config.compiler.ledger import Ledger

type ConnectionKey = str
type Purpose = Literal["read", "verify", "probe", "write"]


@dataclass(slots=True)
class Dispatch:
    """Mark the precise instant at which a mutation can no longer be called unsent."""

    purpose: Purpose
    guard: Callable[[], None] | None = None
    commit: Callable[[], None] | None = None
    started: bool = False

    def check(self) -> None:
        """Check authorization after all client and transport waits."""
        if self.purpose == "write" and (self.started or self.guard is None):
            raise ValueError("Unapproved or repeated dispatch")
        if self.guard:
            self.guard()


def _after_wait(dispatch: Dispatch | None) -> None:
    if dispatch and dispatch.commit:
        raise TimeoutError("Mutation requires fresh input after a budget wait")


@dataclass(eq=False, slots=True)
class _Ticket:
    verify: bool
    wake: anyio.Event = field(default_factory=anyio.Event)


@dataclass(slots=True)
class Budget:
    """Share an installation window and give verification priority within this owner."""

    ledger: Ledger
    clock: Callable[[], float] = time
    sleep: Callable[[float], Awaitable[None]] = anyio.sleep
    max_pending: int = 128
    _queues: dict[str, list[_Ticket]] = field(
        default_factory=lambda: defaultdict(list), init=False
    )
    _current: ContextVar[Dispatch | None] = field(
        default_factory=lambda: ContextVar("dispatch", default=None), init=False
    )

    @property
    def pending(self) -> int:
        """Count waiters across connections."""
        return sum(map(len, self._queues.values()))

    async def reserve(self, connection: ConnectionKey, purpose: Purpose) -> None:
        """Wait for a rolling-window slot without holding a database transaction."""
        if self.pending >= self.max_pending + int(purpose == "verify"):
            raise ValueError("Call queue full")
        dispatch = self._current.get()
        guard = dispatch.check if dispatch else None
        queue = self._queues[connection]
        ticket = _Ticket(verify=purpose == "verify")
        index = (
            next((i for i, t in enumerate(queue) if not t.verify), len(queue))
            if ticket.verify
            else len(queue)
        )
        queue.insert(index, ticket)
        try:
            while True:
                await anyio.lowlevel.checkpoint_if_cancelled()
                if queue[0] is not ticket:
                    await ticket.wake.wait()
                    _after_wait(dispatch)
                    ticket.wake = anyio.Event()
                    continue
                delay, deadline = self.ledger.reserve_call(
                    connection, self.clock, guard, verification=ticket.verify
                )
                if delay > 0:
                    await self.sleep(delay)
                    _after_wait(dispatch)
                    continue
                if dispatch and dispatch.commit:
                    dispatch.commit()
                if guard:
                    guard()
                if self.clock() > deadline:
                    raise TimeoutError("Dispatch reservation expired")
                return
        finally:
            queue.remove(ticket)
            if queue:
                queue[0].wake.set()
            else:
                del self._queues[connection]

    @contextmanager
    def dispatch(self, dispatch: Dispatch) -> Generator[None]:
        """Associate all requests in this task with one purpose."""
        token = self._current.set(dispatch)
        try:
            yield
        finally:
            self._current.reset(token)

    def owns(
        self, transport: httpx2.AsyncBaseTransport | None, connection: str
    ) -> bool:
        """Require the exact budget and connection before invoking a mutation."""
        dispatch = self._current.get()
        return (
            isinstance(transport, _Transport)
            and transport.budget is self
            and transport.connection == connection
            and dispatch is not None
            and dispatch.purpose == "write"
            and dispatch.commit is not None
        )

    def wrap(
        self, connection: ConnectionKey, inner: httpx2.AsyncBaseTransport
    ) -> httpx2.AsyncBaseTransport:
        """Meter every page, retry and probe at the transport boundary."""
        return _Transport(inner, self, connection, self._current)


@dataclass(slots=True)
class _Transport(httpx2.AsyncBaseTransport):
    inner: httpx2.AsyncBaseTransport
    budget: Budget
    connection: ConnectionKey
    current: ContextVar[Dispatch | None]

    @override
    async def handle_async_request(self, request: httpx2.Request) -> httpx2.Response:
        dispatch = self.current.get()
        if dispatch is None:
            raise ValueError("Missing dispatch context")
        await self.budget.reserve(self.connection, dispatch.purpose)
        dispatch.started = True
        return await self.inner.handle_async_request(request)

    @override
    async def aclose(self) -> None:
        await self.inner.aclose()
