"""Bound actual dispatch attempts across readers, writers and verification."""

from collections import defaultdict
from collections.abc import Awaitable, Callable, Generator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from time import time
from typing import override

import anyio
import httpx2

from pyvelo.config.compiler.journal import AttemptKey
from pyvelo.config.compiler.ledger import CallSlot, CallWindow, Lease, Ledger, Purpose

type ConnectionKey = str


@dataclass(slots=True)
class Dispatch:
    """Mark the precise instant at which a mutation can no longer be called unsent."""

    purpose: Purpose
    guard: Callable[[], None] | None = None
    journal: tuple[Lease, AttemptKey] | None = None
    renew: Callable[[], None] | None = None
    started: bool = False
    revalidate: Callable[[], None] | None = None

    def check(self) -> None:
        """Check authorization after all client and transport waits."""
        if self.purpose == "write" and (
            self.started or self.guard is None or self.journal is None
        ):
            raise InvalidTransportError(
                "A single write requires a guard and journal attempt"
            )
        if self.guard:
            self.guard()

    def refresh(self) -> None:
        """Keep the original fence current during a long observation."""
        if self.renew:
            self.renew()

    def waited(self) -> None:
        """Require a new observation before attempting a delayed mutation."""
        self.refresh()
        if self.purpose == "write":
            raise RecheckRequiredError


class InvalidTransportError(ValueError):
    """The active transport cannot attest the authorized dispatch."""


class UnsentError(Exception):
    """The transport proved that no connection was established."""


class BudgetError(TimeoutError):
    """Dispatch capacity was unavailable within the admission limits."""


class RecheckRequiredError(Exception):
    """The prepared write never crossed the dispatch boundary."""


@dataclass(eq=False, slots=True)
class _Ticket:
    verify: bool
    wake: anyio.Event = field(default_factory=anyio.Event)


@dataclass(slots=True)
class Budget:
    """Share an installation window and give verification priority within this owner."""

    window: CallWindow
    journal: Ledger | None = field(default=None, kw_only=True)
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
    def ledger(self) -> Ledger:
        """Require a durable owner for any operation that can send a mutation."""
        if self.journal is not None:
            return self.journal
        if isinstance(self.window, Ledger):
            return self.window
        raise InvalidTransportError("Read-only dispatch has no execution journal")

    @property
    def pending(self) -> int:
        """Count waiters across connections."""
        return sum(map(len, self._queues.values()))

    async def reserve(self, connection: ConnectionKey, purpose: Purpose) -> None:
        """Charge a caller that handles its own immediate handoff."""
        self.window.settle_call(await self.reserve_slot(connection, purpose))

    async def reserve_slot(
        self, connection: ConnectionKey, purpose: Purpose
    ) -> CallSlot:
        """Wait for a committed reservation immediately before handoff."""
        if self.pending >= self.max_pending + int(purpose == "verify"):
            raise BudgetError
        dispatch = self._current.get()
        if purpose == "write" and (not dispatch or dispatch.purpose != purpose):
            raise InvalidTransportError("Missing journal for write")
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
                    if dispatch:
                        dispatch.waited()
                    ticket.wake = anyio.Event()
                    continue
                delay, slot = self._charge(connection, purpose, dispatch)
                if slot:
                    return slot
                await self.sleep(delay)
                if dispatch:
                    dispatch.waited()
        finally:
            queue.remove(ticket)
            if queue:
                queue[0].wake.set()
            else:
                del self._queues[connection]

    def _charge(
        self, connection: str, purpose: Purpose, dispatch: Dispatch | None
    ) -> tuple[float, CallSlot | None]:
        guard = dispatch.check if dispatch else None
        if dispatch and purpose == "write":
            dispatch.check()
            if (
                dispatch.journal is None
                or dispatch.journal[0].tenant.connection_key != connection
            ):
                raise InvalidTransportError("Wrong journal for connection")
            delay, _ = self.window.reserve_call(
                connection, self.clock, None, purpose=purpose, check_only=True
            )
            if delay:
                return delay, None
            self.ledger.sending(*dispatch.journal)
            if dispatch.revalidate:
                dispatch.revalidate()
            dispatch.refresh()
        delay, slot = self.window.reserve_call(
            connection,
            self.clock,
            guard,
            purpose=purpose,
        )
        if slot is None:
            return delay, None
        deadline = min(slot.deadline, self.clock() + 0.1)
        if guard:
            guard()
        if self.clock() > deadline:
            raise BudgetError
        return 0, CallSlot(slot.number, deadline)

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
            and dispatch.journal is not None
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
            raise InvalidTransportError("Missing dispatch context")
        slot = await self.budget.reserve_slot(self.connection, dispatch.purpose)
        dispatch.started = True
        try:
            response = await self.inner.handle_async_request(request)
        except (
            httpx2.ConnectError,
            httpx2.ConnectTimeout,
            httpx2.PoolTimeout,
            ConnectionRefusedError,
        ) as exc:
            if dispatch.purpose != "write":
                raise
            dispatch.started = False
            raise UnsentError from exc
        finally:
            self.budget.window.settle_call(slot)
        dispatch.refresh()
        return response

    @override
    async def aclose(self) -> None:
        await self.inner.aclose()
