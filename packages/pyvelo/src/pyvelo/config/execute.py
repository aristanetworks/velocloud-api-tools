"""The scheduled steps run in order, each re-read, verified and recorded.

step = one scheduled call or module write; verified = re-read and found as
written; stop = where and why a run ended before its last step.
"""

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Final

import httpx2
from pydantic import ValidationError

from pyvelo.client.exceptions import VcoError, VcoOperationError
from pyvelo.config import operations as ops
from pyvelo.config.bindings.calls import send, write_module
from pyvelo.config.bindings.calls.ids import OperationError, enterprise_of
from pyvelo.config.bindings.desired import Desired, PutError
from pyvelo.config.bindings.module_writes import module_changed
from pyvelo.config.execute_completion import (
    check_completions,
    record_unwritten_completions,
    unwritten_fill,
)
from pyvelo.config.execute_context import Context, call_fields
from pyvelo.config.execute_record import (
    record_step,
    record_unstepped,
    store_write_before,
    store_write_unsent,
)
from pyvelo.config.execute_write import ModuleWrite, build_write, module_of
from pyvelo.config.flatten import flatten, under
from pyvelo.config.identity import followed
from pyvelo.config.observe import ObserveError
from pyvelo.config.read import Seen, observed_flat, read_snapshot
from pyvelo.config.renames import rekeyed
from pyvelo.config.snapshot import Snapshot
from pyvelo.config.state import Building, Sending, StateStore
from pyvelo.config.steps import Call, Step, Write, render_step
from pyvelo.config.store_writes import StoreWrite
from pyvelo.config.verify import call_problems, write_problems

_FAILED: Final = (
    VcoError,
    httpx2.HTTPError,
    OperationError,
    ObserveError,
    PutError,
    ValidationError,
)

_UNSENT: Final = (OperationError, PutError, httpx2.ConnectError, httpx2.ConnectTimeout)


def _made_nothing(error: BaseException | None) -> bool:
    """A refusal before sending, a connection never made, or a JSON-RPC error answer."""
    if isinstance(error, VcoOperationError):
        return error.code is not None
    return isinstance(error, _UNSENT)


_MAYBE_SENT: Final = (
    httpx2.ReadTimeout,
    httpx2.ReadError,
    httpx2.RemoteProtocolError,
    httpx2.WriteTimeout,
    httpx2.WriteError,
)


@dataclass(frozen=True)
class Stop:
    """The step a run stopped at, as numbered and rendered, and why."""

    step: int
    rendered: str
    reason: str


@dataclass(frozen=True)
class Executed:
    """The steps verified, the steps sent (a lost answer counts), and any stop."""

    done: int
    sent: int
    stop: Stop | None


class _Stopped(Exception):  # noqa: N818 (a stop, not an error)
    """A step's reason to stop."""


def _lost(error: Exception) -> _Stopped:
    return _Stopped(
        f"the step was sent, but its answer was lost: {error};"
        " the VCO may have applied it"
    )


@dataclass
class _Run:
    steps: Sequence[Step]
    context: Context
    store: StateStore
    seen: Seen
    sent: int = 0

    async def _read(self, *, sent: bool) -> Snapshot:
        try:
            found = await self.context.reread()
        except _FAILED as error:
            if sent:
                raise _Stopped(
                    f"the step was sent, but the re-read after it failed: {error}"
                ) from error
            raise _Stopped(f"the re-read failed: {error}; nothing sent") from error
        moved = {pending.old: new for new, pending in self.context.renaming.items()}
        if not moved:
            return found
        lines = {k: n for k, n in self.store.id_lines().items() if n is not None}
        return followed(found, rekeyed(lines, moved))

    async def _reread(self, *, sent: bool) -> None:
        self.context.snapshot = await self._read(sent=sent)
        self.seen = read_snapshot(self.context.snapshot)

    def _before(self, step: Step, sending: Sending) -> None:
        key = step.resource
        write = store_write_before(step, self.context)
        if write is StoreWrite.PENDING:
            self.store.set_pending(key)
        elif write is StoreWrite.MARK_SENDING:
            found = self.seen.get(key)
            reading = {} if found is None else observed_flat(found).leaves
            self.store.write_building(key, Building(reading, sending))

    async def _call(self, step: Call) -> None:
        op, key, context = step.operation, step.resource, self.context
        fields = call_fields(op)
        desired = context.desired.get(key)
        leaves = {} if desired is None else flatten(desired).leaves
        create = ops.is_create(op)
        self._before(step, Sending(fields, under(leaves, fields)))
        ctx = Desired.of(context.snapshot, context.version())
        ids = self.store.id_lines() if ops.is_rename(op) else {}
        try:
            made = await send(context.client, op, context.snapshot, ctx, ids=ids)
        except _MAYBE_SENT as error:
            self.sent += 1
            raise _lost(error) from error
        except _FAILED as error:
            raise _Stopped(f"the call failed: {error}; nothing sent") from error
        self.sent += 1
        if create:
            if made is None:
                raise _Stopped("the step was sent, but the VCO answered no ID")
            self.store.set_id(key, made)
        await self._reread(sent=True)
        if problems := call_problems(
            op, context.snapshot, made, seen=self.seen, desired=leaves
        ):
            raise _Stopped("; ".join(problems))

    def _outside(self, fetched: Snapshot, index: int) -> None:
        for later in self.steps[index:]:
            if isinstance(later, Write):
                key, source = later.resource, module_of(later.source)
                if module_changed(self.context.snapshot, fetched, key, source):
                    self.context.changed.add((key, source))

    async def _built(self, step: Write, index: int) -> tuple[ModuleWrite, Snapshot]:
        key = step.resource
        fetched = await self._read(sent=False)
        try:
            self._outside(fetched, index)
            source = module_of(step.source)
            if (key, source) in self.context.changed:
                raise _Stopped(
                    f"{source} of {key.label} changed outside the run since it was"
                    " read; nothing sent"
                )
            return build_write(step, fetched, self.context), fetched
        except (PutError, ValidationError) as error:
            raise _Stopped(f"cannot build the write: {error}") from error

    async def _write(self, step: Write, index: int) -> None:
        key = step.resource
        built, fetched = await self._built(step, index)
        if built.changes:
            self._before(step, built.sending)
            try:
                await write_module(
                    self.context.client,
                    built.module_id,
                    built.data,
                    built.refs,
                    enterprise_of(fetched),
                )
            except _MAYBE_SENT as error:
                self.sent += 1
                raise _lost(error) from error
            except _FAILED as error:
                raise _Stopped(f"the call failed: {error}; nothing sent") from error
            self.sent += 1
        await self._reread(sent=bool(built.changes))
        if built.value is None:
            return
        found = self.seen.get(key)
        if found is None:
            raise _Stopped(f"{key.label} reads differently after the write: it is gone")
        source = module_of(step.source)
        if problems := write_problems(found, built.value, source):
            raise _Stopped(
                f"{key.label} reads differently after the write: {', '.join(problems)}"
            )

    async def run(self, index: int) -> None:
        step, sent = self.steps[index], self.sent
        try:
            if isinstance(step, Call):
                await self._call(step)
            else:
                await self._write(step, index)
        except _Stopped as stopped:
            if (
                self.sent == sent
                and _made_nothing(stopped.__cause__)
                and store_write_unsent(step, self.context) is StoreWrite.DROP_LINE
            ):
                self.store.drop_id(step.resource)
            raise
        key = step.resource
        record_step(
            step,
            last=all(s.resource != key for s in self.steps[index + 1 :]),
            context=self.context,
            store=self.store,
            observations=self.seen,
        )


async def execute(
    steps: Sequence[Step],
    context: Context,
    store: StateStore,
    *,
    limit: int | None = None,
) -> Executed:
    """Run *steps* in order, at most *limit*; stop at the first that fails."""
    check_completions(context)
    run = _Run(steps, context, store, read_snapshot(context.snapshot))
    for index, step in enumerate(steps):
        stop: str | None = None
        if limit is not None and index >= limit:
            stop = "step limit"
        else:
            try:
                await run.run(index)
            except _Stopped as stopped:
                stop = str(stopped)
        if stop is not None:
            return Executed(index, run.sent, Stop(index + 1, render_step(step), stop))
    record_unstepped(context, store, {s.resource for s in steps}, run.seen)
    missed = unwritten_fill(context)
    if missed is not None:
        write = Write(missed.resource, missed.module, (), "build")
        reason = "the run has no write of the module to complete it"
        return Executed(
            len(steps), run.sent, Stop(len(steps) + 1, render_step(write), reason)
        )
    record_unwritten_completions(context, store)
    return Executed(len(steps), run.sent, None)
