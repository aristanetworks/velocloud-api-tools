"""The scheduled steps run in order, each re-read, verified and recorded.

step = one scheduled call or module write; verified = re-read and found as
written; stop = where and why a run ended before its last step.
"""

from collections.abc import Generator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Final, NamedTuple

import httpx2
from pydantic import ValidationError

from pyvelo.client.exceptions import (
    NOT_CONFIRMED,
    ConfigConflictError,
    VcoOperationError,
    VcoUnconfirmedError,
)
from pyvelo.core.errors import VcoError
from pyvelo.manage import operations as ops
from pyvelo.manage.bindings.calls import send, write_module
from pyvelo.manage.bindings.calls.ids import OperationError, enterprise_of, unchanged
from pyvelo.manage.bindings.desired import Desired, PutError
from pyvelo.manage.bindings.module_writes import module_changed
from pyvelo.manage.execute_completion import (
    check_completions,
    record_unwritten_completions,
    unwritten_fill,
)
from pyvelo.manage.execute_context import Context, call_fields
from pyvelo.manage.execute_record import (
    drop_profile_effects,
    record_effects,
    record_profile_effects,
    record_step,
    record_unstepped,
    store_profile_effects,
    store_write_before,
    store_write_unsent,
    waiting,
)
from pyvelo.manage.execute_skip import module_label, needs_reading, skipped_told
from pyvelo.manage.execute_write import (
    ModuleWrite,
    build_write,
    creation_kept,
    removal_kept,
)
from pyvelo.manage.flatten import Flat, Leaves, flatten, under
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.observe import ObserveError
from pyvelo.manage.operations.change import GroupUpdate
from pyvelo.manage.operations.roles import is_hub_role
from pyvelo.manage.printable import printable
from pyvelo.manage.profile_effects import EdgeEffect, with_own_write
from pyvelo.manage.read import Seen, building_of, read_snapshot
from pyvelo.manage.snapshot import MODULE_NAMES, Snapshot
from pyvelo.manage.state import Building, Sending, with_changes
from pyvelo.manage.state_store import Store, refusals_as_failed_saves
from pyvelo.manage.steps import Call, Step, Write, render_step
from pyvelo.manage.store_writes import StoreWrite
from pyvelo.manage.verify import call_problems, write_problems

_FAILED: Final = (
    VcoError,
    httpx2.HTTPError,
    OperationError,
    ObserveError,
    PutError,
    ValidationError,
)

_UNSENT: Final = (
    OperationError,
    PutError,
    ConfigConflictError,
    httpx2.ConnectError,
    httpx2.ConnectTimeout,
)


def _made_nothing(error: BaseException | None) -> bool:
    """A refusal before sending or by the VCO, or a connection never made.

    A write that the VCO skipped may have changed edges: it counts as sent.
    """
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
    seen: Seen
    """What the VCO held after the last verified step."""


class _Stopped(Exception):  # noqa: N818 (a stop, not an error)
    """A step's reason to stop."""


def _lost(error: Exception) -> _Stopped:
    return _Stopped(
        f"the step was sent, but its answer was lost: {error};"
        " the VCO may have applied it"
    )


def _unconfirmed_told(unconfirmed: VcoUnconfirmedError) -> str:
    """The VCO's own text, or in pyvelo's words why its answer confirms nothing."""
    text = printable(unconfirmed.error)
    if unconfirmed.is_vco_text:
        return f"the VCO answered: {text}"
    told = "the VCO did not confirm the step"
    return told if unconfirmed.error == NOT_CONFIRMED else f"{told}: {text}"


@contextmanager
def _telling(unconfirmed: VcoUnconfirmedError | None) -> Generator[None]:
    """End the reason of a stop with the answer that did not confirm the step."""
    try:
        yield
    except _Stopped as stopped:
        if unconfirmed is None:
            raise
        raise _Stopped(f"{stopped}; {_unconfirmed_told(unconfirmed)}") from unconfirmed


class _Answered(NamedTuple):
    """What the VCO answered a call that was sent."""

    made: int | None = None
    """The ID of what a create made."""
    unconfirmed: VcoUnconfirmedError | None = None
    """Set when the answer did not confirm the call: only a re-read can tell."""


def _changing(step: Write) -> Sending:
    """What *step* changes, and nothing it only sends again."""
    fields = frozenset(c.path for c in step.changes)
    return Sending(fields, with_changes(Flat({}, frozenset()), step.changes).leaves)


@dataclass
class _Run:
    steps: Sequence[Step]
    context: Context
    store: Store
    seen: Seen
    sent: int = 0
    effects: Mapping[ResourceKey, EdgeEffect] = field(
        default_factory=dict[ResourceKey, EdgeEffect]
    )
    """What the step in flight does to the edges of the profile it writes."""
    earlier: Building | None = None
    """What the store had waiting for the resource of the step in flight before it."""

    async def _read(self, *, sent: bool) -> Snapshot:
        try:
            return await self.context.reread()
        except _FAILED as error:
            if sent:
                raise _Stopped(
                    f"the step was sent, but the re-read after it failed: {error}"
                ) from error
            raise _Stopped(f"the re-read failed: {error}; nothing sent") from error

    async def _reread(self, *, sent: bool) -> None:
        self.context.snapshot = await self._read(sent=sent)
        self.seen = read_snapshot(self.context.snapshot)

    def _before(self, step: Step, sending: Sending) -> None:
        key = step.resource
        write = store_write_before(step, self.context)
        if write is StoreWrite.PENDING:
            self.store.set_pending(key)
        elif write is StoreWrite.MARK_SENDING:
            entry = building_of(self.seen.get(key), sending)
            if key.kind == "Edge" and key in self.context.previous:
                own = with_own_write(entry.reading, sending, self.earlier)
                if own is None:
                    raise _Stopped(
                        "what an earlier write did to the same VLANs cannot be told"
                        " yet; nothing sent"
                    )
                entry = own
            self.store.write_building(key, entry)

    def _put_back(self, key: ResourceKey) -> None:
        """Leave in the store what waited there before a step that sent nothing."""
        if self.earlier is None:
            self.store.drop_building(key)
        else:
            self.store.write_building(key, self.earlier)

    def _later_updates(self, step: Call, index: int) -> tuple[GroupUpdate, ...]:
        return tuple(
            later.operation
            for later in self.steps[index + 1 :]
            if isinstance(later, Call)
            and later.resource == step.resource
            and ops.is_group_update(later.operation)
        )

    async def _send(
        self,
        step: Call,
        ctx: Desired,
        leaves: Leaves,
        also: Sequence[GroupUpdate],
    ) -> _Answered:
        op, key, context = step.operation, step.resource, self.context
        fields = call_fields(op).union(*map(call_fields, also))
        self._before(step, Sending(fields, under(leaves, fields)))
        try:
            made = await send(
                context.client,
                op,
                context.snapshot,
                ctx,
                ids=self.store.id_lines(),
                also=also,
            )
        except VcoUnconfirmedError as error:
            self.sent += 1
            return _Answered(unconfirmed=error)
        except _MAYBE_SENT as error:
            self.sent += 1
            raise _lost(error) from error
        except _FAILED as error:
            raise _Stopped(f"the call failed: {error}; nothing sent") from error
        self.sent += 1
        if ops.is_create(op):
            if made is None:
                raise _Stopped("the step was sent, but the VCO answered no ID")
            self.store.set_id(key, made)
        return _Answered(made)

    async def _call(self, step: Call, index: int) -> None:
        op, context = step.operation, self.context
        desired = context.desired.get(step.resource)
        leaves = {} if desired is None else flatten(desired).leaves
        ctx = Desired.of(
            context.snapshot, context.version(), comment_stamp=context.comment_stamp
        )
        also: tuple[GroupUpdate, ...] = ()
        sends = True
        if ops.is_group_update(op):
            also = self._later_updates(step, index)
            try:
                sends = not unchanged(op, context.snapshot, ctx, also=also)
            except _FAILED as error:
                raise _Stopped(
                    f"cannot build the call: {error}; nothing sent"
                ) from error
        if is_hub_role(op) and (found := self.seen.get(step.resource)) is not None:
            sends = not op.done(found.shown)
        before = context.snapshot
        answered = _Answered()
        if sends:
            answered = await self._send(step, ctx, leaves, also)
        with _telling(answered.unconfirmed):
            if sends:
                await self._reread(sent=True)
            self._verify_call(step, before, answered, leaves)

    def _verify_call(
        self, step: Call, before: Snapshot, answered: _Answered, leaves: Leaves
    ) -> None:
        op, context = step.operation, self.context
        # The call itself changes only the refs, which show the hub and its roles.
        if is_hub_role(op) and module_changed(
            before, context.snapshot, step.resource, "deviceSettings", refs=False
        ):
            raise _Stopped(
                f"the call was made, but {MODULE_NAMES['deviceSettings']} of"
                f" {step.resource.label} changed outside the run meanwhile"
            )
        if answered.unconfirmed is not None and op.verified_by == "unread":
            raise _Stopped("no reading shows whether the call took effect")
        if problems := call_problems(
            op, context.snapshot, answered.made, seen=self.seen, desired=leaves
        ):
            raise _Stopped("; ".join(problems))

    def _outside(self, fetched: Snapshot, index: int) -> None:
        for later in self.steps[index:]:
            if isinstance(later, Write):
                key, source = later.resource, later.source
                if module_changed(self.context.snapshot, fetched, key, source):
                    self.context.changed.add((key, source))

    def _outside_two_writes(self, step: Write, before: Snapshot, index: int) -> None:
        """Mark each second write whose module changed since *before* *step*."""
        for later in self.steps[index + 1 :]:
            if (
                isinstance(later, Write)
                and later.stage is not None
                and later.source != step.source
                and later.resource == step.resource
                and module_changed(
                    before, self.context.snapshot, later.resource, later.source
                )
            ):
                self.context.changed.add((later.resource, later.source))

    async def _built(self, step: Write, index: int) -> tuple[ModuleWrite, Snapshot]:
        key = step.resource
        fetched = await self._read(sent=False)
        try:
            self._outside(fetched, index)
            if (key, step.source) in self.context.changed:
                raise _Stopped(
                    f"{module_label(step)} changed outside the run since it was read;"
                    " nothing sent"
                )
            return build_write(step, fetched, self.context), fetched
        except (PutError, ValidationError) as error:
            raise _Stopped(f"cannot build the write: {error}") from error

    async def _conflict(
        self,
        step: Write,
        built: ModuleWrite,
        fetched: Snapshot,
        error: ConfigConflictError,
    ) -> _Stopped:
        """The stop for a module that changed between *fetched* and the write."""
        if not error.skipped:
            return _Stopped(
                f"the VCO refused the write: {module_label(step)} changed outside"
                " the run since it was read; nothing stored"
            )
        self.sent += 1
        after: Snapshot | Exception | None = None
        if needs_reading(step):
            try:
                after = await self._read(sent=True)
            except _Stopped as stopped:
                after = stopped
        return _Stopped(skipped_told(step, fetched, after, refs=built.refs))

    async def _write(self, step: Write, index: int) -> None:
        key = step.resource
        built, fetched = await self._built(step, index)
        unconfirmed: VcoUnconfirmedError | None = None
        if built.changes:
            is_one_of_two = step.stage is not None and key in self.context.previous
            self._before(step, _changing(step) if is_one_of_two else built.sending)
            self.effects = store_profile_effects(
                step, built.value, fetched, self.context, self.store
            )
            try:
                await write_module(
                    self.context.client,
                    built.module_id,
                    built.data,
                    refs=built.refs,
                    version=built.version,
                    enterprise_id=enterprise_of(fetched),
                )
            except ConfigConflictError as error:
                raise await self._conflict(step, built, fetched, error) from error
            except VcoUnconfirmedError as error:
                unconfirmed = error
            except _MAYBE_SENT as error:
                self.sent += 1
                raise _lost(error) from error
            except _FAILED as error:
                raise _Stopped(f"the call failed: {error}; nothing sent") from error
            self.sent += 1
        with _telling(unconfirmed):
            await self._reread(sent=bool(built.changes))
            self._outside_two_writes(step, fetched, index)
            self._verify_write(step, built)
            if unconfirmed is not None:
                self._shows_the_write(step, built, fetched)

    def _verify_write(self, step: Write, built: ModuleWrite) -> None:
        key = step.resource
        if not removal_kept(step, built, self.context.snapshot):
            raise _Stopped(f"{module_label(step)} reads differently after the write")
        if built.value is None:
            return
        found = self.seen.get(key)
        if found is None:
            raise _Stopped(f"{key.label} reads differently after the write: it is gone")
        if problems := write_problems(
            found, built.value, step.source, preserved=built.preserved
        ):
            raise _Stopped(
                f"{key.label} reads differently after the write: {', '.join(problems)}"
            )

    def _shows_the_write(
        self, step: Write, built: ModuleWrite, fetched: Snapshot
    ) -> None:
        """Stop unless the re-read shows the unconfirmed write took effect."""
        key, source = step.resource, step.source
        # The checked values do not show all of a write, such as a fill it adds.
        if not module_changed(
            fetched, self.context.snapshot, key, source, refs=not built.changes_data
        ):
            raise _Stopped(
                f"the re-read does not show that {module_label(step)} changed"
            )
        # A creation write carries no user value, so its data is checked here.
        if (
            built.value is None
            and not step.removes
            and not creation_kept(built, self.context.snapshot, key, source)
        ):
            raise _Stopped(f"{module_label(step)} reads differently after the write")

    async def run(self, index: int) -> None:
        step, sent, before = self.steps[index], self.sent, self.seen
        self.effects = {}
        self.earlier = waiting(step.resource, self.context, self.store)
        try:
            if isinstance(step, Call):
                await self._call(step, index)
            else:
                await self._write(step, index)
        except _Stopped as stopped:
            if self.sent == sent and _made_nothing(stopped.__cause__):
                drop_profile_effects(self.effects, self.context, self.store)
                match store_write_unsent(step, self.context):
                    case StoreWrite.DROP_LINE:
                        self.store.drop_pending(step.resource)
                    case StoreWrite.DROP_MARK:
                        self._put_back(step.resource)
                    case _:
                        pass
            raise
        key, later = step.resource, self.steps[index + 1 :]
        record_step(
            step,
            last=all(s.resource != key for s in later),
            context=self.context,
            store=self.store,
            observations=self.seen,
            earlier=self.earlier,
        )
        record_profile_effects(self.effects, self.context, self.store, after=self.seen)
        record_effects(later, self.context, self.store, before=before, after=self.seen)


async def execute(
    steps: Sequence[Step],
    context: Context,
    store: Store,
    *,
    limit: int | None = None,
) -> Executed:
    """Run *steps* in order, at most *limit*; stop at the first that fails.

    State the store refuses raises `StateSaveError`.
    """
    with refusals_as_failed_saves():
        check_completions(context)
        run = _Run(steps, context, store, read_snapshot(context.snapshot))
        for index, step in enumerate(steps):
            stop: str | None = None
            verified = run.seen
            if limit is not None and index >= limit:
                stop = "step limit"
            else:
                try:
                    await run.run(index)
                except _Stopped as stopped:
                    stop = str(stopped)
            if stop is not None:
                stopped_at = Stop(index + 1, render_step(step), stop)
                return Executed(index, run.sent, stopped_at, verified)
        record_unstepped(context, store, {s.resource for s in steps}, run.seen)
        missed = unwritten_fill(context)
        if missed is not None:
            write = Write(missed.resource, missed.module, (), "build")
            reason = "the run has no write of the module to complete it"
            return Executed(
                len(steps),
                run.sent,
                Stop(len(steps) + 1, render_step(write), reason),
                run.seen,
            )
        record_unwritten_completions(context, store)
        return Executed(len(steps), run.sent, None, run.seen)
