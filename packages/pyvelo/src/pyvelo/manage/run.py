"""One apply: plan the run, then schedule and execute it."""

from collections.abc import Callable
from dataclasses import replace

from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.manage.compliance import completing_steps
from pyvelo.manage.execute import execute
from pyvelo.manage.execute_write import put_data
from pyvelo.manage.high_availability_report import (
    changed_high_availability,
    stored_high_availability_of,
)
from pyvelo.manage.life import Life
from pyvelo.manage.load import Documents
from pyvelo.manage.needed_rights import rights_of
from pyvelo.manage.plan import resource_order
from pyvelo.manage.plan_run import (
    BeforeWrites,
    Planned,
    plan_run,
    plan_unwritten,
    selected,
    unix_ms,
)
from pyvelo.manage.rights import Right
from pyvelo.manage.run_report import (
    RunReport,
    removable_entries,
    stuck_of,
    written_of,
)
from pyvelo.manage.schedule import Schedule
from pyvelo.manage.selection import (
    NOTHING_CHOSEN,
    Chosen,
    Selection,
    SelectionRefused,
)
from pyvelo.manage.state import State, same_state
from pyvelo.manage.state_store import Store, refusals_as_failed_saves


def full_schedule(planned: Planned) -> Schedule:
    """What *planned* schedules, each write with the defaults it also adds."""
    context = planned.context
    return replace(
        planned.scheduled,
        steps=completing_steps(
            planned.scheduled.steps,
            context.decisions,
            context.fill,
            context.snapshot,
            put=lambda write: put_data(write, context.snapshot, context),
        ),
        compliance=planned.prepared.compliance,
    )


def rights_needed(planned: Planned) -> frozenset[Right]:
    """The rights that the steps of *planned* need, besides those of the reads."""
    return rights_of(full_schedule(planned).steps)


async def tried_rights(
    documents: Documents,
    client: VcoClientProtocol,
    state: State,
    selection: Selection | None = None,
) -> frozenset[Right]:
    """`rights_needed` of a run on *state* that saves nothing; none if it is refused.

    *selection* is what a roll back writes back over; None is for an apply.
    """
    rolled_back = NOTHING_CHOSEN
    if selection is not None:
        try:
            found = await selected(documents, client, state, selection, verb="rollback")
        except SelectionRefused:
            return frozenset()
        if isinstance(found, RunReport):
            return frozenset()
        rolled_back = found.chosen
    planned = await plan_unwritten(documents, client, state, rolled_back=rolled_back)
    return frozenset() if isinstance(planned, RunReport) else rights_needed(planned)


async def apply(  # noqa: PLR0913 (the run's inputs and test-only knobs)
    documents: Documents,
    client: VcoClientProtocol,
    store: Store,
    *,
    commit: str,
    limit: int | None = None,
    version: Callable[[], str] = unix_ms,
    complete: bool = False,
    rolled_back: Chosen = NOTHING_CHOSEN,
    before_writes: BeforeWrites | None = None,
    author: str | None = None,
) -> RunReport:
    """Apply *documents* to the VCO; record *commit* if the run did all and changed.

    *complete* also completes each profile module in the files that lacks a block
    of the release's fill, with a write of the module as read when it has no other.
    *rolled_back* is what a roll back writes back over (see `roll_back`).
    *before_writes* is not called for a run that its plan refuses. *author* wrote the
    comments that the run adds; the token's user when it is None. State that
    cannot be saved raises `StateError`; once steps are run, always `StateSaveError`.
    """
    before = store.state.contents()
    planned = await plan_run(
        documents,
        client,
        store,
        version=version,
        complete=complete,
        rolled_back=rolled_back,
        stamps_comments=True,
        author=author,
        before_writes=before_writes,
    )
    if isinstance(planned, RunReport):
        return planned
    unverified = (
        *sorted(planned.claims.claimed, key=resource_order),
        *sorted(planned.lives.keys(Life.UNREAD), key=resource_order),
    )
    stuck = stuck_of(planned.scheduled, planned.lives.by_key)
    scheduled = full_schedule(planned)
    pairs = changed_high_availability(planned.plan, scheduled, planned.context.snapshot)
    executed = await execute(scheduled.steps, planned.context, store, limit=limit)
    written = written_of(planned.plan, scheduled.steps, executed)
    report = RunReport(
        planned.plan,
        scheduled,
        None,
        planned.claims,
        executed,
        planned.guarded,
        unverified,
        stuck,
        planned.renames,
        documents.files,
        written,
        forgotten=planned.forgotten,
        removable=removable_entries(documents.target, store.id_lines()),
        high_availability=tuple(
            stored_high_availability_of(
                pairs,
                (done.key for done in written),
                executed.seen,
                planned.context.snapshot,
            )
        ),
    )
    if report.ok and not same_state(store.state.contents(), before):
        with refusals_as_failed_saves():
            store.set_applied(commit)
    return report


async def roll_back(  # noqa: PLR0913 (the run's inputs, what it rolls back, test knobs)
    documents: Documents,
    client: VcoClientProtocol,
    store: Store,
    selection: Selection,
    *,
    commit: str,
    limit: int | None = None,
    version: Callable[[], str] = unix_ms,
    before_writes: BeforeWrites | None = None,
    author: str | None = None,
) -> RunReport:
    """Apply *documents* over the VCO's changes *selection* names, state in *store*.

    The selection is checked against a plan that saves nothing; a selection it
    refuses raises `SelectionRefused`, and a run refused before planning is returned.
    *before_writes* gets the plan of the run, not that check's. State that cannot be
    saved raises `StateError`.
    """
    found = await selected(
        documents, client, store.state, selection, verb="rollback", version=version
    )
    if isinstance(found, RunReport):
        return found
    return await apply(
        documents,
        client,
        store,
        commit=commit,
        limit=limit,
        version=version,
        rolled_back=found.chosen,
        before_writes=before_writes,
        author=author,
    )
