"""One apply: plan the run, then schedule and execute it."""

from collections.abc import Callable
from dataclasses import replace
from pathlib import Path

from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.manage.compliance import completing_steps
from pyvelo.manage.execute import execute
from pyvelo.manage.execute_write import put_data
from pyvelo.manage.life import Life
from pyvelo.manage.load import Documents
from pyvelo.manage.plan import resource_order
from pyvelo.manage.plan_run import Planned, plan_run, selected, unix_ms
from pyvelo.manage.run_report import RunReport, stuck_of
from pyvelo.manage.schedule import Schedule
from pyvelo.manage.selection import (
    NOTHING_CHOSEN,
    Chosen,
    Selection,
)
from pyvelo.manage.state import StateStore
from pyvelo.manage.state_folder import FolderStore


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


async def carry_out(
    planned: Planned,
    documents: Documents,
    store: StateStore,
    *,
    limit: int | None = None,
) -> RunReport:
    """Send what *planned* schedules, checking each step by reading it back."""
    context = planned.context
    unverified = (
        *sorted(planned.claims.claimed, key=resource_order),
        *sorted(planned.lives.keys(Life.UNMARKED), key=resource_order),
    )
    stuck = stuck_of(planned.scheduled, planned.lives.by_key)
    scheduled = full_schedule(planned)
    executed = await execute(scheduled.steps, context, store, limit=limit)
    return RunReport(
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
    )


async def apply(  # noqa: PLR0913 (the run's inputs and test-only knobs)
    documents: Documents,
    client: VcoClientProtocol,
    store: StateStore,
    *,
    commit: str,
    limit: int | None = None,
    version: Callable[[], str] = unix_ms,
    complete: bool = False,
    rolled_back: Chosen = NOTHING_CHOSEN,
) -> RunReport:
    """Apply *documents* to the VCO; record *commit* if the run did all and changed.

    *complete* also completes each profile module in the files that lacks a block
    of the release's fill, with a write of the module as read when it has no other.
    *rolled_back* is what a roll back writes back over (see `roll_back`).
    """
    changes = store.changes
    planned = await plan_run(
        documents,
        client,
        store,
        version=version,
        complete=complete,
        rolled_back=rolled_back,
        stamps_comments=True,
    )
    if isinstance(planned, RunReport):
        return planned
    report = await carry_out(planned, documents, store, limit=limit)
    if report.ok and store.changes > changes:
        store.set_applied(commit)
    return report


async def roll_back(  # noqa: PLR0913 (the run's inputs, what it rolls back, test knobs)
    documents: Documents,
    client: VcoClientProtocol,
    root: Path,
    selection: Selection,
    *,
    commit: str,
    limit: int | None = None,
    version: Callable[[], str] = unix_ms,
) -> RunReport:
    """Apply *documents* over the VCO's changes *selection* names, state under *root*.

    The selection is checked against a plan that writes nothing; a selection it
    refuses raises `SelectionRefused`, and a run refused before planning is returned.
    """
    found = await selected(
        documents, client, root, selection, verb="rollback", version=version
    )
    if isinstance(found, RunReport):
        return found
    store = FolderStore(root, documents.target.name)
    return await apply(
        documents,
        client,
        store,
        commit=commit,
        limit=limit,
        version=version,
        rolled_back=found.chosen,
    )
