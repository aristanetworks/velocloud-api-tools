"""One apply: plan the run, then schedule and execute it."""

from collections.abc import Callable, Generator
from contextlib import contextmanager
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
from pyvelo.manage.run_report import RunReport, stuck_of, written_of
from pyvelo.manage.schedule import Schedule
from pyvelo.manage.selection import (
    NOTHING_CHOSEN,
    Chosen,
    Selection,
)
from pyvelo.manage.state import StateError, StateSaveError, same_state
from pyvelo.manage.state_files import opened_store
from pyvelo.manage.state_store import Store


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


@contextmanager
def _sending() -> Generator[None]:
    """Raise a store refusal inside it as a failed save: steps may have been sent."""
    try:
        yield
    except StateSaveError:
        raise
    except StateError as error:
        raise StateSaveError(f"the state could not be saved: {error}") from error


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
) -> RunReport:
    """Apply *documents* to the VCO; record *commit* if the run did all and changed.

    *complete* also completes each profile module in the files that lacks a block
    of the release's fill, with a write of the module as read when it has no other.
    *rolled_back* is what a roll back writes back over (see `roll_back`). State that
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
    )
    if isinstance(planned, RunReport):
        return planned
    unverified = (
        *sorted(planned.claims.claimed, key=resource_order),
        *sorted(planned.lives.keys(Life.UNMARKED), key=resource_order),
    )
    stuck = stuck_of(planned.scheduled, planned.lives.by_key)
    scheduled = full_schedule(planned)
    with _sending():
        executed = await execute(scheduled.steps, planned.context, store, limit=limit)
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
        written_of(planned.plan, scheduled.steps, executed),
    )
    if report.ok and not same_state(store.state.contents(), before):
        with _sending():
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
    State that cannot be read or saved raises `StateError`.
    """
    found = await selected(
        documents, client, root, selection, verb="rollback", version=version
    )
    if isinstance(found, RunReport):
        return found
    with opened_store(root, documents.target.name) as store:
        return await apply(
            documents,
            client,
            store,
            commit=commit,
            limit=limit,
            version=version,
            rolled_back=found.chosen,
        )
