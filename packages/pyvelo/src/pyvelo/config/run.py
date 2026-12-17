"""One apply: plan the run, then schedule and execute it."""

from collections.abc import Callable
from dataclasses import replace
from pathlib import Path
from typing import Final

from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.config.compliance import completing_steps
from pyvelo.config.execute import execute
from pyvelo.config.life import Life
from pyvelo.config.load import Documents
from pyvelo.config.plan import Plan, resource_order
from pyvelo.config.plan_run import (
    NOTHING_ROLLED_BACK,
    Planned,
    plan_run,
    plan_unwritten,
    unix_ms,
)
from pyvelo.config.run_report import RunReport, stuck_of
from pyvelo.config.selection import Chosen, Selection, SelectionRefused, chosen
from pyvelo.config.state import StateStore
from pyvelo.config.state_folder import FolderStore

_RENAMED_WHILE_BUILT: Final = (
    "{}: renamed outside the run to {} while being built; rolling that back is not"
    " supported yet"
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
    rolled_back: Chosen = NOTHING_ROLLED_BACK,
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
    )
    if isinstance(planned, RunReport):
        return planned
    context = planned.context
    unverified = (
        *sorted(planned.claims.claimed, key=resource_order),
        *sorted(planned.lives.keys(Life.UNMARKED), key=resource_order),
    )
    stuck = stuck_of(planned.scheduled, planned.lives.by_key)
    scheduled = replace(
        planned.scheduled,
        steps=completing_steps(
            planned.scheduled.steps, context.decisions, context.fill, context.snapshot
        ),
        compliance=planned.prepared.compliance,
    )
    executed = await execute(scheduled.steps, context, store, limit=limit)
    report = RunReport(
        planned.plan,
        scheduled,
        None,
        planned.claims,
        executed,
        planned.held,
        unverified,
        stuck,
        planned.renames,
        documents.files,
    )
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
    planned = await plan_unwritten(documents, client, root, version=version)
    match planned:
        case (
            Planned(plan=plan, held=guarded)
            | RunReport(plan=Plan() as plan, guarded=guarded)
        ):
            pass
        case RunReport():
            return planned
    picked = chosen(
        selection, verb="rollback", plan=plan, guarded=guarded, documents=documents
    )
    if renamed := [g for g in picked.guarded if g.renamed_to is not None]:
        raise SelectionRefused(
            tuple(
                _RENAMED_WHILE_BUILT.format(g.key.label, g.renamed_to) for g in renamed
            )
        )
    store = FolderStore(root, documents.target.name)
    return await apply(
        documents,
        client,
        store,
        commit=commit,
        limit=limit,
        version=version,
        rolled_back=picked,
    )
