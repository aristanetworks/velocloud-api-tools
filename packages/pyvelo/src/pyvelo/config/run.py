"""One apply: plan the run, then schedule and execute it."""

from collections.abc import Callable
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

from pyvelo.client.exceptions import VcoError
from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.config.bindings.desired import CommentStamp
from pyvelo.config.compliance import completing_steps
from pyvelo.config.execute import execute
from pyvelo.config.execute_write import put_data
from pyvelo.config.life import Life
from pyvelo.config.load import Documents
from pyvelo.config.plan import resource_order
from pyvelo.config.plan_run import plan_run, selected, unix_ms
from pyvelo.config.rule_comments import adds_comments
from pyvelo.config.run_report import RunReport, stuck_of
from pyvelo.config.selection import (
    NOTHING_CHOSEN,
    Chosen,
    Selection,
)
from pyvelo.config.state import StateStore
from pyvelo.config.state_folder import FolderStore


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
    )
    if isinstance(planned, RunReport):
        return planned
    context = planned.context
    if adds_comments(planned.plan.resources, context.scheduled):
        try:
            owner = await client.token_owner()
        except VcoError as error:
            refused = f"the author of the comments the run adds is not found: {error}"
            return RunReport(
                planned.plan,
                None,
                refused,
                planned.claims,
                None,
                planned.guarded,
                files=documents.files,
            )
        context.comment_stamp = CommentStamp.at(datetime.now(UTC), owner.username)
    unverified = (
        *sorted(planned.claims.claimed, key=resource_order),
        *sorted(planned.lives.keys(Life.UNMARKED), key=resource_order),
    )
    stuck = stuck_of(planned.scheduled, planned.lives.by_key)
    scheduled = replace(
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
    executed = await execute(scheduled.steps, context, store, limit=limit)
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
