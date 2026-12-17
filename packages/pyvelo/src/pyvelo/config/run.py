"""One apply: plan the run, then schedule and execute it."""

from collections.abc import Callable
from dataclasses import replace

from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.config.compliance import completing_steps
from pyvelo.config.execute import execute
from pyvelo.config.life import Life
from pyvelo.config.load import Documents
from pyvelo.config.plan import resource_order
from pyvelo.config.plan_run import plan_run, unix_ms
from pyvelo.config.run_report import RunReport, stuck_of
from pyvelo.config.state import StateStore


async def apply(  # noqa: PLR0913 (the run's inputs and test-only knobs)
    documents: Documents,
    client: VcoClientProtocol,
    store: StateStore,
    *,
    commit: str,
    limit: int | None = None,
    version: Callable[[], str] = unix_ms,
    complete: bool = False,
) -> RunReport:
    """Apply *documents* to the VCO; record *commit* if the run did all and changed.

    *complete* also completes each profile module in the files that lacks a block
    of the release's fill, with a write of the module as read when it has no other.
    """
    changes = store.changes
    planned = await plan_run(
        documents, client, store, version=version, complete=complete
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
