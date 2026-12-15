"""One apply: observe, claim lost creates, plan, schedule and execute."""

import time
from collections.abc import Awaitable, Callable, Iterable, Iterator, Sequence
from dataclasses import dataclass

from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.client.schemas.configuration import GetApplicationsResult
from pyvelo.config.defaults import with_defaults
from pyvelo.config.execute import Executed, execute
from pyvelo.config.execute_record import Context
from pyvelo.config.identity import ids_by_name
from pyvelo.config.load import Documents
from pyvelo.config.model import RESOURCES, ResourceKey
from pyvelo.config.observe import ObserveError, observe, read_catalogue
from pyvelo.config.ownership import Kind
from pyvelo.config.pending import Claims, claims
from pyvelo.config.plan import Plan, resource_order
from pyvelo.config.read import observed_flat, read_snapshot
from pyvelo.config.referrers import foreign_references
from pyvelo.config.safety import ScheduleRefused
from pyvelo.config.schedule import Schedule, schedule
from pyvelo.config.schedule_io import plan_from, render_schedule
from pyvelo.config.snapshot import Snapshot
from pyvelo.config.state import State, StateStore
from pyvelo.config.steps import Step

_NO_CLAIMS = Claims({}, frozenset())


@dataclass(frozen=True)
class RunReport:
    """What one apply planned, scheduled, refused, claimed and executed."""

    plan: Plan | None
    schedule: Schedule | None
    refused: str | None
    claims: Claims
    executed: Executed | None

    @property
    def ok(self) -> bool:
        """Nothing refused and every step done."""
        return (
            self.refused is None
            and self.executed is not None
            and self.executed.stop is None
        )


def _unix_ms() -> str:
    return str(time.time_ns() // 1_000_000)


def resource_names(
    documents: Documents, extra: Iterable[ResourceKey] = ()
) -> dict[Kind, frozenset[str]]:
    """The names of the files' resources and of *extra*, by kind."""
    keys = [*(key for key, _ in documents.resources()), *extra]
    return {
        kind: frozenset(k.name for k in keys if k.kind == kind)
        for kind in RESOURCES
        if any(k.kind == kind for k in keys)
    }


def reader(
    client: VcoClientProtocol,
    documents: Documents,
    store: StateStore,
    catalogue: GetApplicationsResult | None = None,
) -> Callable[[], Awaitable[Snapshot]]:
    """A full observe of the files' names and the stored IDs and pending creates."""

    async def reread() -> Snapshot:
        state = store.load()
        return await observe(
            client,
            enterprise=documents.target.enterprise,
            names=resource_names(documents, state.pending),
            ids=state.ids,
            catalogue=catalogue,
        )

    return reread


def context_of(  # noqa: PLR0913 (the parts of a run's context)
    *,
    client: VcoClientProtocol,
    reread: Callable[[], Awaitable[Snapshot]],
    snapshot: Snapshot,
    documents: Documents,
    state: State,
    planned: Plan,
    steps: Sequence[Step],
    version: Callable[[], str],
) -> Context:
    """The context *steps* run in, from what was observed and stored."""
    seen = read_snapshot(snapshot)
    observed = {key: observed_flat(o) for key, o in seen.items()}
    return Context(
        client=client,
        reread=reread,
        snapshot=snapshot,
        desired=dict(with_defaults(documents, observed).resources()),
        plan=planned,
        previous=dict(state.previous),
        new=set(),
        version=version,
        holds={key: o.held for key, o in seen.items() if o.held},
        scheduled=frozenset(s.resource for s in steps),
    )


def _claim(state: State, snapshot: Snapshot, store: StateStore) -> Claims:
    found = {
        ResourceKey(kind, name): number
        for kind in RESOURCES
        for name, number in ids_by_name(kind, snapshot).items()
    }
    made = claims(state.pending, found, state.ids)
    for key, number in made.claimed.items():
        store.set_id(key, number)
    for key in made.dropped:
        store.drop_id(key)
    return made


async def apply(  # noqa: PLR0913 (the run's inputs and test-only knobs)
    documents: Documents,
    client: VcoClientProtocol,
    store: StateStore,
    *,
    commit: str,
    limit: int | None = None,
    version: Callable[[], str] = _unix_ms,
) -> RunReport:
    """Apply *documents* to the VCO; record *commit* if the run did all and changed."""
    changes, state = store.changes, store.load()
    try:
        catalogue = await read_catalogue(client, enterprise=documents.target.enterprise)
        reread = reader(client, documents, store, catalogue)
        snapshot = await reread()
    except ObserveError as error:
        return RunReport(None, None, str(error), _NO_CLAIMS, None)
    made = _claim(state, snapshot, store)
    state = store.load()
    seen = read_snapshot(snapshot)
    planned = plan_from(documents, state.previous, seen, state.engine_created)
    managed = {key for key, _ in documents.resources()} | set(state.ids)
    try:
        scheduled = schedule(
            planned, documents, seen, foreign_references(snapshot, managed)
        )
    except ScheduleRefused as error:
        return RunReport(planned, None, str(error), made, None)
    steps = scheduled.steps
    context = context_of(
        client=client,
        reread=reread,
        snapshot=snapshot,
        documents=documents,
        state=state,
        planned=planned,
        steps=steps,
        version=version,
    )
    executed = await execute(steps, context, store, limit=limit)
    report = RunReport(planned, scheduled, None, made, executed)
    if report.ok and store.changes > changes:
        store.set_applied(commit)
    return report


def _claim_lines(made: Claims) -> Iterator[str]:
    for key in sorted(made.claimed, key=resource_order):
        yield f"claimed {key.label}: the VCO holds it as {made.claimed[key]}"
    for key in sorted(made.dropped, key=resource_order):
        yield f"dropped {key.label}: pending, and no object has its name"


def render_report(report: RunReport) -> str:
    """The schedule, the refusal or stop if any, then the claims."""
    text = "" if report.schedule is None else render_schedule(report.schedule)
    lines: list[str] = []
    if report.refused is not None:
        lines.append(report.refused)
    stop = None if report.executed is None else report.executed.stop
    if stop is not None:
        lines.append(f"stopped at step {stop.step} ({stop.rendered}): {stop.reason}")
    lines.extend(_claim_lines(report.claims))
    return text + "".join(f"{line}\n" for line in lines)
