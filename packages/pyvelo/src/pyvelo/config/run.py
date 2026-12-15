"""One apply: observe, claim lost creates, plan, schedule and execute."""

import time
from collections.abc import (
    Awaitable,
    Callable,
    Collection,
    Iterable,
    Iterator,
    Sequence,
)
from dataclasses import dataclass, replace

from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.client.schemas.configuration import GetApplicationsResult
from pyvelo.config.defaults import with_defaults
from pyvelo.config.execute import Executed, execute
from pyvelo.config.execute_record import Context
from pyvelo.config.flatten import render_path
from pyvelo.config.guard import Guarded, blocked, guarded, refreshed
from pyvelo.config.identity import ids_by_name
from pyvelo.config.load import Documents
from pyvelo.config.model import RESOURCES, ResourceKey
from pyvelo.config.observe import ObserveError, observe, read_catalogue
from pyvelo.config.ownership import Kind
from pyvelo.config.pending import Claims, claims
from pyvelo.config.plan import Plan, resource_order
from pyvelo.config.read import Observation, Seen, observed_flat, read_snapshot
from pyvelo.config.referrers import foreign_references
from pyvelo.config.safety import ScheduleRefused
from pyvelo.config.schedule import Schedule, schedule
from pyvelo.config.schedule_io import plan_from, render_schedule
from pyvelo.config.snapshot import Snapshot
from pyvelo.config.state import Building, State, StateError, StateStore, forget
from pyvelo.config.steps import Step

_NO_CLAIMS = Claims({}, frozenset())
_GUARDED = "changed outside the run since its last verified step: {}; not overwritten"
_WAITS = "waits on {}, which changed outside the run"


@dataclass(frozen=True)
class RunReport:
    """What one apply planned, scheduled, refused, claimed and executed."""

    plan: Plan | None
    schedule: Schedule | None
    refused: str | None
    claims: Claims
    executed: Executed | None
    guarded: tuple[Guarded, ...] = ()

    @property
    def ok(self) -> bool:
        """Nothing refused or guarded, and every step done."""
        return (
            self.refused is None
            and not self.guarded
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
        lines = store.id_lines()
        return await observe(
            client,
            enterprise=documents.target.enterprise,
            names=resource_names(documents, (k for k, v in lines.items() if v is None)),
            ids={key: number for key, number in lines.items() if number is not None},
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
    observations: Seen | None = None,
) -> Context:
    """The context *steps* run in, from what was observed and stored."""
    seen = read_snapshot(snapshot) if observations is None else observations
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


def _reason(guard: Guarded) -> str:
    if guard.needs is not None:
        return _WAITS.format(guard.needs.label)
    return _GUARDED.format(", ".join(render_path(p) for p in guard.paths))


def _without(documents: Documents, keys: Collection[ResourceKey]) -> Documents:
    def kept[V](kind: Kind, group: dict[str, V]) -> dict[str, V]:
        return {n: v for n, v in group.items() if ResourceKey(kind, n) not in keys}

    return replace(
        documents,
        address_groups=kept("AddressGroup", dict(documents.address_groups)),
        profiles=kept("Profile", dict(documents.profiles)),
        edges=kept("Edge", dict(documents.edges)),
        files={k: f for k, f in documents.files.items() if k not in keys},
    )


def narrowed(
    desired: Documents,
    observations: Seen,
    blocked: Sequence[Guarded],
    recorded: Collection[ResourceKey],
) -> tuple[Documents, dict[ResourceKey, Observation]]:
    """D and the observations with each *blocked* resource wholly held or left out."""
    seen = dict(observations)
    dropped: set[ResourceKey] = set()
    for guard in blocked:
        key, found = guard.key, seen.get(guard.key)
        if desired.get(key) is None:
            _ = seen.pop(key, None)
        elif found is not None:
            seen[key] = replace(found, held={(): _reason(guard)})
        elif key not in recorded:
            dropped.add(key)
    return _without(desired, dropped), seen


def _unblocked(scheduled: Schedule, blocked: Collection[ResourceKey]) -> Schedule:
    return replace(
        scheduled,
        steps=tuple(s for s in scheduled.steps if s.resource not in blocked),
        held=tuple(h for h in scheduled.held if h.resource not in blocked),
    )


def _claim(state: State, snapshot: Snapshot, seen: Seen, store: StateStore) -> Claims:
    found = {
        ResourceKey(kind, name): number
        for kind in RESOURCES
        for name, number in ids_by_name(kind, snapshot).items()
    }
    made = claims(state.pending, found, state.ids)
    for key, number in made.claimed.items():
        store.set_id(key, number)
        if key in seen:
            store.write_building(key, Building(observed_flat(seen[key]).leaves))
    for key in made.dropped:
        store.drop_id(key)
    return made


def _forget_gone(
    state: State, documents: Documents, seen: Seen, store: StateStore
) -> None:
    for key in state.engine_created:
        if documents.get(key) is None and key not in seen:
            forget(store, key)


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
    changes = store.changes
    try:
        state = store.load()
    except StateError as error:
        return RunReport(None, None, str(error), _NO_CLAIMS, None)
    try:
        catalogue = await read_catalogue(client, enterprise=documents.target.enterprise)
        reread = reader(client, documents, store, catalogue)
        snapshot = await reread()
    except ObserveError as error:
        return RunReport(None, None, str(error), _NO_CLAIMS, None)
    seen = read_snapshot(snapshot)
    made = _claim(state, snapshot, seen, store)
    _forget_gone(state, documents, seen, store)
    state = store.load()
    observed = {key: observed_flat(o) for key, o in seen.items()}
    building = state.engine_created - state.previous.keys()
    fresh = refreshed(state, observed, documents, building)
    for key, reading in fresh.items():
        store.write_building(key, reading)
    after = replace(state, building={**state.building, **fresh})
    guards = guarded(after, observed, building)
    held = blocked(guards, documents)
    desired, seen = narrowed(documents, seen, held, state.ids)
    keys = {guard.key for guard in held}
    abandoned = {key for key in keys if documents.get(key) is None}
    created = state.engine_created - abandoned
    planned = plan_from(desired, state.previous, seen, created)
    managed = {key for key, _ in documents.resources()} | set(state.ids)
    try:
        scheduled = schedule(
            planned, desired, seen, foreign_references(snapshot, managed)
        )
    except ScheduleRefused as error:
        return RunReport(planned, None, str(error), made, None, held)
    scheduled = _unblocked(scheduled, keys)
    context = context_of(
        client=client,
        reread=reread,
        snapshot=snapshot,
        documents=desired,
        state=state,
        planned=planned,
        steps=scheduled.steps,
        version=version,
        observations=seen,
    )
    executed = await execute(scheduled.steps, context, store, limit=limit)
    report = RunReport(planned, scheduled, None, made, executed, held)
    if report.ok and store.changes > changes:
        store.set_applied(commit)
    return report


def _claim_lines(made: Claims) -> Iterator[str]:
    for key in sorted(made.claimed, key=resource_order):
        yield f"claimed {key.label}: the VCO holds it as {made.claimed[key]}"
    for key in sorted(made.dropped, key=resource_order):
        yield f"dropped {key.label}: pending, and no object has its name"


def render_report(report: RunReport) -> str:
    """The schedule, the refusal or stop if any, the guards, then the claims."""
    text = "" if report.schedule is None else render_schedule(report.schedule)
    lines: list[str] = []
    if report.refused is not None:
        lines.append(report.refused)
    stop = None if report.executed is None else report.executed.stop
    if stop is not None:
        lines.append(f"stopped at step {stop.step} ({stop.rendered}): {stop.reason}")
    lines.extend(f"{g.key.label}: {_reason(g)}" for g in report.guarded)
    lines.extend(_claim_lines(report.claims))
    return text + "".join(f"{line}\n" for line in lines)
