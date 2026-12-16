"""One apply: observe, claim lost creates, plan, schedule and execute."""

import time
from collections.abc import Awaitable, Callable, Collection, Mapping, Sequence
from dataclasses import replace

from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.client.schemas.configuration import GetApplicationsResult
from pyvelo.config.bindings.helpers import module_data
from pyvelo.config.compare import same_value
from pyvelo.config.completion import (
    CompletionError,
    Decision,
    Inputs,
    WriteKind,
    decide,
)
from pyvelo.config.defaults import with_defaults
from pyvelo.config.execute import execute
from pyvelo.config.execute_record import Context
from pyvelo.config.flatten import FieldPath, render_path
from pyvelo.config.guard import Guarded
from pyvelo.config.identity import (
    followed,
    ids_by_name,
    locate_all,
    on_id_lines,
    wires_of,
)
from pyvelo.config.life import Life
from pyvelo.config.lifecycle import LifecycleError, life_of, scheduled_life
from pyvelo.config.lives import facts_of, lives
from pyvelo.config.load import Documents
from pyvelo.config.model import RESOURCES, ResourceKey
from pyvelo.config.observe import ObserveError, observe, read_catalogue, read_release
from pyvelo.config.pending import Claims, claims
from pyvelo.config.plan import Plan, resource_order
from pyvelo.config.read import (
    Observation,
    Seen,
    observed_flat,
    observed_flats,
    read_snapshot,
)
from pyvelo.config.referrers import foreign_references
from pyvelo.config.run_report import RunReport, Stuck, guard_reason
from pyvelo.config.safety import ScheduleRefused
from pyvelo.config.schedule import Schedule, schedule
from pyvelo.config.schedule_io import plan_from
from pyvelo.config.snapshot import ProfileWire, Snapshot
from pyvelo.config.state import (
    Building,
    ModuleKey,
    State,
    StateError,
    StateStore,
    forget,
)
from pyvelo.config.steps import Step, Write
from pyvelo.wire.fills import (
    Fill,
    FilledModule,
    blocks_added,
    fill_for,
    is_filled_module,
    missing,
)

_NO_CLAIMS = Claims({}, frozenset())


def _unix_ms() -> str:
    return str(time.time_ns() // 1_000_000)


def reader(
    client: VcoClientProtocol,
    documents: Documents,
    store: StateStore,
    *,
    catalogue: GetApplicationsResult | None = None,
    release: str,
) -> Callable[[], Awaitable[Snapshot]]:
    """An observe of the named, recorded and pending objects, renames followed."""

    async def reread() -> Snapshot:
        lines = store.id_lines()
        ids = {key: number for key, number in lines.items() if number is not None}
        found = await observe(
            client,
            enterprise=documents.target.enterprise,
            names=documents.resource_names(
                key for key, number in lines.items() if number is None
            ),
            ids=ids,
            catalogue=catalogue,
            release=release,
        )
        return followed(found, ids)

    return reread


def _write_kind(
    module: FilledModule, writes: Sequence[Write], *, read: bool
) -> WriteKind:
    if not any(w.source == module for w in writes):
        return WriteKind.NONE
    return WriteKind.ORDINARY if read else WriteKind.CREATION


def _profile_wire(snapshot: Snapshot, key: ResourceKey) -> ProfileWire | None:
    wire = wires_of("Profile", snapshot).get(key.name)
    return wire if isinstance(wire, ProfileWire) else None


def _decisions(
    snapshot: Snapshot,
    documents: Documents,
    state: State,
    steps: Sequence[Step],
    fill: Fill | None,
) -> dict[ModuleKey, Decision]:
    """The completion table's decision for each profile module the run reads or writes.

    A profile not yet read is created this run: it neither complies nor is recorded.
    """
    if fill is None:
        return {}
    by_profile: dict[ResourceKey, list[Write]] = {
        ResourceKey("Profile", name): [] for name in wires_of("Profile", snapshot)
    }
    for step in steps:
        if isinstance(step, Write) and step.resource.kind == "Profile":
            by_profile.setdefault(step.resource, []).append(step)
    found: dict[ModuleKey, Decision] = {}
    for key, written in by_profile.items():
        wire = _profile_wire(snapshot, key)
        in_files = documents.get(key) is not None
        for module in fill.modules:
            at = ModuleKey(key, module)
            inputs = Inputs(
                in_files=in_files,
                write=_write_kind(module, written, read=wire is not None),
                recorded=wire is not None and at in state.completed,
                complies=in_files
                and wire is not None
                and not missing(module, module_data(wire, module), fill),
                completing=False,
            )
            found[at] = decide(inputs)
    return found


def _completing(step: Step, context: Context) -> Step:
    if not isinstance(step, Write) or not is_filled_module(step.source):
        return step
    module = step.source
    fill = context.filling(ModuleKey(step.resource, module))
    if fill is None:
        return step
    wire = _profile_wire(context.snapshot, step.resource)
    if wire is None:
        return replace(step, completes="unread")
    return replace(
        step, completes=blocks_added(module, module_data(wire, module), fill)
    )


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
    observed = observed_flats(seen)
    release = snapshot.release
    fill = None if release is None else fill_for(release)
    return Context(
        client=client,
        reread=reread,
        snapshot=snapshot,
        desired=dict(with_defaults(documents, observed).resources()),
        plan=planned,
        previous=dict(state.previous),
        version=version,
        holds={key: o.held for key, o in seen.items() if o.held},
        scheduled=frozenset(s.resource for s in steps),
        decisions=_decisions(snapshot, documents, state, steps, fill),
        fill=fill,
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
            seen[key] = replace(found, held={(): guard_reason(guard)})
        elif key not in recorded:
            dropped.add(key)
    return desired.without(dropped), seen


def _unblocked(scheduled: Schedule, blocked: Collection[ResourceKey]) -> Schedule:
    return replace(
        scheduled,
        steps=tuple(s for s in scheduled.steps if s.resource not in blocked),
        held=tuple(h for h in scheduled.held if h.resource not in blocked),
    )


def _stuck(
    scheduled: Schedule, by_key: Mapping[ResourceKey, Life]
) -> tuple[Stuck, ...]:
    stepped = {s.resource for s in scheduled.steps}
    wanted: dict[ResourceKey, set[FieldPath]] = {}
    for hold in scheduled.held:
        if not same_value(hold.change.previous, hold.change.desired):
            wanted.setdefault(hold.resource, set()).add(hold.field)
    return tuple(
        Stuck(key, tuple(sorted(wanted[key], key=render_path)))
        for key in sorted(by_key, key=resource_order)
        if scheduled_life(by_key[key], held=key in wanted, stepped=key in stepped)
        is Life.STUCK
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
        store.write_building(key, Building(observed_flat(seen[key]).leaves))
    for key in made.dropped:
        store.drop_id(key)
    return made


def _forget_gone(
    state: State, documents: Documents, snapshot: Snapshot, store: StateStore
) -> None:
    located = locate_all(state.engine_created, snapshot, state.ids)
    for key, where in located.items():
        if life_of(facts_of(key, state, documents, where)) is Life.GONE:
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
        release = await read_release(client)
        reread = reader(client, documents, store, catalogue=catalogue, release=release)
        snapshot = await reread()
    except ObserveError as error:
        return RunReport(None, None, str(error), _NO_CLAIMS, None)
    seen = read_snapshot(snapshot)
    made = _claim(state, snapshot, seen, store)
    _forget_gone(state, documents, snapshot, store)
    state = store.load()
    try:
        found = lives(state, documents, seen, snapshot)
    except LifecycleError as error:
        return RunReport(None, None, str(error), made, None)
    if found.refused:
        refused = "\n".join(r.render() for r in found.refused)
        return RunReport(None, None, refused, made, None)
    for key, reading in found.fresh.items():
        store.write_building(key, reading)
    held = found.blocked
    desired, seen = narrowed(documents, seen, held, state.ids)
    planned = plan_from(
        desired, state.previous, seen, state.engine_created, found.compared
    )
    stated = {key for key, _ in documents.resources()}
    managed = stated | set(state.ids) | on_id_lines(snapshot, state.ids)
    try:
        scheduled = _unblocked(
            schedule(planned, desired, seen, foreign_references(snapshot, managed)),
            found.keys(Life.GUARDED, Life.WAITING),
        )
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
    except (ScheduleRefused, CompletionError) as error:
        return RunReport(planned, None, str(error), made, None, held)
    unverified = (
        *sorted(made.claimed, key=resource_order),
        *sorted(found.keys(Life.UNMARKED), key=resource_order),
    )
    steps = tuple(_completing(step, context) for step in scheduled.steps)
    scheduled = replace(scheduled, steps=steps)
    executed = await execute(scheduled.steps, context, store, limit=limit)
    report = RunReport(
        planned,
        scheduled,
        None,
        made,
        executed,
        held,
        unverified,
        _stuck(scheduled, found.by_key),
    )
    if report.ok and store.changes > changes:
        store.set_applied(commit)
    return report
