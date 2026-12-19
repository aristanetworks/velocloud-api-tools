"""A run's planning half: observe, claim, rename, forget, plan and schedule."""

import shutil
import tempfile
import time
from collections.abc import Callable, Collection, Iterator, Mapping
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Final, NamedTuple

from pyvelo.client.exceptions import VcoError
from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.config.bindings.desired import CommentStamp
from pyvelo.config.bindings.override_rows import profile_row, take_over_refusal
from pyvelo.config.bindings.switched_rows import capability_refusal
from pyvelo.config.completion import CompletionError
from pyvelo.config.execute_context import Context, PendingRename
from pyvelo.config.flatten import FieldPath, Flat, render_path, within
from pyvelo.config.guard import Guarded
from pyvelo.config.identity import ids_by_name, locate_all
from pyvelo.config.life import Life
from pyvelo.config.lifecycle import LifecycleError, life_of
from pyvelo.config.lives import Lives, facts_of, lives
from pyvelo.config.load import Documents
from pyvelo.config.model import RESOURCES, ResourceKey
from pyvelo.config.model.profile import Routed
from pyvelo.config.observe import ObserveError, read_catalogue, read_release
from pyvelo.config.pending import Claims, claims
from pyvelo.config.plan import Plan
from pyvelo.config.problems import Problem
from pyvelo.config.profile_vlan_refusals import profile_vlan_problems
from pyvelo.config.read import (
    Seen,
    building_of,
    observed_flat,
    observed_flats,
    read_snapshot,
)
from pyvelo.config.referrers import foreign_references
from pyvelo.config.renames import Renames
from pyvelo.config.rule_comments import (
    CommentsRefused,
    adds_comments,
    check_comments,
    with_previous_comments,
)
from pyvelo.config.run_context import Prepared, context_of, narrowed, reader
from pyvelo.config.run_renames import RenameError, rekeyed_run, resolved
from pyvelo.config.run_report import RunReport
from pyvelo.config.safety import ScheduleRefused
from pyvelo.config.schedule import Schedule, schedule
from pyvelo.config.schedule_io import plan_from
from pyvelo.config.selection import (
    NOTHING_CHOSEN,
    Chosen,
    Selection,
    Verb,
    chosen,
)
from pyvelo.config.snapshot import Snapshot, vco_name
from pyvelo.config.state import (
    Building,
    State,
    StateError,
    StateStore,
    forget,
    taken_at,
)
from pyvelo.config.state_folder import FolderStore

_NO_CLAIMS: Final = Claims({}, frozenset())


@dataclass(frozen=True, slots=True)
class Planned:
    """A run planned and scheduled, with what its execution needs."""

    plan: Plan
    scheduled: Schedule
    prepared: Prepared
    claims: Claims
    guarded: tuple[Guarded, ...]
    renames: Renames
    lives: Lives

    @property
    def context(self) -> Context:
        """The context the scheduled steps run in."""
        return self.prepared.context


def unix_ms() -> str:
    """The current time in milliseconds, as a version string."""
    return str(time.time_ns() // 1_000_000)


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
        for name, number in ids_by_name(kind, snapshot.as_read).items()
    }
    made = claims(state.pending, found, state.ids)
    for key, number in made.claimed.items():
        store.set_id(key, number)
        store.write_building(key, building_of(seen[key]))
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


def _rebuilt(seen: Seen, chosen: Chosen) -> dict[ResourceKey, Building]:
    """Each chosen guarded resource's reading, as its building file."""
    return {g.key: building_of(seen[g.key]) for g in chosen.guarded if g.key in seen}


def _rolled_back(
    previous: Mapping[ResourceKey, Flat], seen: Seen, chosen: Chosen
) -> dict[ResourceKey, Flat]:
    """*previous* with the VCO's value at each chosen field: those fields then APPLY.

    A released unit, unread, is dropped: the files' state of it then APPLY.
    """
    taken = dict(previous)
    for key, paths in chosen.fields.items():
        if (stored := previous.get(key)) is None:
            continue
        found = observed_flat(seen[key]).leaves if key in seen else {}
        taken[key] = taken_at(stored, found, paths)
    for key, units in chosen.released.items():
        if (stored := taken.get(key)) is not None:
            kept = {p: v for p, v in stored.leaves.items() if not within(p, units)}
            taken[key] = replace(stored, leaves=kept)
    return taken


async def _comment_stamp(
    client: VcoClientProtocol, planned: Plan, scheduled: Collection[ResourceKey]
) -> CommentStamp | None:
    """The stamp of the comments the run adds, or None when it adds none."""
    if not adds_comments(planned.resources, scheduled):
        return None
    try:
        owner = await client.token_owner()
    except VcoError as error:
        raise CommentsRefused(
            f"the author of the comments the run adds is not found: {error}"
        ) from error
    return CommentStamp.at(datetime.now(UTC), owner.username)


def _unheld(seen: Seen, released: Mapping[ResourceKey, frozenset[FieldPath]]) -> Seen:
    """*seen* without the holds on each released unit."""
    return {
        key: replace(
            found,
            held={p: r for p, r in found.held.items() if p not in released[key]},
        )
        if key in released
        else found
        for key, found in seen.items()
    }


def _take_over_problems(documents: Documents, snapshot: Snapshot) -> Iterator[str]:
    for name, edge in documents.edges.items():
        wire = snapshot.edges.get(name)
        if wire is None or wire.profile is None:
            continue
        if vco_name(wire.profile.record) != edge.profile:
            continue
        file = documents.files.get(ResourceKey("Edge", name))
        for port, mode in edge.port_overrides.items():
            made = profile_row(wire, edge.model, port)
            reason = capability_refusal(wire, edge.model, port, mode)
            if reason is None and made is not None and isinstance(mode, Routed):
                reason = take_over_refusal(made)
            if reason is not None:
                at = render_path(("overrides", "interfaces", port))
                yield str(Problem(file, at, f"port {port}: {reason}"))


def _refuse_before_any_call(documents: Documents, snapshot: Snapshot) -> None:
    """Refuse a port take-over v1 cannot make, or a profile VLAN change edges block."""
    profile_vlans = map(str, profile_vlan_problems(documents, snapshot))
    if refused := (*_take_over_problems(documents, snapshot), *profile_vlans):
        raise ScheduleRefused("refused", refused)


async def plan_run(  # noqa: PLR0913 (the run's inputs and what it rolls back)
    documents: Documents,
    client: VcoClientProtocol,
    store: StateStore,
    *,
    version: Callable[[], str],
    complete: bool = False,
    rolled_back: Chosen = NOTHING_CHOSEN,
    stamps_comments: bool = False,
) -> Planned | RunReport:
    """Plan a run of *documents*, or the report that refuses it.

    *rolled_back* takes the VCO's value as last applied at its fields, and each of
    its guarded resources' readings as their building files, before planning; the
    store keeps those building files only when the run is not refused. With
    *stamps_comments*, a run that adds a comment looks up its author first.
    """
    try:
        state = store.load()
    except StateError as error:
        return RunReport(None, None, str(error), _NO_CLAIMS, None)
    renaming: dict[ResourceKey, PendingRename] = {}
    try:
        catalogue = await read_catalogue(client, enterprise=documents.target.enterprise)
        release = await read_release(client)
        reread = reader(
            client,
            documents,
            store,
            catalogue=catalogue,
            release=release,
            renaming=renaming,
        )
        snapshot = await reread()
    except ObserveError as error:
        return RunReport(None, None, str(error), _NO_CLAIMS, None)
    seen = read_snapshot(snapshot)
    made = _claim(state, snapshot, seen, store)
    try:
        renames = resolved(documents, state, store, snapshot)
        _forget_gone(state, documents, snapshot, store)
        state, seen, snapshot, sending = rekeyed_run(
            renames, store.load(), seen, snapshot
        )
        rebuilt = _rebuilt(seen, rolled_back)
        state = replace(state, building={**state.building, **rebuilt})
        found = lives(state, documents, seen, snapshot)
    except (RenameError, LifecycleError) as error:
        return RunReport(None, None, str(error), made, None)
    if found.refused:
        refused = "\n".join(r.render() for r in found.refused)
        return RunReport(None, None, refused, made, None)
    for key, reading in found.fresh.items():
        store.write_building(key, reading)
    guarded = found.guarded
    desired, seen = narrowed(documents, seen, guarded, state.ids)
    seen = _unheld(seen, rolled_back.released)
    previous = with_previous_comments(
        _rolled_back(state.previous, seen, rolled_back),
        desired,
        observed_flats(seen),
    )
    planned = plan_from(desired, previous, seen, state.engine_created, found.compared)
    stated = {key for key, _ in documents.resources()}
    managed = stated | {*state.ids, *renames.moved}
    try:
        check_comments(planned.resources)
        _refuse_before_any_call(desired, snapshot)
        scheduled = _unblocked(
            schedule(planned, desired, seen, foreign_references(snapshot, managed)),
            found.keys(Life.GUARDED, Life.WAITING),
        )
        prepared = context_of(
            client=client,
            reread=reread,
            snapshot=snapshot,
            documents=desired,
            state=state,
            planned=planned,
            steps=scheduled.steps,
            version=version,
            renaming=renaming,
            observations=seen,
            complete=complete,
        )
        if stamps_comments:
            prepared.context.comment_stamp = await _comment_stamp(
                client, planned, prepared.context.scheduled
            )
    except (ScheduleRefused, CompletionError, CommentsRefused) as error:
        return RunReport(
            planned, None, str(error), made, None, guarded, files=documents.files
        )
    for key, building in rebuilt.items():
        store.write_building(key, building)
    renaming.update(sending)
    return Planned(planned, scheduled, prepared, made, guarded, renames, found)


class Selected(NamedTuple):
    """A selection resolved against the plan it was checked on."""

    plan: Plan
    chosen: Chosen


async def plan_unwritten(
    documents: Documents,
    client: VcoClientProtocol,
    root: Path,
    *,
    version: Callable[[], str] = unix_ms,
    complete: bool = False,
) -> Planned | RunReport:
    """Plan a run on a temporary copy of the state under *root*; write nothing to it."""
    name = documents.target.name
    with tempfile.TemporaryDirectory(prefix="pyvelo-plan-") as scratch:
        if (root / name).exists():
            _ = shutil.copytree(root / name, Path(scratch) / name)
        return await plan_run(
            documents,
            client,
            FolderStore(Path(scratch), name),
            version=version,
            complete=complete,
        )


async def selected(  # noqa: PLR0913 (the run's inputs, what is named and by which verb)
    documents: Documents,
    client: VcoClientProtocol,
    root: Path,
    selection: Selection,
    *,
    verb: Verb,
    version: Callable[[], str] = unix_ms,
) -> Selected | RunReport:
    """*selection* resolved against a plan that writes no state under *root*.

    A selection the plan refuses raises `SelectionRefused`; a run refused before
    planning is returned. A run refused after planning releases no held unit.
    """
    planned = await plan_unwritten(documents, client, root, version=version)
    if planned.plan is None:
        return planned
    held = planned.context.holds if isinstance(planned, Planned) else {}
    picked = chosen(
        selection,
        verb=verb,
        plan=planned.plan,
        guarded=planned.guarded,
        documents=documents,
        held=held,
    )
    return Selected(planned.plan, picked)
