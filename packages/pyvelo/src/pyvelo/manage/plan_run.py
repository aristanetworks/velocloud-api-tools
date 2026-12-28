"""A run's planning half: observe, claim, rename, forget, plan and schedule."""

import time
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import PurePosixPath
from typing import Final, NamedTuple

from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.client.token_owner import token_owner
from pyvelo.core.errors import VcoError
from pyvelo.manage.bindings.desired import CommentStamp
from pyvelo.manage.bindings.switched_rows import override_refusal
from pyvelo.manage.checks.edge_subinterfaces import (
    edge_subinterface_problems,
    move_subinterface_problems,
    override_subinterface_problems,
)
from pyvelo.manage.checks.high_availability_checks import high_availability_problems
from pyvelo.manage.checks.hubs_in_use import HubInUse, LostHub, hubs_in_use
from pyvelo.manage.checks.profile_refusals import (
    ProfileRefusal,
    applied_changes,
    lost_hubs,
    profile_refusals,
    profile_writes,
)
from pyvelo.manage.checks.profile_vlan_refusals import (
    edges_on_their_profile,
    profile_vlan_problems,
)
from pyvelo.manage.checks.wan_overlay_guard import stranding_problems
from pyvelo.manage.compare import FieldOutcome, same_at
from pyvelo.manage.completion import CompletionError
from pyvelo.manage.execute_context import Context, PendingRename
from pyvelo.manage.flatten import FieldPath, Flat, render_path, within
from pyvelo.manage.guard import Guarded
from pyvelo.manage.identity import followed, ids_by_name, locate_all
from pyvelo.manage.life import Life
from pyvelo.manage.lifecycle import LifecycleError, Refusal, life_of
from pyvelo.manage.lives import Lives, facts_of, lives
from pyvelo.manage.load import Documents
from pyvelo.manage.model import RESOURCES, Profile, ResourceKey, Target
from pyvelo.manage.observe import (
    ObserveError,
    catalogue_of,
    read_enterprise,
    read_release,
)
from pyvelo.manage.operations.roles import DisableBackhaul
from pyvelo.manage.pending import Claims, claims
from pyvelo.manage.plan import Plan
from pyvelo.manage.problems import Problem
from pyvelo.manage.read import (
    Seen,
    building_of,
    observed_flat,
    observed_flats,
    read_snapshot,
)
from pyvelo.manage.referrers import foreign_references
from pyvelo.manage.renames import Renames
from pyvelo.manage.rule_comments import (
    CommentsRefused,
    adds_comments,
    check_comments,
    with_previous_comments,
)
from pyvelo.manage.run_context import Prepared, context_of, narrowed, reader
from pyvelo.manage.run_renames import RenameError, rekeyed_run, resolved
from pyvelo.manage.run_report import RunReport
from pyvelo.manage.safety import ScheduleRefused
from pyvelo.manage.schedule import Schedule, schedule
from pyvelo.manage.schedule_io import plan_from
from pyvelo.manage.selection import (
    NOTHING_CHOSEN,
    Chosen,
    Selection,
    Verb,
    chosen,
)
from pyvelo.manage.snapshot import EdgeWire, Snapshot
from pyvelo.manage.state import Building, State, StateError, taken_at
from pyvelo.manage.state_store import Store
from pyvelo.manage.steps import Call, Step, holding
from pyvelo.manage.unmanaged import UnfinishedError, unmanaged
from pyvelo.manage.wan_link_waits import with_waiting_links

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
    forgotten: tuple[ResourceKey, ...]
    """The listed objects the run stops managing."""
    edges: Mapping[ResourceKey, tuple[EdgeWire, ...]]
    """The edges on each profile that drops a hub, read to check their own rules."""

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


async def _checked_enterprise(
    target: Target, client: VcoClientProtocol, store: Store
) -> int:
    """The ID of *target*'s enterprise; refused when *store* has another's state."""
    found = await read_enterprise(client, target.enterprise)
    try:
        store.assign_enterprise(found.logical_id)
    except StateError as error:
        raise ObserveError(f"{target.name}: {error}") from error
    return found.enterprise_id


def _claim(state: State, snapshot: Snapshot, seen: Seen, store: Store) -> Claims:
    found = {
        ResourceKey(kind, name): number
        for kind in RESOURCES
        for name, number in ids_by_name(kind, snapshot.as_read).items()
    }
    made = claims(state.pending, found, state.ids)
    for key, number in made.claimed.items():
        store.claim(key, number)
        store.write_building(key, building_of(seen[key]))
    for key in made.dropped:
        store.drop_pending(key)
    return made


def _with_landed_swaps(seen: Seen, store: Store) -> State:
    """The state with each hub swap's first write recorded if it landed unconfirmed.

    A write is sent whole, so one new value in the VCO shows that all of it landed.
    """
    state = store.state
    for key, building in state.building.items():
        stored, sent = state.previous.get(key), building.sending
        if stored is None or sent is None or key not in seen:
            continue
        now = observed_flat(seen[key]).leaves
        landed = any(
            same_at(path, now, sent.leaves)
            and not same_at(path, stored.leaves, sent.leaves)
            for path in sent.fields
        )
        if landed:
            store.record(key, taken_at(stored, sent.leaves, sent.fields))
        else:
            store.drop_building(key)
    return store.state


def _hubs_to_lose(
    documents: Documents, seen: Seen, planned: Plan, steps: Collection[Step]
) -> dict[ResourceKey, list[LostHub]]:
    """Each hub that *steps* take off a profile's lists or take backhaul from."""
    found = dict[ResourceKey, set[LostHub]]()
    applied = {
        (comparison.key, change.path)
        for comparison in planned.resources
        for change in comparison.changes
        if change.outcome is FieldOutcome.APPLY
    }
    for key in dict.fromkeys(step.resource for step in steps):
        profile = documents.get(key)
        before = seen[key].value if key in seen else None
        if isinstance(profile, Profile) and isinstance(before, Profile):
            found[key] = {
                lost
                for lost in lost_hubs(profile, before)
                if (key, ("segments", lost.segment, "vpn", lost.listing)) in applied
            }
    for step in steps:
        if isinstance(step, Call) and isinstance(step.operation, DisableBackhaul):
            role = step.operation
            found.setdefault(step.resource, set()).add(
                LostHub(role.segment, role.hub.name, "backhaul")
            )
    return {
        key: sorted(
            lost
            for lost in hubs
            if lost.listing == "hubs" or lost._replace(listing="hubs") not in hubs
        )
        for key, hubs in found.items()
        if hubs
    }


def _policies_unwritten(seen: Seen) -> dict[ResourceKey, str]:
    """Why the run cannot write the business policy of each profile where it cannot."""
    return {
        key: found.held[path]
        for key, found in seen.items()
        if key.kind == "Profile"
        and (path := holding("Profile", found.held, "QOS")) is not None
    }


def _in_use_problems(
    files: Mapping[ResourceKey, PurePosixPath], in_use: Iterable[HubInUse]
) -> str:
    problems = (
        Problem(
            files.get(used.profile),
            render_path(("segments", used.lost.segment, "vpn", used.lost.listing)),
            str(used),
        )
        for used in in_use
    )
    return str(ScheduleRefused("refused", tuple(map(str, problems))))


def _forget_gone(
    state: State, documents: Documents, snapshot: Snapshot, store: Store
) -> None:
    left = documents.target.stop_managing.keys()
    located = locate_all(state.ids.keys() - left, snapshot, state.ids)
    for key, where in located.items():
        if life_of(facts_of(key, state, documents, where)) is Life.GONE:
            store.forget(key)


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
        owner = await token_owner(client)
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
    for name, edge, wire in edges_on_their_profile(documents, snapshot):
        file = documents.files.get(ResourceKey("Edge", name))
        for port, mode in edge.port_overrides.items():
            if reason := override_refusal(wire, edge.model, port, mode):
                at = render_path(("overrides", "interfaces", port))
                yield str(Problem(file, at, f"port {port}: {reason}"))


def _refuse_before_any_call(
    documents: Documents,
    snapshot: Snapshot,
    unwritable: Iterable[ProfileRefusal],
    by_edges: Iterable[Problem],
) -> None:
    """Refuse what no write can state, or edges on the profile block."""
    profiles = (
        Problem(
            documents.files.get(found.profile), render_path(found.path), found.message
        )
        for found in unwritable
    )
    profile_vlans = profile_vlan_problems(documents, snapshot)
    blocked = map(str, (*profiles, *profile_vlans, *by_edges))
    if refused := (*_take_over_problems(documents, snapshot), *blocked):
        raise ScheduleRefused("refused", refused)


async def _edge_problems(
    client: VcoClientProtocol,
    documents: Documents,
    seen: Seen,
    snapshot: Snapshot,
    plan: Plan,
) -> list[Problem]:
    """What *plan* cannot do because of what its edges hold."""
    writes = profile_writes(documents, seen, snapshot, applied_changes(plan))
    return [
        *await stranding_problems(client, documents, snapshot, plan),
        *await edge_subinterface_problems(client, documents, snapshot, plan, writes),
        *override_subinterface_problems(documents, seen, snapshot, plan),
        *move_subinterface_problems(documents, snapshot, plan, writes),
        *high_availability_problems(documents, seen, snapshot, plan, writes),
    ]


async def plan_run(  # noqa: PLR0913 (the run's inputs and what it rolls back)
    documents: Documents,
    client: VcoClientProtocol,
    store: Store,
    *,
    version: Callable[[], str],
    complete: bool = False,
    rolled_back: Chosen = NOTHING_CHOSEN,
    stamps_comments: bool = False,
    takes_roles: Collection[ResourceKey] | None = None,
) -> Planned | RunReport:
    """Plan a run of *documents*, or the report that refuses it.

    *rolled_back* takes the VCO's value as last applied at its fields, and each of
    its guarded resources' readings as their building files, before planning; the
    store keeps those building files, and forgets the objects no longer managed,
    only when the run is not refused. With *stamps_comments*, a run that adds a
    comment looks up its author first. Hub role calls are planned only for the profiles
    in *takes_roles*, or for every profile when it is None.
    """
    renaming: dict[ResourceKey, PendingRename] = {}
    try:
        catalogue = await catalogue_of(
            client, await _checked_enterprise(documents.target, client, store)
        )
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
    state = _with_landed_swaps(seen, store)
    made = _claim(state, snapshot, seen, store)
    try:
        renames = resolved(documents, state, store, snapshot)
        _forget_gone(state, documents, snapshot, store)
        forgotten = unmanaged(documents, store.state, snapshot, seen)
        if forgotten.keys:
            snapshot = followed(snapshot, forgotten.state.ids)
            seen = read_snapshot(snapshot)
        state, seen, snapshot, sending = rekeyed_run(
            renames, forgotten.state, seen, snapshot
        )
        rebuilt = _rebuilt(seen, rolled_back)
        state = replace(state, building={**state.building, **rebuilt})
        found = lives(state, documents, seen, snapshot)
    except (RenameError, UnfinishedError, LifecycleError) as error:
        return RunReport(None, None, str(error), made, None)
    if found.refused:
        refused = "\n".join(r.render() for r in found.refused)
        refusals = tuple(r for r in found.refused if isinstance(r, Refusal))
        return RunReport(None, None, refused, made, None, refusals=refusals)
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
    seen = with_waiting_links(seen, desired, previous)
    planned = plan_from(desired, previous, seen, state.unfinished, found.compared)
    stated = {key for key, _ in documents.resources()}
    managed = stated | {*state.ids, *renames.moved}
    try:
        check_comments(planned.resources)
        by_edges = await _edge_problems(client, desired, seen, snapshot, planned)
        _refuse_before_any_call(
            desired,
            snapshot,
            profile_refusals(
                desired,
                seen,
                snapshot,
                plan=planned,
            ),
            by_edges,
        )
        scheduled = _unblocked(
            schedule(
                planned,
                desired,
                seen,
                foreign_references(snapshot, managed),
                takes_roles=takes_roles,
            ),
            found.keys(Life.GUARDED, Life.WAITING),
        )
        hubs = await hubs_in_use(
            client,
            snapshot,
            _hubs_to_lose(desired, seen, planned, scheduled.steps),
            _policies_unwritten(seen),
        )
        if hubs.in_use:
            return RunReport(
                planned,
                None,
                _in_use_problems(documents.files, hubs.in_use),
                made,
                None,
                guarded,
                files=documents.files,
                in_use=hubs.in_use,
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
        prepared.context.released = rolled_back.released
        if stamps_comments:
            prepared.context.comment_stamp = await _comment_stamp(
                client, planned, prepared.context.scheduled
            )
    except (ScheduleRefused, CompletionError, CommentsRefused, ObserveError) as error:
        return RunReport(
            planned, None, str(error), made, None, guarded, files=documents.files
        )
    forgotten.forget_in(store)
    for key, building in rebuilt.items():
        store.write_building(key, building)
    renaming.update(sending)
    return Planned(
        planned,
        scheduled,
        prepared,
        made,
        guarded,
        renames,
        found,
        forgotten.keys,
        hubs.edges,
    )


class Selected(NamedTuple):
    """A selection resolved against the plan it was checked on."""

    plan: Plan
    chosen: Chosen


async def plan_unwritten(
    documents: Documents,
    client: VcoClientProtocol,
    state: State,
    *,
    version: Callable[[], str] = unix_ms,
    complete: bool = False,
) -> Planned | RunReport:
    """Plan a run on *state* held in memory, which saves nothing."""
    return await plan_run(
        documents, client, Store(state), version=version, complete=complete
    )


async def selected(  # noqa: PLR0913 (the run's inputs, what is named and by which verb)
    documents: Documents,
    client: VcoClientProtocol,
    state: State,
    selection: Selection,
    *,
    verb: Verb,
    version: Callable[[], str] = unix_ms,
) -> Selected | RunReport:
    """*selection* resolved against a plan on *state* that saves nothing.

    A selection the plan refuses raises `SelectionRefused`; a run refused before
    planning is returned. A run refused after planning releases no held unit.
    """
    planned = await plan_unwritten(documents, client, state, version=version)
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
