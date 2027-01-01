"""A run's planning half: observe, claim, rename, forget, plan and schedule."""

import time
from collections.abc import Callable, Collection, Iterable, Mapping
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import PurePosixPath
from typing import Final, NamedTuple

from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.client.token_owner import token_owner
from pyvelo.core.errors import VcoError
from pyvelo.manage.bindings.desired import CommentStamp
from pyvelo.manage.checks.after_run import AfterRun
from pyvelo.manage.checks.edge_reader import EdgeReader
from pyvelo.manage.checks.hidden_fixed_ips import (
    LostFixedIps,
    lost_fixed_ips,
    lost_on_other_edges,
)
from pyvelo.manage.checks.hubs_in_use import HubInUse, LostHub, hubs_in_use
from pyvelo.manage.checks.ports_between_writes import check_ports_between_writes
from pyvelo.manage.checks.profile_refusals import lost_hubs
from pyvelo.manage.checks.proposed_run import ProposedRun
from pyvelo.manage.checks.run_checks import check_run
from pyvelo.manage.compare import same_at
from pyvelo.manage.completion import CompletionError
from pyvelo.manage.execute_context import Context, PendingRename
from pyvelo.manage.flatten import FieldPath, Flat, render_path, within
from pyvelo.manage.guard import Guarded
from pyvelo.manage.identity import followed, ids_by_name, locate_all
from pyvelo.manage.life import Life
from pyvelo.manage.lifecycle import LifecycleError, Refusal, life_of
from pyvelo.manage.lives import Lives, facts_of, lives
from pyvelo.manage.load import Documents
from pyvelo.manage.merged_values import check_merged
from pyvelo.manage.model import RESOURCES, Profile, ResourceKey, Target
from pyvelo.manage.observe import (
    ObserveError,
    catalogue_of,
    read_enterprise,
    read_release,
)
from pyvelo.manage.operations.roles import DisableBackhaul
from pyvelo.manage.outgrown_take_overs import with_settled
from pyvelo.manage.pending import Claims, claims
from pyvelo.manage.plan import Plan
from pyvelo.manage.problems import Problem
from pyvelo.manage.profile_effects import Landing, landing, record_landing
from pyvelo.manage.read import (
    Observation,
    Seen,
    building_of,
    observed_flat,
    observed_flats,
    read_snapshot,
)
from pyvelo.manage.recorded_ports import check_recorded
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
from pyvelo.manage.snapshot import Snapshot
from pyvelo.manage.state import Building, Sending, State, StateError, taken_at
from pyvelo.manage.state_store import Store
from pyvelo.manage.steps import Call, Step, holding
from pyvelo.manage.unmanaged import UnfinishedError, Unmanaged, unmanaged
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
    edges: EdgeReader
    """The plan's reads of edges, with each edge that a check read."""
    lost: tuple[LostFixedIps, ...]
    """The fixed IPs that no file shows and that the run removes."""
    previous: Mapping[ResourceKey, Flat]
    """What was last applied, or what a rollback goes back from."""

    @property
    def context(self) -> Context:
        """The context the scheduled steps run in."""
        return self.prepared.context

    @property
    def snapshot(self) -> Snapshot:
        """What the run read from the VCO, by the names the files state."""
        return self.context.snapshot


type BeforeWrites = Callable[[Planned], str | None]
"""Gets the plan before anything is sent; a text it returns refuses the run."""


def unix_ms() -> str:
    """The current time in milliseconds, as a version string."""
    return str(time.time_ns() // 1_000_000)


def _unblocked(
    scheduled: Schedule,
    blocked: Collection[ResourceKey],
    documents: Documents,
    seen: Seen,
) -> Schedule:
    """*scheduled* without the *blocked* resources, once no port is moved away."""
    steps = tuple(s for s in scheduled.steps if s.resource not in blocked)
    check_ports_between_writes(steps, documents, seen)
    return replace(
        scheduled,
        steps=steps,
        held=tuple(h for h in scheduled.held if h.resource not in blocked),
    )


class OtherEnterpriseError(ObserveError):
    """The state belongs to another enterprise than the one the target names."""


async def checked_enterprise(
    target: Target, client: VcoClientProtocol, store: Store
) -> int:
    """The ID of *target*'s enterprise; refused when *store* has another's state."""
    found = await read_enterprise(client, target.enterprise)
    try:
        store.assign_enterprise(found.logical_id)
    except StateError as error:
        raise OtherEnterpriseError(f"{target.name}: {error}") from error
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


def _landed(stored: Flat, sent: Sending, found: Observation) -> frozenset[FieldPath]:
    """The paths of a hub swap's first write that landed; none if it did not.

    A write is sent whole, so one new value in the VCO shows that all of it landed.
    """
    now = observed_flat(found).leaves
    landed = any(
        same_at(path, now, sent.leaves)
        and not same_at(path, stored.leaves, sent.leaves)
        for path in sent.fields
    )
    return sent.fields if landed else frozenset()


def _with_landed_writes(seen: Seen, store: Store) -> State:
    """The state with what a write that landed unconfirmed changed, if one did.

    For a profile, that is a hub swap's first write; for an edge, what a write of
    its profile did to its VLANs. What cannot be told yet stays in the store.
    """
    state = store.state
    for key, building in state.building.items():
        stored, sent = state.previous.get(key), building.sending
        if stored is None or sent is None or key not in seen:
            continue
        found = seen[key]
        # An edge on record gets an entry only from a write of its profile.
        if key.kind == "Edge":
            landed = landing(building, found, seen)
        else:
            landed = Landing(_landed(stored, sent, found), frozenset())
        _ = record_landing(store, key, stored, building, landed)
    return store.state


def _hubs_to_lose(
    documents: Documents, seen: Seen, after: AfterRun, steps: Collection[Step]
) -> dict[ResourceKey, list[LostHub]]:
    """Each hub that *steps* take off a profile's lists or take backhaul from."""
    found = dict[ResourceKey, set[LostHub]]()
    for key in dict.fromkeys(step.resource for step in steps):
        profile = documents.get(key)
        before = seen[key].value if key in seen else None
        if isinstance(profile, Profile) and isinstance(before, Profile):
            written = {change.path for change in after.changes(key)}
            found[key] = {
                lost
                for lost in lost_hubs(profile, before)
                if ("segments", lost.segment, "vpn", lost.listing) in written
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
        found = observed_flat(seen.get(key)).leaves
        taken[key] = taken_at(stored, found, paths)
    for key, units in chosen.released.items():
        if (stored := taken.get(key)) is not None:
            kept = {p: v for p, v in stored.leaves.items() if not within(p, units)}
            taken[key] = replace(stored, leaves=kept)
    return taken


async def _comment_stamp(
    client: VcoClientProtocol,
    planned: Plan,
    scheduled: Collection[ResourceKey],
    author: str | None,
) -> CommentStamp | None:
    """The stamp of the comments the run adds, or None when it adds none.

    Without an *author*, it is the user of the *client*'s token, who is looked up.
    """
    if not adds_comments(planned.resources, scheduled):
        return None
    if author is None:
        try:
            author = (await token_owner(client)).username
        except VcoError as error:
            raise CommentsRefused(
                f"the author of the comments the run adds is not found: {error}"
            ) from error
    return CommentStamp.at(datetime.now(UTC), author)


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


def _check_plan(planned: Plan) -> None:
    check_recorded(planned)
    check_comments(planned.resources)


def _save_before_steps(
    forgotten: Unmanaged, rebuilt: Mapping[ResourceKey, Building], store: Store
) -> None:
    """Save what a run that nothing refused changes in the state before its steps."""
    forgotten.forget_in(store)
    for key, building in rebuilt.items():
        store.write_building(key, building)


class _RefusedBeforeWritesError(Exception):
    """The text with which `BeforeWrites` refused the run."""


def _ask(before_writes: BeforeWrites | None, run: Planned) -> None:
    if before_writes is not None and (refusal := before_writes(run)) is not None:
        raise _RefusedBeforeWritesError(refusal)


async def plan_run(  # noqa: PLR0913 (the run's inputs and what it rolls back)
    documents: Documents,
    client: VcoClientProtocol,
    store: Store,
    *,
    version: Callable[[], str],
    complete: bool = False,
    rolled_back: Chosen = NOTHING_CHOSEN,
    stamps_comments: bool = False,
    author: str | None = None,
    takes_roles: Collection[ResourceKey] | None = None,
    checks_values: bool = True,
    before_writes: BeforeWrites | None = None,
) -> Planned | RunReport:
    """Plan a run of *documents*, or the report that refuses it.

    *rolled_back* takes the VCO's value as last applied at its fields, and each of
    its guarded resources' readings as their building files, before planning; the
    store keeps those building files, and forgets the objects no longer managed,
    only when the run is not refused. With *stamps_comments*, a run that adds a
    comment names *author*, or looks up the token's user first. Hub role calls are
    planned only for the profiles in *takes_roles*, or for every profile when it is
    None. *checks_values* refuses a write whose value would not be valid with what the
    VCO holds. *before_writes* gets a run that is not refused before the store changes
    for it, and can refuse it.
    """
    renaming: dict[ResourceKey, PendingRename] = {}
    try:
        catalogue = await catalogue_of(
            client, await checked_enterprise(documents.target, client, store)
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
    state = _with_landed_writes(seen, store)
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
        return RunReport(None, None, str(error), made, None, snapshot=snapshot)
    if found.refused:
        refused = "\n".join(r.render() for r in found.refused)
        return RunReport(
            None,
            None,
            refused,
            made,
            None,
            refusals=tuple(r for r in found.refused if isinstance(r, Refusal)),
            snapshot=snapshot,
        )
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
    seen = with_waiting_links(with_settled(seen, desired, previous), desired, previous)
    planned = plan_from(desired, previous, seen, state.unfinished, found.compared)
    managed = {key for key, _ in documents.resources()} | {*state.ids, *renames.moved}
    proposed = ProposedRun(
        client,
        desired,
        snapshot,
        seen,
        planned,
        after=AfterRun.of_plan(planned, desired, snapshot, seen),
        edges=EdgeReader(client, snapshot),
    )
    try:
        _check_plan(planned)
        await check_run(proposed)
        scheduled = _unblocked(
            schedule(
                planned,
                desired,
                seen,
                foreign_references(snapshot, managed),
                takes_roles=takes_roles,
            ),
            found.keys(Life.GUARDED, Life.WAITING),
            desired,
            seen,
        )
        in_use = await hubs_in_use(
            client,
            snapshot,
            proposed.edges,
            _hubs_to_lose(desired, seen, proposed.after, scheduled.steps),
            _policies_unwritten(seen),
        )
        if in_use:
            return RunReport(
                planned,
                None,
                _in_use_problems(documents.files, in_use),
                made,
                None,
                guarded,
                files=documents.files,
                in_use=in_use,
                snapshot=snapshot,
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
            released=rolled_back.released,
        )
        check_merged(scheduled.steps if checks_values else (), prepared.context)
        if stamps_comments:
            prepared.context.comment_stamp = await _comment_stamp(
                client, planned, prepared.context.scheduled, author
            )
        run = Planned(
            planned,
            scheduled,
            prepared,
            made,
            guarded,
            renames,
            found,
            forgotten.keys,
            proposed.edges,
            (*lost_fixed_ips(proposed), *await lost_on_other_edges(proposed)),
            previous,
        )
        _ask(before_writes, run)
    except (
        ScheduleRefused,
        CompletionError,
        CommentsRefused,
        ObserveError,
        _RefusedBeforeWritesError,
    ) as error:
        return RunReport(
            planned,
            None,
            str(error),
            made,
            None,
            guarded,
            files=documents.files,
            snapshot=snapshot,
        )
    _save_before_steps(forgotten, rebuilt, store)
    renaming.update(sending)
    return run


class Selected(NamedTuple):
    """A selection resolved against the plan it was checked on."""

    plan: Plan
    chosen: Chosen


async def plan_unwritten(  # noqa: PLR0913 (the run's inputs and what it checks)
    documents: Documents,
    client: VcoClientProtocol,
    state: State,
    *,
    version: Callable[[], str] = unix_ms,
    complete: bool = False,
    rolled_back: Chosen = NOTHING_CHOSEN,
    stamps_comments: bool = False,
    author: str | None = None,
    checks_values: bool = True,
) -> Planned | RunReport:
    """Plan a run on *state* held in memory, which saves nothing (see `plan_run`)."""
    return await plan_run(
        documents,
        client,
        Store(state),
        version=version,
        complete=complete,
        rolled_back=rolled_back,
        stamps_comments=stamps_comments,
        author=author,
        checks_values=checks_values,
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
    planning is returned. A run refused after planning releases no held unit. The
    values are not checked: settling the selection may be what makes them valid.
    """
    planned = await plan_unwritten(
        documents, client, state, version=version, checks_values=False
    )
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
