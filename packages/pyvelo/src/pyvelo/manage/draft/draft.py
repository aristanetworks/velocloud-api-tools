"""One-off edits of profiles, edges and groups: load, edit, plan, apply."""

from collections.abc import (
    AsyncGenerator,
    Generator,
    Iterable,
    Mapping,
)
from contextlib import asynccontextmanager, contextmanager
from dataclasses import dataclass, replace
from functools import partial
from pathlib import Path, PurePosixPath
from typing import Final, NamedTuple, final, override

from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.manage.bindings.base import Names
from pyvelo.manage.bindings.unreadable_rules import UnreadableRule, unreadable_rules
from pyvelo.manage.changes import Change, change_lines, indented
from pyvelo.manage.checks.after_run import AfterRun
from pyvelo.manage.checks.profile_refusals import profile_refusals
from pyvelo.manage.draft.affected import (
    conditional_changes,
    rewritten_edges,
)
from pyvelo.manage.draft.building import (
    edited,
    object_node,
    refresh,
    unread_settings,
)
from pyvelo.manage.draft.fields import DraftError, code_text, in_code
from pyvelo.manage.draft.groups import GroupUsers, delete_refusals, uses_left
from pyvelo.manage.draft.handle import GroupActions
from pyvelo.manage.draft.handles import (
    AddressGroupHandle,
    EdgeHandle,
    NewGroups,
    ProfileHandle,
    ServiceGroupHandle,
)
from pyvelo.manage.draft.loading import (
    OPEN_NEW,
    Enterprise,
    Managed,
    group_named,
    label_of,
    managed_objects,
    opener_of,
)
from pyvelo.manage.draft.nodes import Section, Settings
from pyvelo.manage.draft.planning import (
    DraftPlan,
    SentCalls,
    already_gone,
    draft_plan,
    lost_objects,
    names_taken,
    outside_changes,
    renamed_groups,
    sent_calls,
)
from pyvelo.manage.draft.unreadable import (
    any_rules_held,
    dropped_rules,
    note_unreadable,
    removals,
    rules_left,
    with_removals,
)
from pyvelo.manage.execute import Stop, execute
from pyvelo.manage.execute_context import Context
from pyvelo.manage.flatten import Flat, flatten
from pyvelo.manage.group_use import FoundUses, group_uses
from pyvelo.manage.load import Documents
from pyvelo.manage.markers import references
from pyvelo.manage.model import (
    RESOURCES,
    Profile,
    Resource,
    ResourceKey,
    Target,
)
from pyvelo.manage.model.profile import Vpn
from pyvelo.manage.model.target import NamedObjects
from pyvelo.manage.observe import ObserveError
from pyvelo.manage.plan import resource_order
from pyvelo.manage.plan_run import Planned, plan_run, unix_ms
from pyvelo.manage.read import Observation, observed_flat, read_snapshot
from pyvelo.manage.run import full_schedule
from pyvelo.manage.run_report import RunReport
from pyvelo.manage.schedule import Schedule
from pyvelo.manage.state import State, StateError, StateSaveError
from pyvelo.manage.state_store import Store
from pyvelo.manage.validate import validate

_NAME: Final = "draft"
_STOPPED: Final = "the draft's last apply stopped partway"

type _Values = Mapping[ResourceKey, Resource]
type _Dropped = Mapping[ResourceKey, tuple[UnreadableRule, ...]]
"""The rules that cannot be read and were removed, by profile."""


class ApplyStoppedError(DraftError):
    """An apply that ended before its last write; the draft is closed."""


@dataclass(frozen=True)
class Applied:
    """What an apply changed; each change was read back from the VCO."""

    changes: tuple[Change, ...]
    """Each setting changed, with its value before and after."""
    calls: tuple[str, ...] = ()
    """Each write, in the order sent."""

    @override
    def __str__(self) -> str:
        """Each setting changed, then each write."""
        if not self.changes and not self.calls:
            return "nothing to change; nothing sent"
        lines = ["applied", *change_lines(self.changes)]
        return "\n".join([*lines, "writes", *indented(self.calls)])


class _Shown(NamedTuple):
    """The plan last returned to the caller, and the values it was made of."""

    plan: DraftPlan
    values: _Values
    deleted: frozenset[ResourceKey]
    dropped: _Dropped


class _Run(NamedTuple):
    """What sends a plan: its steps, what they are checked against, and its state."""

    schedule: Schedule
    context: Context
    store: Store


def _replanned(shown: DraftPlan, plan: DraftPlan) -> str:
    """Why *plan*, made again to send it, is not sent: it is not the one *shown*."""
    now = f"Now:\n{plan}"
    if str(plan) == str(shown):
        now = "It reads the same, but adds other defaults: see plan().filled"
    return f"the plan is no longer the one shown; nothing was sent. {now}"


@final
class Draft(NewGroups):
    """Edits of profiles, edges and object groups, collected and sent together."""

    def __init__(
        self, client: VcoClientProtocol, enterprise: Enterprise, state: Path | None
    ) -> None:
        """Edit objects of *enterprise*, but none that the state folder *state* has."""
        self._client = client
        self._enterprise = enterprise
        self._state = state
        self._managed = self._managed_now()
        self._read: dict[ResourceKey, Observation] = {}
        self._nodes: dict[ResourceKey, Section] = {}
        self._deleted: frozenset[ResourceKey] = frozenset()
        self._shown: _Shown | None = None
        self._closed: str | None = None

    async def profile(self, name: str) -> ProfileHandle:
        """The profile named *name*, to read and edit."""
        return ProfileHandle(await self._opened(ResourceKey("Profile", name)))

    async def edge(self, name: str) -> EdgeHandle:
        """The edge named *name*, to read and edit; its profile is not edited."""
        return EdgeHandle(await self._opened(ResourceKey("Edge", name)))

    async def address_group(self, name: str) -> AddressGroupHandle:
        """The address group named *name*, to read and edit; many rules can use it."""
        key = ResourceKey("AddressGroup", name)
        return AddressGroupHandle(await self._opened(key), self._group_actions(key))

    async def service_group(self, name: str) -> ServiceGroupHandle:
        """The service group named *name*, to read and edit; many rules can use it."""
        key = ResourceKey("ServiceGroup", name)
        return ServiceGroupHandle(await self._opened(key), self._group_actions(key))

    @override
    def _group_actions(self, key: ResourceKey) -> GroupActions:
        return GroupActions(partial(self._users, key), partial(self._delete, key))

    async def _users(self, key: ResourceKey) -> GroupUsers:
        self._check_open()
        found = FoundUses((), ())
        if key in self._read:
            if moved := await self._moved_groups([key]):
                raise DraftError(*moved)
            found = await self._stored_uses([key])
        return GroupUsers(key, found.uses, found.not_checked, self._has_edits())

    async def _moved_groups(self, groups: Iterable[ResourceKey]) -> tuple[str, ...]:
        with _as_draft_error():
            told = [await self._enterprise.moved_group(key) for key in groups]
        return tuple(why for why in told if why is not None)

    async def _stored_uses(self, groups: Iterable[ResourceKey]) -> FoundUses:
        by_id = {self._enterprise.group_id(key): key for key in groups}
        number = self._enterprise.identity.enterprise_id
        with _as_draft_error():
            return await group_uses(self._client, number, by_id)

    def _has_edits(self) -> bool:
        try:
            values = self._values()
        except DraftError:
            return True
        stored = {key: found.value for key, found in self._read.items()}
        return bool(self._deleted or self._dropped()) or any(
            stored.get(key) != value for key, value in values.items()
        )

    def _delete(self, key: ResourceKey) -> None:
        self._check_open()
        self._nodes.pop(key).removed = True
        if key in self._read:
            self._deleted |= {key}

    @override
    def _add_group(self, key: ResourceKey, settings: Settings) -> Section:
        self._check_open()
        label = label_of(key)
        node = Section(None, label, model=RESOURCES[key.kind])
        node.write("name", key.name)
        if held := group_named(key.name, self._group_names()):
            told = (
                f"open it with {opener_of(held.kind)}({held.name!r})"
                if held.kind == key.kind
                else "address groups and service groups cannot share a name"
            )
            raise DraftError(f"{label}: {label_of(held)} has this name; {told}")
        if held := group_named(key.name, self._deleted):
            raise DraftError(
                f"{label}: {label_of(held)} is deleted in this draft; apply that"
                " before you use its name again"
            )
        if self._is_managed(key):
            raise DraftError(self._managed_text(key))
        node.write_all(settings)
        self._nodes[key] = node
        return node

    async def plan(self) -> DraftPlan:
        """What the edits so far would change and send; nothing is sent."""
        self._check_open()
        values, plan, _ = await self._planned(sends=False)
        self._shown = _Shown(plan, values, self._deleted, self._dropped())
        return plan

    async def apply(self) -> Applied:
        """Send the plan last shown, and check each write by reading it back.

        Refused with nothing sent when no plan was shown, when anything was edited or
        changed in the VCO since, and when the plan was itself refused.
        """
        shown = self._applicable()
        if not shown.changes and not shown.calls:
            return Applied(())
        self._refuse_newly_managed()
        _, plan, run = await self._planned(sends=True)
        if run is None or plan != shown:
            self._shown = None
            raise DraftError(_replanned(shown, plan))
        self._shown = None
        await self._send(run)
        self._enterprise.keep(run.context.snapshot, run.store.state.ids, self._deleted)
        for key in self._deleted:
            del self._read[key]
        self._deleted = frozenset()
        for key, found in read_snapshot(run.context.snapshot).items():
            self._read[key] = found
            if key in self._nodes:
                refresh(self._nodes[key], found.value, found.held)
        self._note_unreadable(self._nodes.keys() & self._read.keys())
        if renamed := renamed_groups(run.context.snapshot, run.store.state.ids):
            self.close("; ".join(renamed))
        return Applied(plan.changes, plan.calls)

    def _applicable(self) -> DraftPlan:
        """The plan last shown; refused when it cannot be sent."""
        self._check_open()
        if self._client.read_only:
            raise DraftError("the client only reads; open it with read_only=False")
        if (shown := self._shown) is None:
            raise DraftError("nothing is planned yet; call plan() and read it first")
        if self._edited_since(shown):
            raise DraftError("the draft was edited since plan(); call plan() again")
        if shown.plan.refused:
            raise DraftError(str(shown.plan))
        return shown.plan

    async def _send(self, run: _Run) -> None:
        """Run the steps of *run*; a stop closes the draft."""
        try:
            executed = await execute(run.schedule.steps, run.context, run.store)
        except StateSaveError as error:
            self.close(_STOPPED)
            raise ApplyStoppedError(
                f"a result could not be recorded: {error.reason}. What was sent is in"
                " the VCO; open a new draft."
            ) from error
        if executed.stop is not None:
            raise self._stopped(executed.stop, sent_calls(run.schedule.steps))

    def _managed_now(self) -> Managed:
        if self._state is None:
            return Managed()
        return managed_objects(self._state, self._enterprise.identity.logical_id)

    def _is_managed(self, key: ResourceKey) -> bool:
        if (number := self._enterprise.ids.get(key)) is None:
            return group_named(key.name, self._managed.pending) is not None
        return self._managed.holds(key, number)

    def _managed_text(self, key: ResourceKey, since: str = "") -> str:
        files = "configuration files"
        if key in self._read:
            return f"{label_of(key)} is {since}managed by {files}; change it there"
        return (
            f"{label_of(key)}: {files} are {since}creating a group of this name;"
            " change it there"
        )

    def _refuse_newly_managed(self) -> None:
        self._managed = self._managed_now()
        held = (*self._nodes, *self._deleted)
        if managed := [key for key in held if self._is_managed(key)]:
            found = "\n".join(
                f"{self._managed_text(key, 'now ')}; nothing was sent"
                for key in managed
            )
            raise DraftError(f"{found}. Open a new draft for the other edits.")

    def _edited_since(self, shown: _Shown) -> bool:
        """Whether an object differs from the plan or, opened later, its reading."""
        planned = {key: found.value for key, found in self._read.items()}
        planned |= shown.values
        now = self._values()
        if shown.deleted != self._deleted or shown.values.keys() - now.keys():
            return True
        if shown.dropped != self._dropped():
            return True
        return any(planned.get(key) != value for key, value in now.items())

    def close(self, why: str) -> None:
        """Refuse any further use of the draft, saying *why*."""
        self._closed = self._closed or why

    def _check_open(self) -> None:
        if self._closed is not None:
            raise DraftError(f"{self._closed}; {OPEN_NEW}")

    def _stopped(self, stop: Stop, calls: SentCalls) -> ApplyStoppedError:
        self.close(_STOPPED)
        count = len(calls.lines)
        if stop.step > len(calls.numbers):
            at = f"stopped after all {count} writes ({stop.rendered})"
            before = "They were sent and checked"
        else:
            number = calls.numbers[stop.step - 1]
            at = f"stopped at write {number} of {count} ({calls.lines[number - 1]})"
            before = (
                "Nothing was written before it"
                if number == 1
                else f"Writes before it that were sent and checked: {number - 1}"
            )
        return ApplyStoppedError(f"{at}: {stop.reason}. {before}.")

    async def _load(self, key: ResourceKey) -> Observation:
        if key not in self._read:
            if not self._enterprise.lists(key):
                raise DraftError(self._enterprise.missing(key, self._new))
            with _as_draft_error():
                found = await self._enterprise.read(key)
            if unread := unread_settings(found.value):
                reasons = "; ".join(found.held.values())
                raise DraftError(
                    f"{label_of(key)}: {', '.join(unread)} cannot be read: {reasons}"
                )
            self._read[key] = found
        return self._read[key]

    async def _opened(self, key: ResourceKey) -> Section:
        self._check_open()
        if key in self._nodes:
            return self._nodes[key]
        if key in self._deleted:
            raise DraftError(f"{label_of(key)} was deleted in this draft")
        found, label = await self._load(key), label_of(key)
        if self._is_managed(key):
            raise DraftError(self._managed_text(key))
        if (reason := found.held.get(())) is not None:
            raise DraftError(f"{label} cannot be read, so not edited: {reason}")
        node = self._nodes[key] = object_node(label, found.value, found.held)
        self._note_unreadable([key])
        return node

    def _note_unreadable(self, keys: Iterable[ResourceKey]) -> None:
        """Hold in each profile of *keys* its rules that cannot be read."""
        profiles = [key for key in keys if key.kind == "Profile"]
        found: dict[ResourceKey, list[UnreadableRule]] = {}
        if held := [k for k in profiles if any_rules_held(self._read[k].held)]:
            snapshot = self._enterprise.snapshot()
            names = Names.of(snapshot)
            for key in held:
                wire = snapshot.profiles[key.name]
                found[key] = list(unreadable_rules(wire, names))
        for key in profiles:
            note_unreadable(self._nodes[key], found.get(key, []))

    def _dropped(self) -> _Dropped:
        profiles = ((k, n) for k, n in self._nodes.items() if k.kind == "Profile")
        found = ((key, dropped_rules(node)) for key, node in profiles)
        return {key: rules for key, rules in found if rules}

    def _group_names(self) -> list[ResourceKey]:
        """The groups of the VCO and the draft, less those deleted here."""
        stored = (key for key in self._enterprise.groups if key not in self._deleted)
        return [*stored, *self._nodes]

    @property
    def _new(self) -> tuple[ResourceKey, ...]:
        """The objects added to the draft and not created yet."""
        return tuple(key for key in self._nodes if key not in self._read)

    def _values(self) -> dict[ResourceKey, Resource]:
        return {
            key: edited(node, RESOURCES[key.kind]) for key, node in self._nodes.items()
        }

    async def _with_references(self, values: _Values) -> Mapping[ResourceKey, Resource]:
        """*values* and every object they name, directly or through another."""
        found: dict[ResourceKey, Resource] = dict(values)
        waiting = list(values)
        while waiting:
            for key in sorted(references(found[waiting.pop()]), key=resource_order):
                if key in found or key in self._deleted:
                    continue
                if self._enterprise.lists(key):
                    found[key] = (await self._load(key)).value
                    waiting.append(key)
        return found

    def _documents(
        self,
        resources: Mapping[ResourceKey, Resource],
        retired: Iterable[ResourceKey] = (),
    ) -> Documents:
        target = Target(
            kind="Target",
            name=_NAME,
            vco=_NAME,
            enterprise=self._enterprise.identity.name,
            retire=NamedObjects.of(retired),
        )
        files = {key: PurePosixPath(label_of(key)) for key in resources}
        return Documents.of(target, resources, files)

    def _checkable(
        self, resources: Mapping[ResourceKey, Resource]
    ) -> dict[ResourceKey, Resource]:
        """*resources*, with VPN on where a profile's cannot be read: one is stored."""
        found = dict(resources)
        for key, value in resources.items():
            if not isinstance(value, Profile):
                continue
            segments = dict(value.segments)
            for path in self._read[key].held:
                match path:
                    case ("segments", name, "vpn", *_) if name in segments:
                        on = segments[name].vpn or Vpn()
                        segments[name] = segments[name].model_copy(update={"vpn": on})
                    case _:
                        pass
            found[key] = value.model_copy(update={"segments": segments})
        return found

    def _readings(self, keys: Iterable[ResourceKey]) -> dict[ResourceKey, Flat]:
        return {
            key: flatten(found.value)
            if (found := self._read.get(key))
            else Flat({}, frozenset())
            for key in keys
        }

    def _refused(
        self, values: _Values, resources: Mapping[ResourceKey, Resource]
    ) -> tuple[str, ...]:
        """What the edits make wrong: names of nothing, and checks across objects."""
        missing = [
            f"{label_of(key)}: {self._enterprise.missing(named, self._new)}"
            for key, value in values.items()
            for named in sorted(references(value), key=resource_order)
            if named not in resources
        ]
        if missing:
            return tuple(missing)
        read = self._read.items()
        as_read = {key: found.value for key, found in read if key in resources}
        known = set(validate(self._documents(self._checkable(as_read))))
        documents = self._documents(resources)
        problems = validate(self._documents(self._checkable(resources)))
        snapshot = self._enterprise.snapshot()
        after = AfterRun.of_documents(documents, snapshot, self._read)
        profiles = profile_refusals(documents, self._read, snapshot, after)
        return (
            *(in_code(p) for p in problems if p not in known),
            *(
                f"{label_of(key)}: {code_text(Profile, path)}: {message}"
                for key, path, message in profiles
            ),
        )

    async def _planned(self, *, sends: bool) -> tuple[_Values, DraftPlan, _Run | None]:
        values = self._values()
        resources = await self._with_references(values)
        read = self._read.items()
        before = {key: found.value for key, found in read if key in resources}
        in_use = uses_left(self._deleted, before, resources)
        refused = () if in_use else self._refused(values, resources)
        if not refused:
            refused = await self._moved_groups(self._deleted)
        if not refused and self._deleted:
            found = await self._stored_uses(self._deleted)
            left = uses_left(self._deleted, before, resources, found.uses)
            refused = delete_refusals(left, found, before, self._dropped())
        if refused:
            return values, DraftPlan(refused=refused), None
        documents = self._documents(resources, self._deleted)
        stored = [key for key in (*resources, *self._deleted) if key in self._read]
        opened = self._readings([*values, *self._deleted])
        ids = {key: self._enterprise.ids[key] for key in stored}
        readings = {key: observed_flat(self._read[key]) for key in stored}
        logical_id = self._enterprise.identity.logical_id
        state = State(None, ids, frozenset(), readings, {}, enterprise=logical_id)
        try:
            store = Store(state)
        except StateError as error:
            raise DraftError(str(error)) from error
        planned = await plan_run(
            documents,
            self._client,
            store,
            version=unix_ms,
            stamps_comments=sends,
            takes_roles=values.keys(),
        )
        if isinstance(planned, RunReport):
            found = planned.plan
            why = (
                lost_objects(planned.refusals)
                if found is None
                else outside_changes(found, opened)
            )
            why = why or tuple(f"{label_of(u.profile)}: {u}" for u in planned.in_use)
            refused = why or (planned.refused or "the engine refused the plan",)
            return values, DraftPlan(refused=refused), None
        snapshot = planned.context.snapshot
        moved = (
            *renamed_groups(snapshot, ids),
            *names_taken(snapshot.as_read, self._new),
            *already_gone(planned.plan, self._deleted),
        )
        if moved:
            refused = tuple(f"{why}; {OPEN_NEW}" for why in moved)
            return values, DraftPlan(refused=refused), None
        schedule = full_schedule(planned)
        plan = draft_plan(planned.plan, schedule, opened)
        if plan.changes:
            plan = await self._with_edges(plan, values, planned, names=not sends)
        if (dropped := removals(self._dropped())) and not plan.refused:
            read = self._enterprise.snapshot()
            refused = tuple(
                why
                for removal in dropped
                for why in removal.refusals(
                    read, snapshot, rules_left(self._nodes[removal.profile])
                )
            )
            if refused:
                return values, DraftPlan(refused=refused), None
            first = tuple(removal.write for removal in dropped)
            schedule = replace(schedule, steps=(*first, *schedule.steps))
            plan = with_removals(plan, dropped)
        return values, plan, _Run(schedule, planned.context, store)

    async def _with_edges(
        self, plan: DraftPlan, values: _Values, planned: Planned, *, names: bool
    ) -> DraftPlan:
        """*plan* with what a VPN change does to edges, their *names* only if asked."""
        affected, notes = list[str](), [*plan.notes]
        snapshot = planned.context.snapshot
        for key, value in values.items():
            if not isinstance(value, Profile):
                continue
            if not isinstance(before := self._read[key].value, Profile):
                continue
            wire = snapshot.profiles[key.name]
            if not (change := conditional_changes(before, value, wire)):
                continue
            if names:
                with _as_draft_error():
                    edges = await planned.edges.on_profile(key)
                    affected += rewritten_edges(change, edges)
            notes += (
                f"{label_of(key)}: the VCO also sets its own business policy rules"
                f" {'to use' if on else 'not to use'} conditional backhaul"
                for on in change.values()
            )
        return replace(plan, affected_edges=tuple(affected), notes=tuple(notes))


@contextmanager
def _as_draft_error() -> Generator[None]:
    try:
        yield
    except ObserveError as error:
        raise DraftError(str(error)) from error


@asynccontextmanager
async def edit(
    client: VcoClientProtocol, *, state: Path | None = None
) -> AsyncGenerator[Draft]:
    """A draft of edits to the enterprise of *client*'s token; only `apply` sends.

    *state*, the state folder of configuration files, refuses the objects they manage.
    """
    with _as_draft_error():
        enterprise = await Enterprise.opened(client)
    draft = Draft(client, enterprise, state)
    try:
        yield draft
    finally:
        draft.close("the draft is closed")
