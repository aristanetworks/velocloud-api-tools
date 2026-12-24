from collections.abc import Collection, Mapping
from dataclasses import replace
from pathlib import Path
from typing import Final

import pytest
from execute_helpers import LEASE_8, U1, applied, context_for, steps_of, writes
from fake_vco import FakeVco
from lab_stages import SPOKE_EDGES_STAGE, snapshot
from pyvelo.core.json import Json
from pyvelo.manage.compare import Action, FieldOutcome
from pyvelo.manage.completion import Decision, Inputs, WriteKind, decide
from pyvelo.manage.execute import Stop, execute
from pyvelo.manage.execute_context import Context
from pyvelo.manage.execute_record import record_step, record_unstepped
from pyvelo.manage.flatten import FieldPath, Flat, flatten, starts_with
from pyvelo.manage.life import Life
from pyvelo.manage.lifecycle import LifecycleError
from pyvelo.manage.load import Documents
from pyvelo.manage.model import Profile, ResourceKey
from pyvelo.manage.operations.delete import DeleteAddressGroup
from pyvelo.manage.read import (
    Observation,
    Seen,
    holds_of,
    observed_flat,
    observed_flats,
    read_snapshot,
)
from pyvelo.manage.run import apply
from pyvelo.manage.snapshot import Snapshot
from pyvelo.manage.state import (
    Building,
    Completion,
    ModuleKey,
    Sending,
    state_after,
    with_changes,
)
from pyvelo.manage.state_folder import FolderStore
from pyvelo.manage.steps import Call, Write, steps_for
from schedule_documents import DEFAULTED, DOCS, with_guest_lease, with_profile
from schedule_helpers import GROUP, HUB, SPOKE, planned_from

GUEST_DHCP: Final[FieldPath] = ("vlans", "guest", "dhcp")


def _server(lease: str) -> dict[str, Json]:
    return {"mode": "server", "lease": lease, "options": []}


GONE: Final = ResourceKey("AddressGroup", "ut1-gone")
RULES: Final[FieldPath] = ("segments", "Global Segment", "default_rules")


def context_at(
    stage: str,
    docs: Documents,
    previous: Mapping[ResourceKey, Flat],
    *,
    scheduled: Collection[ResourceKey] = (),
    seen: Seen | None = None,
) -> tuple[Context, Seen]:
    found = snapshot(stage)
    seen = read_snapshot(found) if seen is None else seen

    async def reread() -> Snapshot:
        return found

    context = Context(
        client=FakeVco(stage).client(),
        reread=reread,
        snapshot=found,
        desired=dict(docs.resources()),
        plan=planned_from(docs, previous, seen, tuple(seen.keys() | previous.keys())),
        previous=dict(previous),
        stored=dict(previous),
        version=lambda: "v",
        holds=holds_of(seen),
        scheduled=frozenset(scheduled),
    )
    return context, seen


def recorded(seen: Seen) -> dict[ResourceKey, Flat]:
    return {key: without_rules(observed_flat(o)) for key, o in seen.items()}


def without_rules(flat: Flat) -> Flat:
    leaves = {p: v for p, v in flat.leaves.items() if not starts_with(p, RULES)}
    return Flat(leaves, frozenset())


def files(root: Path) -> list[str]:
    return sorted(str(p.relative_to(root)) for p in root.rglob("*.yaml"))


def test_a_new_resource_gets_its_building_reading_until_its_last_step(
    tmp_path: Path,
) -> None:
    seen = read_snapshot(snapshot("07-spoke-profile-created"))
    previous = {k: v for k, v in recorded(seen).items() if k != SPOKE}
    context, seen = context_at(
        "07-spoke-profile-created", DEFAULTED, previous, scheduled={SPOKE}
    )
    store = FolderStore(tmp_path, "lab")
    store.write_building(SPOKE, Building({}, Sending(frozenset({("vlans",)}), {})))
    creation = Write(SPOKE, "firewall", (), "build", creation=True)
    record_step(creation, last=False, context=context, store=store, observations=seen)
    state = store.load()
    assert state.building == {SPOKE: Building(observed_flat(seen[SPOKE]).leaves)}
    assert SPOKE not in state.previous

    final = Write(SPOKE, "firewall", (), "build")
    wanted = flatten(DEFAULTED.profiles["ut1-spoke"])
    after = {**seen, SPOKE: Observation(DEFAULTED.profiles["ut1-spoke"], {})}
    record_step(final, last=True, context=context, store=store, observations=after)
    state = store.load()
    assert state.previous[SPOKE] == state_after(None, wanted, ())
    assert state.building == {}
    assert files(tmp_path) == ["lab/resources/profiles/ut1-spoke.yaml"]


def test_a_recorded_resource_gets_previous_with_the_steps_changes(
    tmp_path: Path,
) -> None:
    docs = with_profile(
        DEFAULTED, with_guest_lease(DEFAULTED.profiles["ut1-spoke"], 12)
    )
    seen = read_snapshot(snapshot(SPOKE_EDGES_STAGE))
    previous = recorded(seen)
    context, seen = context_at(SPOKE_EDGES_STAGE, docs, previous)
    comparison = next(c for c in context.plan.resources if c.key == SPOKE)
    steps = steps_for(comparison, docs.profiles["ut1-spoke"], seen[SPOKE])
    write = next(s for s in steps.build if isinstance(s, Write))
    assert write.source == "deviceSettings"
    assert GUEST_DHCP in {c.path for c in write.changes}
    store = FolderStore(tmp_path, "lab")

    record_step(write, last=False, context=context, store=store, observations=seen)
    assert store.load().previous[SPOKE] == with_changes(previous[SPOKE], write.changes)

    after = {**seen, SPOKE: Observation(docs.profiles["ut1-spoke"], {})}
    record_step(write, last=True, context=context, store=store, observations=after)
    assert store.load().previous[SPOKE].leaves[GUEST_DHCP] == _server("12h")
    assert store.load().building == {}


def test_a_last_step_records_only_what_the_vco_then_shows(tmp_path: Path) -> None:
    docs = with_profile(
        DEFAULTED, with_guest_lease(DEFAULTED.profiles["ut1-spoke"], 12)
    )
    seen = read_snapshot(snapshot(SPOKE_EDGES_STAGE))
    previous = recorded(seen)
    context, seen = context_at(SPOKE_EDGES_STAGE, docs, previous)
    comparison = next(c for c in context.plan.resources if c.key == SPOKE)
    write = next(
        s
        for s in steps_for(comparison, docs.profiles["ut1-spoke"], seen[SPOKE]).build
        if isinstance(s, Write)
    )
    store = FolderStore(tmp_path, "lab")
    record_step(write, last=True, context=context, store=store, observations=seen)
    assert (
        store.load().previous[SPOKE].leaves[GUEST_DHCP]
        == previous[SPOKE].leaves[GUEST_DHCP]
    )


def test_a_last_step_keeps_the_stored_value_where_the_vco_does_not_show_it(
    tmp_path: Path,
) -> None:
    docs = with_profile(
        DEFAULTED, with_guest_lease(DEFAULTED.profiles["ut1-spoke"], 12)
    )
    seen = read_snapshot(snapshot(SPOKE_EDGES_STAGE))
    rolled_back = recorded(seen)
    spoke = rolled_back[SPOKE]
    stored = {
        **rolled_back,
        SPOKE: Flat({**spoke.leaves, GUEST_DHCP: _server("2h")}, spoke.fixed),
    }
    planned, seen = context_at(SPOKE_EDGES_STAGE, docs, rolled_back)
    context = replace(planned, previous=dict(stored), stored=stored)
    comparison = next(c for c in context.plan.resources if c.key == SPOKE)
    write = next(
        s
        for s in steps_for(comparison, docs.profiles["ut1-spoke"], seen[SPOKE]).build
        if isinstance(s, Write)
    )
    store = FolderStore(tmp_path, "lab")
    record_step(write, last=True, context=context, store=store, observations=seen)
    assert store.load().previous[SPOKE].leaves[GUEST_DHCP] == _server("2h")


def test_a_verified_delete_drops_its_lines(tmp_path: Path) -> None:
    seen = read_snapshot(snapshot(SPOKE_EDGES_STAGE))
    context, seen = context_at(SPOKE_EDGES_STAGE, DEFAULTED, recorded(seen))
    store = FolderStore(tmp_path, "lab")
    store.set_id(GROUP, 90001)
    store.set_id(SPOKE, 11871)
    store.write_resource(GROUP, context.previous[GROUP])
    store.write_building(GROUP, Building({("name",): "ut1-dc-servers"}))
    delete = Call(DeleteAddressGroup(GROUP))
    record_step(delete, last=True, context=context, store=store, observations=seen)
    state = store.load()
    assert state.ids == {SPOKE: 11871}
    assert GROUP not in state.previous
    assert GROUP not in context.previous
    assert files(tmp_path) == ["lab/ids.yaml"]


def test_a_converged_resource_without_steps_is_recorded(tmp_path: Path) -> None:
    seen = read_snapshot(snapshot(SPOKE_EDGES_STAGE))
    assert flatten(DEFAULTED.profiles["ut1-spoke"]).leaves[GUEST_DHCP] == _server("4h")
    assert observed_flat(seen[SPOKE]).leaves[GUEST_DHCP] == _server("4h")
    previous = recorded(seen)
    stale = Flat({**previous[SPOKE].leaves, GUEST_DHCP: _server("12h")}, frozenset())
    context, seen = context_at(SPOKE_EDGES_STAGE, DEFAULTED, {**previous, SPOKE: stale})

    record_unstepped(context, FolderStore(tmp_path / "stepped", "lab"), {SPOKE}, seen)
    assert files(tmp_path / "stepped") == []

    store = FolderStore(tmp_path, "lab")
    record_unstepped(context, store, (), seen)
    assert store.load().previous == {SPOKE: previous[SPOKE]}


def test_released_default_rules_leave_the_state(tmp_path: Path) -> None:
    seen = read_snapshot(snapshot(SPOKE_EDGES_STAGE))
    previous = observed_flats(seen)
    assert without_rules(previous[HUB]) != previous[HUB]
    context, seen = context_at(SPOKE_EDGES_STAGE, DEFAULTED, previous)
    (hub,) = (c for c in context.plan.resources if c.key == HUB)
    rules = {c.outcome for c in hub.changes if starts_with(c.path, RULES)}
    assert rules == {FieldOutcome.RELEASED}

    store = FolderStore(tmp_path, "lab")
    record_unstepped(context, store, (), seen)
    stored = store.load().previous[HUB]
    assert stored.leaves
    assert without_rules(stored) == stored


def test_only_scheduled_new_resources_get_their_building_reading(
    tmp_path: Path,
) -> None:
    seen = read_snapshot(snapshot("07-spoke-profile-created"))
    previous = {k: v for k, v in recorded(seen).items() if k != SPOKE}
    baseline = Building({("name",): "baseline"}, Sending(frozenset(), {}))
    step = Write(HUB, "QOS", (), "build")
    for scheduled, expected in (
        ({HUB}, baseline),
        ({HUB, SPOKE}, Building(observed_flat(seen[SPOKE]).leaves)),
    ):
        context, seen = context_at(
            "07-spoke-profile-created", DEFAULTED, previous, scheduled=scheduled
        )
        store = FolderStore(tmp_path / str(len(scheduled)), "lab")
        store.write_building(SPOKE, baseline)
        record_step(step, last=False, context=context, store=store, observations=seen)
        assert store.load().building == {SPOKE: expected}


def test_held_paths_are_those_the_plan_read(tmp_path: Path) -> None:
    docs = with_profile(
        DEFAULTED, with_guest_lease(DEFAULTED.profiles["ut1-spoke"], 12)
    )
    after = read_snapshot(snapshot(SPOKE_EDGES_STAGE))
    previous = recorded(after)
    held = Observation(after[SPOKE].value, {("models",): "unreadable"})
    context, _ = context_at(
        SPOKE_EDGES_STAGE,
        docs,
        previous,
        scheduled={SPOKE},
        seen={**after, SPOKE: held},
    )
    store = FolderStore(tmp_path, "lab")
    step = Write(SPOKE, "QOS", (), "build")
    record_step(step, last=True, context=context, store=store, observations=after)
    assert store.load().previous[SPOKE].leaves[GUEST_DHCP] == _server("4h")


async def test_a_forgotten_resource_is_dropped(tmp_path: Path) -> None:
    gone = Flat({("prefixes",): ["10.9.0.0/24"]}, frozenset())
    store = FolderStore(tmp_path, "lab")
    store.set_id(GONE, 90002)
    store.write_resource(GONE, gone)
    report = await apply(
        DEFAULTED, FakeVco(SPOKE_EDGES_STAGE).client(), store, commit="c1"
    )
    assert report.plan is not None
    assert GONE not in {c.key for c in report.plan.resources}
    assert store.load().ids == {}
    assert files(tmp_path) == []


def test_a_resource_planned_to_be_forgotten_is_an_error(tmp_path: Path) -> None:
    seen = read_snapshot(snapshot(SPOKE_EDGES_STAGE))
    gone = Flat({("prefixes",): ["10.9.0.0/24"]}, frozenset())
    context, _ = context_at(
        SPOKE_EDGES_STAGE, DEFAULTED, {**recorded(seen), GONE: gone}
    )
    store = FolderStore(tmp_path, "lab")
    with pytest.raises(LifecycleError, match="forgotten before planning"):
        record_unstepped(context, store, (), seen)


async def test_a_state_with_no_id_line_refuses_the_run_and_sends_nothing(
    tmp_path: Path,
) -> None:
    fake = FakeVco(SPOKE_EDGES_STAGE)
    store = FolderStore(tmp_path, "lab")
    store.write_resource(GONE, Flat({("prefixes",): ["10.9.0.0/24"]}, frozenset()))
    report = await apply(DEFAULTED, fake.client(), store, commit="c1")
    assert report.refused == f"{GONE.label}: a recorded state with no ID line"
    assert (report.plan, report.executed) == (None, None)
    assert writes(fake) == []


def test_a_built_resource_without_state_or_steps_is_recorded(
    tmp_path: Path,
) -> None:
    seen = read_snapshot(snapshot(SPOKE_EDGES_STAGE))
    previous = {k: v for k, v in recorded(seen).items() if k != GROUP}
    context, _ = context_at(SPOKE_EDGES_STAGE, DEFAULTED, previous)
    comparison = next(c for c in context.plan.resources if c.key == GROUP)
    assert (comparison.action, comparison.changes, comparison.life) == (
        Action.NONE,
        (),
        Life.UNMARKED,
    )
    store = FolderStore(tmp_path, "lab")
    store.set_id(GROUP, 90001)
    store.write_building(GROUP, Building(observed_flat(seen[GROUP]).leaves))
    stepped = {key for key in seen if key != GROUP}
    record_unstepped(context, store, stepped, seen)
    wanted = flatten(DEFAULTED.address_groups["ut1-dc-servers"])
    state = store.load()
    assert state.previous == {GROUP: state_after(None, wanted, ())}
    assert state.building == {}


def test_a_change_another_step_reached_is_recorded(tmp_path: Path) -> None:
    seen = read_snapshot(snapshot(SPOKE_EDGES_STAGE))
    spoke = seen[SPOKE].value
    assert isinstance(spoke, Profile)
    docs = with_profile(DEFAULTED, with_guest_lease(DEFAULTED.profiles[SPOKE.name], 12))
    context, _ = context_at(SPOKE_EDGES_STAGE, docs, recorded(seen))
    reached = Observation(with_guest_lease(spoke, 12), {})
    unreadable = Observation(reached.value, {("vlans",): "unreadable"})
    for after, lease in ((seen[SPOKE], "4h"), (unreadable, "4h"), (reached, "12h")):
        store = FolderStore(tmp_path / lease / str(len(after.held)), "lab")
        record_unstepped(context, store, (), {**seen, SPOKE: after})
        previous = store.load().previous.get(SPOKE)
        assert (previous or recorded(seen)[SPOKE]).leaves[GUEST_DHCP] == _server(lease)


def test_a_path_an_earlier_step_recorded_and_the_last_step_lost_keeps_the_runs_start(
    tmp_path: Path,
) -> None:
    docs = with_profile(
        DEFAULTED, with_guest_lease(DEFAULTED.profiles["ut1-spoke"], 12)
    )
    seen = read_snapshot(snapshot(SPOKE_EDGES_STAGE))
    previous = recorded(seen)
    context, seen = context_at(SPOKE_EDGES_STAGE, docs, previous)
    comparison = next(c for c in context.plan.resources if c.key == SPOKE)
    write = next(
        s
        for s in steps_for(comparison, docs.profiles["ut1-spoke"], seen[SPOKE]).build
        if isinstance(s, Write)
    )
    store = FolderStore(tmp_path, "lab")
    after = {**seen, SPOKE: Observation(docs.profiles["ut1-spoke"], {})}
    record_step(write, last=False, context=context, store=store, observations=after)
    assert store.load().previous[SPOKE].leaves[GUEST_DHCP] == _server("12h")
    record_step(write, last=True, context=context, store=store, observations=seen)
    assert (
        store.load().previous[SPOKE].leaves[GUEST_DHCP]
        == previous[SPOKE].leaves[GUEST_DHCP]
    )


SETTINGS: Final = ModuleKey(SPOKE, "deviceSettings")
QOS: Final = ModuleKey(SPOKE, "QOS")


def decided(
    write: WriteKind, *, recorded: bool, complies: bool, completing: bool
) -> Decision:
    return decide(
        Inputs(
            in_files=True,
            write=write,
            recorded=recorded,
            complies=complies,
            completing=completing,
        )
    )


ORDINARY, UNWRITTEN = WriteKind.ORDINARY, WriteKind.NONE
FILLED: Final = decided(ORDINARY, recorded=False, complies=False, completing=False)
NOTHING_TO_ADD: Final = decided(
    ORDINARY, recorded=False, complies=True, completing=False
)
COMPLIES_UNWRITTEN: Final = decided(
    UNWRITTEN, recorded=False, complies=True, completing=True
)
CONVERGED: Final = decided(UNWRITTEN, recorded=True, complies=True, completing=False)


async def test_a_verified_completing_write_records_one_line(tmp_path: Path) -> None:
    fake, store, context = await applied(tmp_path, LEASE_8)
    context.decisions = {SETTINGS: FILLED, QOS: CONVERGED}
    steps = steps_of(context, LEASE_8)
    spoke = {s.source for s in steps if isinstance(s, Write) and s.resource == SPOKE}
    assert spoke == {"deviceSettings"}
    done = await execute(steps, context, store)
    assert (done.sent, done.stop) == (1, None)
    assert context.snapshot.release is not None
    assert context.fill is not None
    completion = Completion(
        context.snapshot.release, context.today, context.fill.captured
    )
    assert store.load().completed == {SETTINGS: completion}
    assert writes(fake)


async def test_a_failed_write_records_no_line(tmp_path: Path) -> None:
    fake, store, context = await applied(tmp_path, LEASE_8)
    context.decisions = {SETTINGS: FILLED, QOS: COMPLIES_UNWRITTEN}
    fake.store.fail_writes.add(1)
    done = await execute(steps_of(context, LEASE_8), context, store)
    assert done.stop is not None
    assert store.load().completed == {}


async def test_a_stopped_run_records_no_line(tmp_path: Path) -> None:
    _, store, context = await applied(tmp_path, LEASE_8)
    context.decisions = {SETTINGS: FILLED, QOS: COMPLIES_UNWRITTEN}
    done = await execute(steps_of(context, LEASE_8), context, store, limit=0)
    assert done.stop is not None
    assert store.load().completed == {}


async def test_a_run_with_no_sends_over_converged_modules_writes_no_line(
    tmp_path: Path,
) -> None:
    _, store, context = await applied(tmp_path, U1)
    context.decisions = {SETTINGS: CONVERGED, QOS: CONVERGED}
    done = await execute((), context, store)
    assert (done.sent, done.stop) == (0, None)
    assert "lab/completed.yaml" not in files(tmp_path)


async def test_a_completing_run_over_a_complying_module_records_it_unsent(
    tmp_path: Path,
) -> None:
    _, store, context = await applied(tmp_path, U1)
    context.decisions = {QOS: COMPLIES_UNWRITTEN, SETTINGS: CONVERGED}
    done = await execute((), context, store)
    assert (done.sent, done.stop) == (0, None)
    assert store.load().completed.keys() == {QOS}


async def test_a_write_that_adds_no_block_records_one_line(tmp_path: Path) -> None:
    _, store, context = await applied(tmp_path, U1)
    context.decisions = {QOS: NOTHING_TO_ADD}
    done = await execute([Write(SPOKE, "QOS", (), "build")], context, store)
    assert (done.sent, done.stop) == (0, None)
    assert store.load().completed.keys() == {QOS}


async def test_completion_decisions_without_a_release_send_nothing(
    tmp_path: Path,
) -> None:
    fake, store, context = await applied(tmp_path, LEASE_8)
    context.snapshot = replace(context.snapshot, release=None)
    context.decisions = {SETTINGS: FILLED}
    fake.calls.clear()
    with pytest.raises(LifecycleError, match="need the VCO's release"):
        await execute(steps_of(context, LEASE_8), context, store)
    assert writes(fake) == []


async def test_completion_decisions_without_a_fill_send_nothing(
    tmp_path: Path,
) -> None:
    fake, store, context = await applied(tmp_path, LEASE_8)
    context.fill = None
    context.decisions = {SETTINGS: FILLED}
    fake.calls.clear()
    with pytest.raises(LifecycleError, match=r"fill; nothing sent"):
        await execute(steps_of(context, LEASE_8), context, store)
    assert writes(fake) == []


async def test_a_fill_with_no_write_of_its_module_stops_the_run_recording_none(
    tmp_path: Path,
) -> None:
    _, store, context = await applied(tmp_path, U1)
    context.decisions = {SETTINGS: COMPLIES_UNWRITTEN, QOS: FILLED}
    done = await execute((), context, store)
    assert done.stop == Stop(
        1,
        "write Profile ut1-spoke business policy",
        "the run has no write of the module to complete it",
    )
    assert store.load().completed == {}


async def test_a_new_profile_records_its_completions_with_its_state(
    tmp_path: Path,
) -> None:
    created = decided(
        WriteKind.CREATION, recorded=False, complies=False, completing=False
    )
    hub_settings, hub_qos = ModuleKey(HUB, "deviceSettings"), ModuleKey(HUB, "QOS")
    found: dict[bool, set[ModuleKey]] = {}
    for last in (False, True):
        fake, store = FakeVco(), FolderStore(tmp_path / str(last), "lab")
        context = await context_for(fake, DOCS, store)
        context.decisions = {hub_settings: created, hub_qos: created}
        steps = steps_of(context, DOCS)
        hub = [n for n, s in enumerate(steps) if s.resource == HUB]
        first = next(
            n
            for n, s in enumerate(steps)
            if isinstance(s, Write) and (s.resource, s.source) == hub_settings
        )
        limit = hub[-1] + 1 if last else first + 1
        assert first < hub[-1]
        done = await execute(steps, context, store, limit=limit)
        assert done.done == limit
        found[last] = set(store.load().completed)
    assert found == {False: set(), True: {hub_settings, hub_qos}}


def test_released_default_rules_the_read_holds_leave_the_state_after_a_step(
    tmp_path: Path,
) -> None:
    seen = read_snapshot(snapshot(SPOKE_EDGES_STAGE))
    previous = observed_flats(seen)
    unreadable = Observation(seen[HUB].value, {RULES: "unreadable"})
    context, _ = context_at(
        SPOKE_EDGES_STAGE,
        DEFAULTED,
        previous,
        scheduled={HUB},
        seen={**seen, HUB: unreadable},
    )
    (hub,) = (c for c in context.plan.resources if c.key == HUB)
    assert {c.outcome for c in hub.changes if starts_with(c.path, RULES)} == {
        FieldOutcome.RELEASED
    }
    store = FolderStore(tmp_path, "lab")
    step = Write(HUB, "deviceSettings", (), "build")
    record_step(step, last=True, context=context, store=store, observations=seen)
    stored = store.load().previous[HUB]
    assert stored.leaves
    assert without_rules(stored) == stored
