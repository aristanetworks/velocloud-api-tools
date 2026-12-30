from collections.abc import Callable, Mapping
from dataclasses import replace
from enum import StrEnum
from ipaddress import IPv4Interface
from pathlib import Path
from typing import Any, Final, NamedTuple

import pytest
from execute_helpers import (
    GROUP_X,
    LEASE_8,
    READ,
    U1,
    applied_to_an_empty_vco,
    converged,
    fail_read_after,
    first_network,
    group_folder,
    group_row,
    lower_default_rule,
    observed_documents,
    record_all,
    record_in,
    rename_group,
    run,
    run_on,
    store_text,
    with_group,
    writes,
)
from fake_vco import CLONE, DELETE_EDGE, PROVISION, SECRETS, UPDATE, FakeVco
from fake_vco_groups import DELETE_GROUP, INSERT_GROUP
from fake_vco_hubs import DELETE_PROFILE
from fake_vco_ui import ui_rename_profile
from lab_stages import SPOKE_EDGES_STAGE
from lab_vco import LOGICAL_ID, OTHER_LOGICAL_ID, RELEASE, VERSION_READ
from pyvelo.client.enums.enterprise import ObjectGroupType
from pyvelo.client.schemas.enterprise import InsertObjectGroup
from pyvelo.core.json import Json
from pyvelo.manage.__main__ import main
from pyvelo.manage.compare import Action, RefusalKind
from pyvelo.manage.flatten import FieldPath, flatten
from pyvelo.manage.guard import Guarded
from pyvelo.manage.load import Documents
from pyvelo.manage.model import RESOURCES, Edge, ResourceKey
from pyvelo.manage.model.common import GLOBAL_SEGMENT
from pyvelo.manage.model.edge_overrides import EdgeInterface
from pyvelo.manage.ownership import Kind
from pyvelo.manage.pending import Claims
from pyvelo.manage.plan import Plan
from pyvelo.manage.renames import renamed_flat
from pyvelo.manage.run import apply
from pyvelo.manage.run_context import narrowed, reader
from pyvelo.manage.run_report import Written, render_report
from pyvelo.manage.schedule import schedule
from pyvelo.manage.schedule_io import render_schedule
from pyvelo.manage.state import EMPTY, Building, State, StateError, StateSaveError
from pyvelo.manage.state_files import opened_store
from pyvelo.manage.state_store import Store
from pyvelo.manage.steps import ResourceSteps, render_step, steps_for
from rule_match_cases import WEB_SERVICES
from schedule_documents import (
    DOCS,
    GROUP_ONLY,
    SEEN,
    WEB_GROUP_KEY,
    leaving,
    retiring,
    with_edge,
    with_profile,
    with_spoke_rules,
)
from schedule_helpers import (
    GROUP,
    HUB,
    HUB_1,
    SPOKE,
    SPOKE_1,
    SPOKE_2,
    copy_hub_and_spokes,
    edit,
    load,
    planned_from,
)
from state_helpers import (
    AFTER_FIRST_SAVE,
    LIMIT,
    assigned,
    contents,
    started,
    stopped_before,
    stored,
    unrecorded,
)
from vlan_override_helpers import SPOKE_2_FILE

OF_ANOTHER: Final = (
    "lab: this state belongs to another enterprise; to configure this one, give the"
    " target a new name and start with empty state"
)
ENTERPRISE_ONLY: Final = [(READ, {})]
DISK_FULL: Final = OSError("disk full")
GE1: Final[FieldPath] = ("models", "edge6X0", "interfaces", "GE1")
UDP_PRIORITY: Final[FieldPath] = (
    "segments",
    GLOBAL_SEGMENT,
    "default_rules",
    "Default-Internet-UDP",
    "priority",
)
CHANGED: Final = (
    "changed outside the run since its last verified step:"
    " models.edge6X0.interfaces.GE1; not overwritten"
)
WAITS: Final = "waits on Profile ut1-hub, which changed outside the run"


async def test_an_address_group_applies_and_converges(tmp_path: Path) -> None:
    fake = FakeVco()
    first = await run(fake, GROUP_ONLY, tmp_path)
    assert first.ok
    assert writes(fake) == [INSERT_GROUP]
    before = store_text(tmp_path)
    assert set(before) == {
        "lab/enterprise.yaml",
        "lab/ids.yaml",
        "lab/resources/objects/address-groups/ut1-dc-servers.yaml",
        "lab/applied.yaml",
    }
    assert before["lab/applied.yaml"] == 'commit: "test"\n'
    second = await run(fake, GROUP_ONLY, tmp_path)
    assert second.ok
    assert second.plan == Plan(())
    assert writes(fake) == [INSERT_GROUP]
    assert store_text(tmp_path) == before


async def insert_group(fake: FakeVco, name: str) -> None:
    _ = await fake.client().enterprise.insert_object_group.send(
        InsertObjectGroup(
            name=name,
            type_=ObjectGroupType.ADDRESS_GROUP,
            data=[],
            enterprise_id=1,
        )
    )


async def test_state_of_another_enterprise_refuses_the_run(tmp_path: Path) -> None:
    assert (await run(FakeVco(), GROUP_ONLY, tmp_path)).ok
    with opened_store(tmp_path, "lab") as store:
        store.set_pending(GROUP_X)
    before = contents(tmp_path)
    other = FakeVco(enterprise=OTHER_LOGICAL_ID)
    await insert_group(other, GROUP_X.name)
    other.calls.clear()
    report = await run(other, with_group(GROUP_ONLY, GROUP_X.name, None), tmp_path)
    assert report.refused == OF_ANOTHER
    assert other.calls == ENTERPRISE_ONLY
    assert contents(tmp_path) == before


@pytest.mark.parametrize(
    "command",
    [["drift"], ["adopt", "--all"], ["rollback", "--all", "--commit", "c2"]],
    ids=lambda command: command[0],
)
def test_a_command_against_another_enterprise_is_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], command: list[str]
) -> None:
    common = [str(group_folder(tmp_path)), "--state", str(tmp_path / "state")]
    client = FakeVco().client()
    assert main(["apply", *common, "--commit", "c1"], client=client) == 0
    before = contents(tmp_path)
    _ = capsys.readouterr()
    other = FakeVco(enterprise=OTHER_LOGICAL_ID)
    assert main([command[0], *common, *command[1:]], client=other.client()) == 3
    assert OF_ANOTHER in capsys.readouterr().out
    assert other.calls == ENTERPRISE_ONLY
    assert contents(tmp_path) == before


async def test_state_with_no_enterprise_is_refused(tmp_path: Path) -> None:
    fake = FakeVco()
    assert (await run(fake, GROUP_ONLY, tmp_path)).ok
    (tmp_path / "lab/enterprise.yaml").unlink()
    fake.calls.clear()
    with pytest.raises(StateError, match=r"^lab/enterprise\.yaml is missing, "):
        _ = await run(fake, GROUP_ONLY, tmp_path)
    assert fake.calls == []


async def test_an_enterprise_with_no_logical_id_is_refused(tmp_path: Path) -> None:
    fake = FakeVco(enterprise=None)
    report = await run(fake, GROUP_ONLY, tmp_path)
    assert report.refused == (
        "cannot read the enterprise: enterprise/getEnterprise failed: enterprise"
        " 'example' has no logical ID"
    )
    assert fake.calls == ENTERPRISE_ONLY
    assert [*contents(tmp_path)] == ["lab/run.lock"]


async def test_a_refused_first_run_leaves_no_state(tmp_path: Path) -> None:
    fake = FakeVco()
    await insert_group(fake, GROUP.name)
    report = await run(fake, GROUP_ONLY, tmp_path)
    assert report.refused is not None
    assert [*contents(tmp_path)] == ["lab/run.lock"]


async def test_one_set_of_files_configures_two_enterprises(tmp_path: Path) -> None:
    assert (await run(FakeVco(), DOCS, tmp_path)).ok
    clone = replace(DOCS, target=DOCS.target.model_copy(update={"name": "clone"}))
    fake = FakeVco(enterprise=OTHER_LOGICAL_ID)
    await insert_group(fake, "ut1-unrelated")
    assert (await run(fake, clone, tmp_path)).ok
    first, second = stored(tmp_path), stored(tmp_path, "clone")
    assert first.previous == second.previous
    assert first.ids.keys() == second.ids.keys()
    assert [key for key in first.ids if first.ids[key] == second.ids[key]] == []
    assert (first.enterprise, second.enterprise) == (LOGICAL_ID, OTHER_LOGICAL_ID)
    sent = writes(fake)
    assert (await run(fake, clone, tmp_path)).ok
    assert writes(fake) == sent


async def test_a_run_with_nothing_to_do_keeps_the_commit() -> None:
    fake, store = FakeVco(), Store()
    for commit in ("c1", "c2"):
        assert (await apply(GROUP_ONLY, fake.client(), store, commit=commit)).ok
    assert store.state.applied == "c1"


async def test_a_create_is_on_disk_as_pending_when_it_is_sent(tmp_path: Path) -> None:
    fake = FakeVco()
    on_disk: list[State] = []
    fake.edit_before_next(INSERT_GROUP, lambda: on_disk.append(stored(tmp_path)))
    assert (await run(fake, GROUP_ONLY, tmp_path)).ok
    assert [state.pending for state in on_disk] == [{GROUP}]


async def test_two_applies_lose_no_id(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    fake, other, state = FakeVco(), FakeVco(), tmp_path / "state"
    files = str(group_folder(tmp_path))
    command = ["apply", files, "--state", str(state), "--commit", "c2"]
    second: list[int] = []

    def apply_again() -> None:
        run_again = started(lambda: main(command, client=other.client()))
        second.append(run_again.result(LIMIT))

    fake.edit_before_next(INSERT_GROUP, apply_again)
    assert (await run(fake, GROUP_ONLY, state)).ok
    assert second == [3]
    assert capsys.readouterr().out == (
        "refused: another run is using the state of lab; wait for it to finish\n"
    )
    assert other.calls == []
    number, _ = await group_row(fake, GROUP.name)
    assert stored(state).ids == {GROUP: number}


async def test_a_full_disk_before_a_create_sends_nothing(tmp_path: Path) -> None:
    fake = FakeVco()
    with pytest.raises(StateSaveError, match="disk full"), stopped_before(1, DISK_FULL):
        _ = await run(fake, GROUP_ONLY, tmp_path)
    assert writes(fake) == []
    assert stored(tmp_path) == EMPTY


async def test_a_full_disk_after_a_create_is_finished_by_the_next_run(
    tmp_path: Path,
) -> None:
    fake = FakeVco()
    with (
        pytest.raises(StateSaveError, match="disk full"),
        stopped_before(AFTER_FIRST_SAVE, DISK_FULL),
    ):
        _ = await run(fake, GROUP_ONLY, tmp_path)
    assert writes(fake) == [INSERT_GROUP]
    assert stored(tmp_path).pending == {GROUP}
    report = await run(fake, GROUP_ONLY, tmp_path)
    assert report.ok
    assert set(report.claims.claimed) == {GROUP}
    assert writes(fake) == [INSERT_GROUP]


async def test_a_profile_made_outside_during_the_run_stops_it_at_its_create() -> None:
    fake, store = FakeVco(), Store()

    def make_the_hub() -> None:
        _ = fake.store.handle(CLONE, {"name": HUB.name})

    fake.edit_before_next(INSERT_GROUP, make_the_hub)
    report = await run_on(fake, DOCS, store)
    assert report.executed is not None
    assert report.executed.stop is not None
    assert (report.executed.stop.step, report.executed.stop.rendered) == (
        2,
        "create Profile ut1-hub",
    )
    state = store.state
    assert (state.previous.keys(), state.building) == ({GROUP}, {})
    assert HUB not in store.id_lines()
    assert state.unfinished == frozenset()
    sent = len(writes(fake))
    assert (await run_on(fake, GROUP_ONLY, store)).ok
    assert len(writes(fake)) == sent


async def test_a_reading_the_state_cannot_hold_after_a_step_is_a_failed_save() -> None:
    fake, store = FakeVco(), Store()

    def name_a_vlan_too_long(_params: dict[str, Json], made: Json) -> None:
        assert isinstance(made, dict)
        number = made["id"]
        assert isinstance(number, int)
        first_network(fake, number)["name"] = "v" * 1100

    fake.after[CLONE] = name_a_vlan_too_long
    with pytest.raises(StateSaveError, match=r"could not be saved: .*cannot be stored"):
        _ = await run_on(fake, DOCS, store)
    assert writes(fake) == [INSERT_GROUP, CLONE]


async def test_a_claim_stopped_before_its_reading_is_finished_by_the_next_run(
    tmp_path: Path,
) -> None:
    fake = FakeVco()
    fake.lose_next(INSERT_GROUP)
    assert not (await run(fake, GROUP_ONLY, tmp_path)).ok
    with pytest.raises(StateSaveError, match="disk full"), stopped_before(2, DISK_FULL):
        _ = await run(fake, GROUP_ONLY, tmp_path)
    claimed = stored(tmp_path)
    assert (claimed.unfinished, claimed.building) == ({GROUP}, {})
    assert (await run(fake, GROUP_ONLY, tmp_path)).ok
    assert GROUP in stored(tmp_path).previous
    assert writes(fake) == [INSERT_GROUP]


class StoppedCreate(NamedTuple):
    create: str
    nth: int
    key: ResourceKey
    stated: Documents
    without: Documents
    delete: str


STOPPED_CREATES: Final = (
    StoppedCreate(
        INSERT_GROUP,
        1,
        GROUP,
        GROUP_ONLY,
        GROUP_ONLY.without((GROUP,)),
        DELETE_GROUP,
    ),
    StoppedCreate(
        CLONE,
        2,
        SPOKE,
        DOCS,
        DOCS.without((SPOKE, SPOKE_1, SPOKE_2)),
        DELETE_PROFILE,
    ),
    StoppedCreate(PROVISION, 3, SPOKE_2, DOCS, DOCS.without((SPOKE_2,)), DELETE_EDGE),
)


@pytest.mark.parametrize("case", STOPPED_CREATES, ids=lambda case: case.key.kind)
async def test_a_create_whose_run_stopped_is_still_deleted_when_no_longer_stated(
    tmp_path: Path, case: StoppedCreate
) -> None:
    fake, key = FakeVco(), case.key
    fail_read_after(fake, case.create, case.nth)
    assert not (await run(fake, case.stated, tmp_path)).ok
    state = stored(tmp_path)
    assert state.unfinished == {key}
    line = f"{key.label}: {state.ids[key]} unfinished"
    assert line in store_text(tmp_path)["lab/ids.yaml"].splitlines()
    since = len(fake.calls)
    report = await run(fake, case.without, tmp_path)
    assert report.ok
    assert Written(key, Action.REMOVE) in report.written
    assert writes(fake, since).count(case.delete) == 1
    assert key not in stored(tmp_path).ids


async def test_a_stated_create_that_cannot_be_read_is_not_ok_and_not_finished() -> None:
    fake, store = FakeVco(), Store()
    fail_read_after(fake, INSERT_GROUP, 1)
    assert not (await run_on(fake, GROUP_ONLY, store)).ok
    (made,) = store.state.ids.values()
    fake.store.objects[made]["data"] = []
    since = len(fake.calls)
    report = await run_on(fake, GROUP_ONLY, store)
    assert not report.ok
    assert (
        "AddressGroup ut1-dc-servers: its create has not finished: kind, name,"
        " prefixes, version cannot be read, so its values are not recorded\n"
    ) in render_report(report)
    assert writes(fake, since) == []
    assert store.state.unfinished == {GROUP}
    assert store.state.applied is None


async def test_a_group_stuck_with_nothing_read_names_the_fields_that_change() -> None:
    fake, store = FakeVco(), Store()
    assert (await run_on(fake, GROUP_ONLY, store)).ok
    (made,) = store.state.ids.values()
    fake.store.objects[made]["data"] = []
    changed = with_group(GROUP_ONLY, GROUP.name, None)
    assert (
        "AddressGroup ut1-dc-servers: stuck: the files change prefixes, which cannot"
        " be read, and no step is planned for it\n"
    ) in render_report(await run_on(fake, changed, store))


HAND_LINES: Final = (
    (SPOKE_2, LEASE_8),
    (SPOKE_2, LEASE_8.without((SPOKE_2,))),
    (SPOKE_2, retiring(LEASE_8, SPOKE_2)),
    (GROUP, GROUP_ONLY),
    (GROUP, GROUP_ONLY.without((GROUP,))),
    (GROUP, retiring(GROUP_ONLY, GROUP)),
)


@pytest.mark.parametrize(("key", "documents"), HAND_LINES)
async def test_a_line_added_by_hand_never_deletes(
    key: ResourceKey, documents: Documents
) -> None:
    fake, applied = FakeVco(SPOKE_EDGES_STAGE), Store()
    await record_all(fake, U1, applied)
    store = Store(unrecorded(applied.state, key))
    before = store.state
    report = await run_on(fake, documents, store)
    assert report.refused is not None
    assert f"{key.label}: {RefusalKind.UNRECORDED}" in report.refused
    assert writes(fake) == []
    assert store.state == before


async def test_u1_applies_and_converges(tmp_path: Path) -> None:
    fake = FakeVco()
    first = await run(fake, DOCS, tmp_path)
    assert first.ok
    assert first.executed is not None
    assert first.executed.done == 22
    before = store_text(tmp_path)
    second = await run(fake, DOCS, tmp_path)
    assert second.ok
    assert second.plan == Plan(())
    assert store_text(tmp_path) == before


async def test_a_run_reads_the_release_once_for_all_its_observes(
    tmp_path: Path,
) -> None:
    fake = FakeVco()
    assert (await run(fake, DOCS, tmp_path)).ok
    assert fake.count(READ) > 2
    assert fake.count(VERSION_READ) == 1


async def test_a_failed_release_read_stops_the_run_and_sends_nothing(
    tmp_path: Path,
) -> None:
    fake = FakeVco()
    fake.fail_next(VERSION_READ)
    report = await run(fake, DOCS, tmp_path)
    assert "cannot read the VCO's release" in (report.refused or "")
    assert report.plan is None
    assert writes(fake) == []


async def test_a_refused_schedule_sends_nothing(tmp_path: Path) -> None:
    fake = FakeVco(SPOKE_EDGES_STAGE)
    u1 = observed_documents(SPOKE_EDGES_STAGE)
    docs = with_edge(u1, u1.edges[SPOKE_1.name].model_copy(update={"licence": "pro"}))
    await record_in(fake, u1, tmp_path)
    before = store_text(tmp_path)
    report = await run(fake, docs, tmp_path)
    assert not report.ok
    assert report.refused == (
        "refused: Edge ut1-spoke-1: changing an Edge's licence is not supported yet"
    )
    assert report.executed is None
    assert writes(fake) == []
    assert store_text(tmp_path) == before


async def test_a_stopped_run_writes_no_applied_commit(tmp_path: Path) -> None:
    fake = FakeVco()
    report = await run(fake, DOCS, tmp_path, limit=1)
    assert not report.ok
    before = store_text(tmp_path)
    assert "lab/ids.yaml" in before
    assert "lab/applied.yaml" not in before


async def test_a_lost_create_is_claimed_by_name() -> None:
    fake, store = FakeVco(), Store()
    _ = await run_on(fake, GROUP_ONLY, store, limit=1)
    made = store.state.ids[GROUP]
    store.forget(GROUP)
    store.set_pending(GROUP)
    report = await run_on(fake, GROUP_ONLY, store)
    assert report.ok
    assert dict(report.claims.claimed) == {GROUP: made}
    assert render_report(report).endswith(
        f"claimed AddressGroup ut1-dc-servers: the VCO holds it as {made}\n"
    )
    assert store.state.ids == {GROUP: made}
    assert writes(fake) == [INSERT_GROUP]


async def test_a_pending_create_named_like_a_recorded_object_is_not_claimed() -> None:
    fake, first, second = FakeVco(), Store(), Store()
    _ = await run_on(fake, GROUP_ONLY, first)
    made = first.state.ids[GROUP]
    assigned(second).set_id(ResourceKey("AddressGroup", "ut1-dc-servers-old"), made)
    second.set_pending(GROUP)
    report = await run_on(fake, GROUP_ONLY, second)
    assert report.claims == Claims({}, frozenset({GROUP}))


async def test_a_pending_create_with_no_object_is_dropped_and_sent() -> None:
    fake, store = FakeVco(), Store()
    assigned(store).set_pending(GROUP)
    report = await run_on(fake, GROUP_ONLY, store)
    assert report.claims.dropped == {GROUP}
    assert report.ok
    assert writes(fake) == [INSERT_GROUP]


async def test_a_create_that_sent_nothing_leaves_no_line() -> None:
    fake = FakeVco()
    fake.fail_next(INSERT_GROUP)
    store = Store()
    report = await run_on(fake, GROUP_ONLY, store)
    assert not report.ok
    assert store.id_lines() == {}


async def test_an_object_made_outside_after_a_create_sent_nothing_is_not_claimed() -> (
    None
):
    fake = FakeVco()
    fake.fail_next(INSERT_GROUP)
    store = Store()
    _ = await run_on(fake, GROUP_ONLY, store)
    await insert_group(fake, GROUP.name)
    report = await run_on(fake, GROUP_ONLY, store)
    assert report.claims == Claims({}, frozenset())
    assert report.refused is not None
    assert "not created from these files" in report.refused
    assert writes(fake) == [INSERT_GROUP, INSERT_GROUP]


async def test_render_report_names_the_stop() -> None:
    fake, store = FakeVco(), Store()
    assigned(store).set_pending(SPOKE_1)
    report = await run_on(fake, DOCS, store, limit=1)
    assert report.schedule is not None
    second = render_step(report.schedule.steps[1])
    assert render_report(report) == (
        f"{render_schedule(report.schedule)}"
        "changed\n  AddressGroup ut1-dc-servers\n    + created\n"
        f"stopped at step 2 ({second}): step limit\n"
        "dropped Edge ut1-spoke-1: pending, and no object has its name\n"
    )


def blocked_by_hub(paths: tuple[FieldPath, ...]) -> tuple[Guarded, ...]:
    return (
        Guarded(HUB, paths),
        Guarded(SPOKE, (), HUB),
        Guarded(HUB_1, (), HUB),
        Guarded(SPOKE_1, (), HUB),
        Guarded(SPOKE_2, (), HUB),
    )


def test_narrowed_holds_observed_and_drops_unobserved() -> None:
    seen = {key: SEEN[key] for key in (GROUP, HUB, HUB_1)}
    docs, found = narrowed(DOCS, seen, blocked_by_hub((GE1,)), {HUB})
    assert {key for key, _ in docs.resources()} == {GROUP, HUB, HUB_1}
    assert set(docs.files) == {GROUP, HUB, HUB_1}
    assert found[GROUP] == SEEN[GROUP]
    assert found[HUB].held == {(): CHANGED}
    assert found[HUB_1].held == {(): WAITS}
    assert found[HUB].value == SEEN[HUB].value


def test_narrowed_keeps_an_unobserved_recorded_resource() -> None:
    seen = {key: o for key, o in SEEN.items() if key != SPOKE_1}
    previous = {SPOKE_1: flatten(DOCS.edges["ut1-spoke-1"])}
    docs, found = narrowed(DOCS, seen, blocked_by_hub((GE1,)), {SPOKE_1})
    assert docs.get(SPOKE_1) is not None
    planned = planned_from(docs, previous, found, set(SEEN))
    comparison = next(c for c in planned.resources if c.key == SPOKE_1)
    assert comparison.action is Action.MISSING
    assert steps_for(comparison, docs.get(SPOKE_1), None) == ResourceSteps()


def test_a_wholly_held_resource_is_not_checked_for_unsupported_changes() -> None:
    edge = SEEN[HUB_1].value
    assert isinstance(edge, Edge)
    port = EdgeInterface(address=IPv4Interface("192.0.2.2/30"))
    edited = edge.model_copy(update={"interfaces": {**edge.interfaces, "GE3": port}})
    seen = {**SEEN, HUB_1: replace(SEEN[HUB_1], value=edited)}
    docs, found = narrowed(DOCS, seen, (Guarded(HUB_1, (("interfaces",),)),), set())
    planned = planned_from(docs, {}, found, set(SEEN))
    assert HUB_1 in {c.key for c in planned.resources}
    assert schedule(planned, docs, found).steps


async def test_a_guarded_abandoned_create_is_reported_and_not_deleted() -> None:
    fake, store = FakeVco(), Store()
    _ = await run_on(fake, DOCS, store, limit=5)
    hub = store.state.building[HUB]
    store.write_building(HUB, Building({**hub.reading, UDP_PRIORITY: "low"}))
    fake.calls.clear()
    report = await run_on(fake, GROUP_ONLY, store)
    assert report.refused is None
    assert report.guarded == (Guarded(HUB, (UDP_PRIORITY,)),)
    assert not report.ok
    assert writes(fake) == []
    assert HUB in store.state.ids


async def hub_module(fake: FakeVco, store: Store, module: str) -> int:
    found = await reader(fake.client(), DOCS, store, release=RELEASE, renaming={})()
    number = found.profiles["ut1-hub"].modules[module]["id"]
    assert isinstance(number, int)
    return number


async def test_a_hub_edited_while_building_is_guarded_and_left_alone() -> None:
    fake, store = FakeVco(), Store()
    _ = await run_on(fake, DOCS, store, limit=5)
    qos = await hub_module(fake, store, "QOS")
    fake.store.other_writer(qos, lower_default_rule)
    edited = fake.store.rows[qos]["data"]
    before = store.state
    fake.calls.clear()
    report = await run_on(fake, DOCS, store)
    assert report.refused is None
    assert report.guarded == blocked_by_hub((UDP_PRIORITY,))
    assert not report.ok
    assert report.schedule is not None
    assert report.schedule.steps == ()
    assert writes(fake) == []
    assert fake.store.rows[qos]["data"] == edited
    assert store.state == before
    assert render_report(report).endswith(
        "Profile ut1-hub: changed outside the run since its last verified step:"
        ' segments["Global Segment"].default_rules.Default-Internet-UDP.priority;'
        " not overwritten\n"
        f"Profile ut1-spoke: {WAITS}\n"
        f"Edge ut1-hub-1: {WAITS}\n"
        f"Edge ut1-spoke-1: {WAITS}\n"
        f"Edge ut1-spoke-2: {WAITS}\n"
    )


async def test_an_outside_edit_equal_to_the_step_in_flight_is_accepted() -> None:
    fake, store = FakeVco(), Store()
    _ = await run_on(fake, DOCS, store, limit=4)
    fake.fail_next(UPDATE)
    stopped = await run_on(fake, DOCS, store)
    assert stopped.executed is not None
    assert stopped.executed.stop is not None
    assert store.state.building[HUB].sending is not None
    params: Any = next(p for m, p in reversed(fake.calls) if m == UPDATE)
    sent = params["_update"]["data"]
    assert fake.store.rows[params["id"]]["data"] != sent

    def as_sent(row: dict[str, Any]) -> None:
        row["data"] = sent

    fake.store.other_writer(params["id"], as_sent)
    report = await run_on(fake, DOCS, store)
    assert report.guarded == ()
    assert report.ok
    assert store.state.building == {}


async def test_a_guarded_new_edge_gets_no_creation_call() -> None:
    fake, store = FakeVco(), Store()
    first = await run_on(fake, DOCS, store, limit=7)
    assert first.schedule is not None
    assert render_step(first.schedule.steps[7]) == (
        "turn device secrets off on Edge ut1-hub-1"
    )
    edge = store.state.building[HUB_1]
    store.write_building(HUB_1, Building({**edge.reading, ("licence",): "other"}))
    fake.calls.clear()
    report = await run_on(fake, DOCS, store)
    assert {g.key: g for g in report.guarded}[HUB_1] == Guarded(HUB_1, (("licence",),))
    assert report.refused is None
    assert fake.count(SECRETS) == 0
    assert writes(fake) == []


async def test_a_claimed_create_is_not_guarded() -> None:
    fake, store = FakeVco(), Store()
    fake.lose_next(INSERT_GROUP)
    assert not (await run_on(fake, GROUP_ONLY, store)).ok
    assert store.state.pending == {GROUP}
    report = await run_on(fake, GROUP_ONLY, store)
    assert set(report.claims.claimed) == {GROUP}
    assert report.guarded == ()
    assert report.ok
    assert store.state.building == {}


class Recorded(StrEnum):
    UNFINISHED = "an unfinished create"
    CLAIMED = "a create found again by its name"
    VALUES = "recorded values"
    LINE_ONLY = "an ID with no mark and no values"
    REPLACED = "its name on an object with another ID"


class Outcome(StrEnum):
    DELETED = "deleted"
    FORGOTTEN = "forgotten"
    REFUSED = "refused"


class Dropped(NamedTuple):
    key: ResourceKey
    delete: str


OTHER_ID: Final = 987654
UNUSED_PROFILE: Final = ResourceKey("Profile", "ut1-unused")
DROPPED: Final[Mapping[Kind, Dropped]] = {
    "AddressGroup": Dropped(GROUP_X, DELETE_GROUP),
    "ServiceGroup": Dropped(WEB_GROUP_KEY, DELETE_GROUP),
    "Profile": Dropped(UNUSED_PROFILE, DELETE_PROFILE),
    "Edge": Dropped(SPOKE_2, DELETE_EDGE),
}
EVERY_KIND: Final = with_profile(
    replace(with_group(DOCS, GROUP_X.name, None), service_groups={"web": WEB_SERVICES}),
    DOCS.profiles[HUB.name].model_copy(update={"name": UNUSED_PROFILE.name}),
)
LISTINGS: Final = {
    "not listed": lambda docs, key: docs.without((key,)),
    "retire": retiring,
    "stop_managing": leaving,
}
CELLS: Final = {
    Recorded.UNFINISHED: (Outcome.DELETED, Outcome.DELETED, Outcome.REFUSED),
    Recorded.CLAIMED: (Outcome.REFUSED, Outcome.DELETED, Outcome.FORGOTTEN),
    Recorded.VALUES: (Outcome.REFUSED, Outcome.DELETED, Outcome.FORGOTTEN),
    Recorded.LINE_ONLY: (Outcome.REFUSED, Outcome.REFUSED, Outcome.FORGOTTEN),
    Recorded.REPLACED: (Outcome.REFUSED, Outcome.REFUSED, Outcome.FORGOTTEN),
}


def state_with(state: State, key: ResourceKey, recorded: Recorded) -> State:
    if recorded is Recorded.VALUES:
        return state
    if recorded is Recorded.REPLACED:
        return replace(state, ids={**state.ids, key: OTHER_ID})
    left, marked = unrecorded(state, key), frozenset({key})
    if recorded is Recorded.CLAIMED:
        return replace(left, unfinished=marked, claimed=marked)
    return replace(left, unfinished=marked) if recorded is Recorded.UNFINISHED else left


@pytest.mark.parametrize(
    ("recorded", "listing", "expected"),
    [
        (recorded, listing, outcome)
        for recorded, outcomes in CELLS.items()
        for listing, outcome in zip(LISTINGS, outcomes, strict=True)
    ],
)
@pytest.mark.parametrize("kind", RESOURCES)
async def test_each_cell_of_the_deletion_rule(
    kind: Kind, recorded: Recorded, listing: str, expected: Outcome, tmp_path: Path
) -> None:
    fake = await applied_to_an_empty_vco(EVERY_KIND, tmp_path)
    applied = stored(tmp_path)
    key, delete = DROPPED[kind]
    made = applied.ids[key]
    store = Store(state_with(applied, key, recorded))
    before, since = store.state, len(fake.calls)
    report = await run_on(fake, LISTINGS[listing](EVERY_KIND, key), store)
    assert report.ok is (expected is not Outcome.REFUSED), render_report(report)
    assert writes(fake, since) == ([delete] if expected is Outcome.DELETED else [])
    held = {**fake.store.objects, **fake.store.configurations, **fake.store.edges}
    assert (made in held) is (expected is not Outcome.DELETED)
    assert report.forgotten == ((key,) if expected is Outcome.FORGOTTEN else ())
    if expected is Outcome.REFUSED:
        assert store.state == before
    else:
        assert store.state.contents() == before.without((key,)).contents()


async def recorded_u1() -> tuple[FakeVco, Store]:
    fake, store = FakeVco(SPOKE_EDGES_STAGE), Store()
    await record_all(fake, U1, store)
    return fake, store


async def test_an_unfinished_create_cannot_stop_being_managed() -> None:
    fake, store = await recorded_u1()
    keys = (SPOKE_1, SPOKE_2)
    store = Store(replace(unrecorded(store.state, *keys), unfinished=frozenset(keys)))
    report = await run_on(fake, leaving(U1, *keys), store)
    assert report.refused == "\n".join(
        f"{key.label}: its create has not finished; apply the files that state it, or"
        " list it under retire to delete it"
        for key in keys
    )


@pytest.mark.parametrize(
    ("listing", "sent"), [(leaving, []), (retiring, [DELETE_GROUP])]
)
async def test_a_group_made_outside_under_a_pending_name_is_deleted_only_if_retired(
    listing: Callable[..., Documents], sent: list[str], tmp_path: Path
) -> None:
    fake = FakeVco()
    with pytest.raises(StateSaveError), stopped_before(AFTER_FIRST_SAVE, DISK_FULL):
        _ = await run(fake, GROUP_ONLY, tmp_path)
    number, data = await group_row(fake, GROUP.name)
    del fake.store.objects[number]
    theirs = {"name": GROUP.name, "data": [{**data[0], "ip": "10.7.0.0"}]}
    _ = fake.store.handle(INSERT_GROUP, theirs)
    made, _ = await group_row(fake, GROUP.name)
    since = len(fake.calls)
    for _attempt in range(2):
        dropped = await run(fake, GROUP_ONLY.without((GROUP,)), tmp_path)
        assert dropped.refused == f"{GROUP.label}: {RefusalKind.CLAIMED}"
        assert stored(tmp_path).claimed == {GROUP}
    assert writes(fake, since) == []
    assert made in fake.store.objects
    assert (await run(fake, listing(GROUP_ONLY, GROUP), tmp_path)).ok
    assert writes(fake, since) == sent
    assert (made in fake.store.objects) is (not sent)
    assert stored(tmp_path).ids == {}


async def test_a_claim_saved_by_a_stopped_run_still_needs_a_retire_entry(
    tmp_path: Path,
) -> None:
    fake = FakeVco()
    fake.lose_next(INSERT_GROUP)
    assert not (await run(fake, GROUP_ONLY, tmp_path)).ok
    with pytest.raises(StateSaveError), stopped_before(2, DISK_FULL):
        _ = await run(fake, GROUP_ONLY, tmp_path)
    since = len(fake.calls)
    dropped = await run(fake, GROUP_ONLY.without((GROUP,)), tmp_path)
    assert dropped.refused == f"{GROUP.label}: {RefusalKind.CLAIMED}"
    assert writes(fake, since) == []


async def test_an_object_that_replaced_the_recorded_one_mid_run_is_not_deleted() -> (
    None
):
    fake, store = FakeVco(), Store()
    both = with_group(GROUP_ONLY, GROUP_X.name, None)
    assert (await run_on(fake, both, store)).ok
    objects, made = fake.store.objects, set(store.state.ids.values())

    def replace_the_other(_params: dict[str, Json], _answer: Json) -> None:
        (number,) = made & objects.keys()
        objects[OTHER_ID] = {**objects.pop(number), "id": OTHER_ID}

    fake.after[DELETE_GROUP] = replace_the_other
    report = await run_on(fake, retiring(both, GROUP, GROUP_X), store)
    assert report.executed is not None
    assert report.executed.stop is not None
    assert "is not the one recorded; not deleted" in report.executed.stop.reason
    assert fake.count(DELETE_GROUP) == 1
    assert OTHER_ID in objects


def give_other_contents(fake: FakeVco, number: int) -> None:
    row = fake.store.objects[number]
    row["data"] = [{**row["data"][0], "ip": "10.7.0.0"}]


def give_another_name(fake: FakeVco, number: int) -> None:
    fake.store.objects[number]["name"] = "elsewhere"


@pytest.mark.parametrize("change", [give_other_contents, give_another_name])
async def test_a_claimed_object_changed_since_still_refuses_the_whole_run(
    change: Callable[[FakeVco, int], None],
) -> None:
    fake, store = FakeVco(), Store()
    fake.lose_next(INSERT_GROUP)
    assert not (await run_on(fake, GROUP_ONLY, store)).ok
    assert not (await run_on(fake, GROUP_ONLY.without((GROUP,)), store)).ok
    change(fake, store.state.ids[GROUP])
    since = len(fake.calls)
    docs = with_group(GROUP_ONLY, GROUP_X.name, None).without((GROUP,))
    report = await run_on(fake, docs, store)
    assert report.refused == f"{GROUP.label}: {RefusalKind.CLAIMED}"
    assert writes(fake, since) == []
    assert store.state.claimed == {GROUP}
    left = await run_on(fake, leaving(docs, GROUP), store)
    assert (left.ok, left.forgotten) == (True, (GROUP,))


async def test_an_unfinished_create_that_is_gone_can_stop_being_managed() -> None:
    store = Store()
    assigned(store).set_id(GROUP, 4242)
    report = await run_on(FakeVco(), leaving(GROUP_ONLY, GROUP), store)
    assert report.ok
    assert report.forgotten == (GROUP,)
    assert store.id_lines() == {}


async def test_a_refused_run_keeps_managing_the_object(tmp_path: Path) -> None:
    fake = FakeVco(SPOKE_EDGES_STAGE)
    await record_in(fake, U1, tmp_path)
    before = contents(tmp_path)
    pro = U1.edges[SPOKE_1.name].model_copy(update={"licence": "pro"})
    report = await run(fake, leaving(with_edge(U1, pro), SPOKE_2), tmp_path)
    assert report.refused is not None
    assert contents(tmp_path) == before
    assert (report.forgotten, report.removable) == ((), ())


async def test_a_run_that_forgets_an_edge_does_not_delete_its_profile() -> None:
    fake, store = await recorded_u1()
    before = store.state
    docs = leaving(retiring(U1, SPOKE, SPOKE_1), SPOKE_2)
    report = await run_on(fake, docs, store)
    assert report.refused is not None
    assert (
        "Profile ut1-spoke is still used in the VCO by Edge ut1-spoke-2, which these"
        " files do not manage"
    ) in report.refused
    assert writes(fake) == []
    assert store.state == before


async def test_a_later_run_stops_at_the_delete_of_a_forgotten_edges_profile() -> None:
    fake, store = await recorded_u1()
    assert (await run_on(fake, leaving(U1, SPOKE_2), store)).ok
    docs = retiring(U1.without((SPOKE_2,)), SPOKE, SPOKE_1)
    report = await run_on(fake, docs, store)
    assert report.refused is None
    assert report.executed is not None
    assert report.executed.stop is not None
    assert report.executed.stop.rendered == "delete Profile ut1-spoke"
    assert writes(fake) == [DELETE_EDGE, DELETE_PROFILE]
    assert SPOKE in store.state.previous
    assert SPOKE_1 not in store.state.ids


async def test_a_refused_run_records_a_shown_rename_in_a_listed_referrer() -> None:
    fake, store = FakeVco(), Store()
    assert (await run_on(fake, EVERY_KIND, store)).ok
    state = store.state
    store = Store(
        replace(
            unrecorded(state, UNUSED_PROFILE), unfinished=frozenset({UNUSED_PROFILE})
        )
    )
    elsewhere = ResourceKey("AddressGroup", "elsewhere")
    await rename_group(fake, elsewhere.name)
    docs = leaving(
        with_group(EVERY_KIND, elsewhere.name, GROUP.name),
        SPOKE,
        SPOKE_1,
        SPOKE_2,
        UNUSED_PROFILE,
    )
    report = await run_on(fake, docs, store)
    assert report.refused is not None
    assert "Profile ut1-unused: its create has not finished" in report.refused
    after = store.state
    assert (GROUP in after.ids, elsewhere in after.ids) == (False, True)
    assert after.previous[SPOKE] == renamed_flat(
        state.previous[SPOKE], "Profile", {GROUP: elsewhere}
    )
    assert after.previous[SPOKE] != state.previous[SPOKE]


async def test_a_run_that_only_forgets_records_the_commit_and_then_nothing_changes(
    tmp_path: Path,
) -> None:
    fake, docs = FakeVco(SPOKE_EDGES_STAGE), leaving(U1, SPOKE_2)
    await record_in(fake, U1, tmp_path)
    assert stored(tmp_path).applied is None
    first = await run(fake, docs, tmp_path)
    assert first.forgotten == (SPOKE_2,)
    assert stored(tmp_path).applied == "test"
    after = contents(tmp_path)
    second = await run(fake, docs, tmp_path)
    assert second.ok
    assert second.forgotten == ()
    assert contents(tmp_path) == after
    assert writes(fake) == []


async def test_a_used_entry_is_reported_as_removable() -> None:
    fake, store = await recorded_u1()
    never = ResourceKey("Profile", "never-there")
    docs = leaving(retiring(U1, SPOKE_1), SPOKE_2, never)
    stopped = await run_on(fake, docs, store, limit=0)
    assert stopped.removable == (("stop_managing", never), ("stop_managing", SPOKE_2))
    report = await run_on(fake, docs, store)
    assert report.ok
    text = render_report(report)
    assert [line for line in text.splitlines() if "removed" in line] == [
        f"{name} in target.yaml names {key.label}, which is not managed; the entry can"
        " be removed"
        for name, key in (
            ("retire", SPOKE_1),
            ("stop_managing", never),
            ("stop_managing", SPOKE_2),
        )
    ]


async def test_a_forgotten_object_stated_again_is_refused() -> None:
    fake, store = await recorded_u1()
    assert (await run_on(fake, leaving(U1, SPOKE_2), store)).ok
    report = await run_on(fake, U1, store)
    assert report.refused == f"refused: {SPOKE_2.label}: {RefusalKind.NOT_OURS}"
    assert writes(fake) == []


@pytest.mark.parametrize("replaced", [False, True])
@pytest.mark.parametrize("limit", [None, 0])
async def test_a_rule_can_drop_a_group_renamed_outside_that_stops_being_managed(
    limit: int | None, *, replaced: bool
) -> None:
    fake, store = FakeVco(), Store()
    assert (await run_on(fake, DOCS, store)).ok
    await rename_group(fake, "elsewhere")
    if replaced:
        await insert_group(fake, GROUP.name)
    docs = leaving(with_spoke_rules(firewall=()), GROUP)
    first = await run_on(fake, docs, store, limit=limit)
    assert first.forgotten == (GROUP,)
    assert first.ok is (limit is None)
    since = len(fake.calls)
    assert (await run_on(fake, docs, store)).ok
    assert writes(fake, since) == ([] if limit is None else [UPDATE])
    assert (await group_row(fake, "elsewhere"))[0] not in store.state.ids.values()


async def test_an_edge_can_leave_a_profile_that_stops_being_managed() -> None:
    fake, store = FakeVco(), Store()
    assert (await run_on(fake, EVERY_KIND, store)).ok
    ui_rename_profile(fake.store, store.state.ids[HUB], "hub-elsewhere")
    hub = EVERY_KIND.edges[HUB_1.name].model_copy(
        update={"profile": UNUSED_PROFILE.name}
    )
    report = await run_on(fake, leaving(with_edge(EVERY_KIND, hub), HUB), store)
    assert report.ok, render_report(report)
    assert report.forgotten == (HUB,)


NO_LICENCE: Final = replace(
    DOCS, target=DOCS.target.model_copy(update={"licence": None})
)


async def test_edges_are_built_without_a_licence_and_a_later_default_leaves_them(
    tmp_path: Path,
) -> None:
    fake = FakeVco()
    fake.store.object_store.licenses = []
    assert (await run(fake, NO_LICENCE, tmp_path)).ok
    assert [edge["edgeLicenseId"] for edge in fake.store.edges.values()] == [None] * 3
    assert await converged(fake, NO_LICENCE, tmp_path)
    assert await converged(fake, DOCS, tmp_path)


async def test_naming_a_licence_for_an_edge_that_has_none_is_refused(
    tmp_path: Path,
) -> None:
    fake = FakeVco()
    assert (await run(fake, NO_LICENCE, tmp_path)).ok
    named = NO_LICENCE.edges[SPOKE_1.name].model_copy(update={"licence": "lab-licence"})
    sent = len(writes(fake))
    report = await run(fake, with_edge(NO_LICENCE, named), tmp_path)
    assert (
        "Edge ut1-spoke-1: changing an Edge's licence is not supported yet"
        in render_report(report)
    )
    assert len(writes(fake)) == sent


async def test_a_licence_that_cannot_be_read_does_not_stop_a_run(
    tmp_path: Path,
) -> None:
    fake = FakeVco()
    named = DOCS.edges[SPOKE_1.name].model_copy(update={"licence": "lab-licence"})
    docs = with_edge(DOCS, named)
    assert (await run(fake, docs, tmp_path)).ok
    for edge in fake.store.edges.values():
        edge["licenses"] = [{"name": "lab-licence"}, {"name": "second"}]
    report = await run(fake, docs, tmp_path)
    assert report.refused is None
    assert "the files state one" in render_report(report)


async def test_an_edge_whose_licence_cannot_be_read_takes_its_other_changes(
    tmp_path: Path,
) -> None:
    fake = FakeVco()
    assert (await run(fake, DOCS, tmp_path)).ok
    for edge in fake.store.edges.values():
        edge["licenses"] = [{"name": "first"}, {"name": "second"}]
    since = len(fake.calls)
    files = copy_hub_and_spokes(tmp_path)
    edit(files, SPOKE_2_FILE, "10.2.10.1/24", "10.2.11.1/24")
    report = await run(fake, load(files), tmp_path)
    assert report.refused is None
    assert writes(fake, since) == [UPDATE]
