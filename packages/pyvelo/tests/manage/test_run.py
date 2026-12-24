from dataclasses import replace
from ipaddress import IPv4Interface
from pathlib import Path
from typing import Any, Final

import pytest
from execute_helpers import (
    lower_default_rule,
    observed_documents,
    record_all,
    store_text,
    writes,
)
from fake_vco import SECRETS, UPDATE, FakeVco
from lab_stages import SPOKE_EDGES_STAGE
from lab_vco import RELEASE, VERSION_READ
from pyvelo.client.enums.enterprise import ObjectGroupType
from pyvelo.client.schemas.enterprise import InsertObjectGroup
from pyvelo.manage.compare import Action
from pyvelo.manage.flatten import FieldPath, flatten
from pyvelo.manage.guard import Guarded
from pyvelo.manage.load import Documents
from pyvelo.manage.model import Edge, ResourceKey
from pyvelo.manage.model.common import GLOBAL_SEGMENT
from pyvelo.manage.model.edge_overrides import EdgeInterface
from pyvelo.manage.pending import Claims
from pyvelo.manage.plan import Plan
from pyvelo.manage.run import apply
from pyvelo.manage.run_context import narrowed, reader
from pyvelo.manage.run_report import RunReport, render_report
from pyvelo.manage.schedule import schedule
from pyvelo.manage.schedule_io import render_schedule
from pyvelo.manage.state import Building, State
from pyvelo.manage.state_folder import FolderStore
from pyvelo.manage.steps import ResourceSteps, render_step, steps_for
from schedule_documents import DOCS, GROUP_ONLY, SEEN, with_edge
from schedule_helpers import (
    GROUP,
    HUB,
    HUB_1,
    SPOKE,
    SPOKE_1,
    SPOKE_2,
    planned_from,
)

INSERT_GROUP: Final = "enterprise/insertObjectGroup"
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


async def run(
    fake: FakeVco,
    docs: Documents,
    store: FolderStore,
    limit: int | None = None,
    commit: str = "c1",
) -> RunReport:
    return await apply(
        docs, fake.client(), store, commit=commit, limit=limit, version=lambda: "v"
    )


async def test_an_address_group_applies_and_converges(tmp_path: Path) -> None:
    fake = FakeVco()
    first = await run(fake, GROUP_ONLY, FolderStore(tmp_path, "lab"))
    assert first.ok
    assert writes(fake) == ["enterprise/insertObjectGroup"]
    stored = store_text(tmp_path)
    assert set(stored) == {
        "lab/ids.yaml",
        "lab/resources/objects/address-groups/ut1-dc-servers.yaml",
        "lab/applied.yaml",
    }
    assert stored["lab/applied.yaml"] == 'commit: "c1"\n'
    second = await run(fake, GROUP_ONLY, FolderStore(tmp_path, "lab"), commit="c2")
    assert second.ok
    assert second.plan == Plan(())
    assert writes(fake) == ["enterprise/insertObjectGroup"]
    assert store_text(tmp_path) == stored


async def test_a_run_on_the_same_store_that_changes_nothing_keeps_the_commit(
    tmp_path: Path,
) -> None:
    fake = FakeVco()
    store = FolderStore(tmp_path, "lab")
    assert (await run(fake, GROUP_ONLY, store)).ok
    assert (await run(fake, GROUP_ONLY, store, commit="c2")).ok
    assert store_text(tmp_path)["lab/applied.yaml"] == 'commit: "c1"\n'


async def test_u1_applies_and_converges(tmp_path: Path) -> None:
    fake = FakeVco()
    first = await run(fake, DOCS, FolderStore(tmp_path, "lab"))
    assert first.ok
    assert first.executed is not None
    assert first.executed.done == 22
    stored = store_text(tmp_path)
    second = await run(fake, DOCS, FolderStore(tmp_path, "lab"))
    assert second.ok
    assert second.plan == Plan(())
    assert store_text(tmp_path) == stored


async def test_a_run_reads_the_state_files_twice_not_at_each_reread(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    loads: list[State] = []
    real = FolderStore.load

    def counted(self: FolderStore) -> State:
        loads.append(real(self))
        return loads[-1]

    monkeypatch.setattr(FolderStore, "load", counted)
    assert (await run(FakeVco(), DOCS, FolderStore(tmp_path, "lab"))).ok
    assert len(loads) == 2


async def test_a_run_reads_the_release_once_for_all_its_observes(
    tmp_path: Path,
) -> None:
    fake = FakeVco()
    assert (await run(fake, DOCS, FolderStore(tmp_path, "lab"))).ok
    assert fake.count("enterprise/getEnterprise") > 2
    assert fake.count(VERSION_READ) == 1


async def test_a_failed_release_read_stops_the_run_and_sends_nothing(
    tmp_path: Path,
) -> None:
    fake = FakeVco()
    fake.fail_next(VERSION_READ)
    report = await run(fake, DOCS, FolderStore(tmp_path, "lab"))
    assert "cannot read the VCO's release" in (report.refused or "")
    assert report.plan is None
    assert writes(fake) == []


async def test_a_refused_schedule_sends_nothing(tmp_path: Path) -> None:
    fake = FakeVco(SPOKE_EDGES_STAGE)
    u1 = observed_documents(SPOKE_EDGES_STAGE)
    docs = with_edge(u1, u1.edges[SPOKE_1.name].model_copy(update={"licence": "pro"}))
    store = FolderStore(tmp_path, "lab")
    await record_all(fake, u1, store)
    stored = store_text(tmp_path)
    report = await run(fake, docs, store)
    assert not report.ok
    assert report.refused == (
        "refused: Edge ut1-spoke-1: changing an Edge's licence is not supported yet"
    )
    assert report.executed is None
    assert writes(fake) == []
    assert store_text(tmp_path) == stored


async def test_a_malformed_state_file_refuses_the_run_and_sends_nothing(
    tmp_path: Path,
) -> None:
    fake = FakeVco(SPOKE_EDGES_STAGE)
    (tmp_path / "lab").mkdir()
    (tmp_path / "lab" / "ids.yaml").write_text("Widget x: 5\n")
    report = await run(fake, DOCS, FolderStore(tmp_path, "lab"))
    assert "ids.yaml:1: unknown kind 'Widget'" in (report.refused or "")
    assert report.executed is None
    assert writes(fake) == []


async def test_a_stopped_run_writes_no_applied_commit(tmp_path: Path) -> None:
    fake = FakeVco()
    report = await run(fake, DOCS, FolderStore(tmp_path, "lab"), limit=1)
    assert not report.ok
    stored = store_text(tmp_path)
    assert "lab/ids.yaml" in stored
    assert "lab/applied.yaml" not in stored


async def test_a_lost_create_is_claimed_by_name(tmp_path: Path) -> None:
    fake = FakeVco()
    store = FolderStore(tmp_path, "lab")
    _ = await run(fake, GROUP_ONLY, store, limit=1)
    made = store.load().ids[GROUP]
    store.drop_resource(GROUP)
    store.set_pending(GROUP)
    report = await run(fake, GROUP_ONLY, FolderStore(tmp_path, "lab"))
    assert report.ok
    assert dict(report.claims.claimed) == {GROUP: made}
    assert render_report(report).endswith(
        f"claimed AddressGroup ut1-dc-servers: the VCO holds it as {made}\n"
    )
    assert FolderStore(tmp_path, "lab").load().ids == {GROUP: made}
    assert writes(fake) == ["enterprise/insertObjectGroup"]


async def test_a_pending_create_named_like_a_recorded_object_is_not_claimed(
    tmp_path: Path,
) -> None:
    fake = FakeVco()
    _ = await run(fake, GROUP_ONLY, FolderStore(tmp_path / "first", "lab"))
    made = FolderStore(tmp_path / "first", "lab").load().ids[GROUP]
    store = FolderStore(tmp_path / "second", "lab")
    store.set_id(ResourceKey("AddressGroup", "ut1-dc-servers-old"), made)
    store.set_pending(GROUP)
    report = await run(fake, GROUP_ONLY, store)
    assert report.claims == Claims({}, frozenset({GROUP}))


async def test_a_pending_create_with_no_object_is_dropped_and_sent(
    tmp_path: Path,
) -> None:
    fake = FakeVco()
    store = FolderStore(tmp_path, "lab")
    store.set_pending(GROUP)
    report = await run(fake, GROUP_ONLY, store)
    assert report.claims.dropped == {GROUP}
    assert report.ok
    assert writes(fake) == ["enterprise/insertObjectGroup"]


async def test_a_create_that_sent_nothing_leaves_no_line(tmp_path: Path) -> None:
    fake = FakeVco()
    fake.fail_next(INSERT_GROUP)
    store = FolderStore(tmp_path, "lab")
    report = await run(fake, GROUP_ONLY, store)
    assert not report.ok
    assert store.id_lines() == {}


async def test_an_object_made_outside_after_a_create_sent_nothing_is_not_claimed(
    tmp_path: Path,
) -> None:
    fake = FakeVco()
    fake.fail_next(INSERT_GROUP)
    store = FolderStore(tmp_path, "lab")
    _ = await run(fake, GROUP_ONLY, store)
    _ = await fake.client().enterprise.insert_object_group.send(
        InsertObjectGroup(
            name=GROUP.name,
            type_=ObjectGroupType.ADDRESS_GROUP,
            data=[],
            enterprise_id=1,
        )
    )
    report = await run(fake, GROUP_ONLY, store)
    assert report.claims == Claims({}, frozenset())
    assert report.refused is not None
    assert "not created from these files" in report.refused
    assert writes(fake) == [INSERT_GROUP, INSERT_GROUP]


async def test_render_report_names_the_stop(tmp_path: Path) -> None:
    fake = FakeVco()
    store = FolderStore(tmp_path, "lab")
    store.set_pending(SPOKE_1)
    report = await run(fake, DOCS, store, limit=1)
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


async def test_a_guarded_abandoned_create_is_reported_and_not_deleted(
    tmp_path: Path,
) -> None:
    fake = FakeVco()
    store = FolderStore(tmp_path, "lab")
    _ = await run(fake, DOCS, store, limit=5)
    hub = store.load().building[HUB]
    store.write_building(HUB, Building({**hub.reading, UDP_PRIORITY: "low"}))
    fake.calls.clear()
    report = await run(fake, GROUP_ONLY, store)
    assert report.refused is None
    assert report.guarded == (Guarded(HUB, (UDP_PRIORITY,)),)
    assert not report.ok
    assert writes(fake) == []
    assert HUB in store.load().ids


async def hub_module(fake: FakeVco, store: FolderStore, module: str) -> int:
    found = await reader(fake.client(), DOCS, store, release=RELEASE, renaming={})()
    number = found.profiles["ut1-hub"].modules[module]["id"]
    assert isinstance(number, int)
    return number


async def test_a_hub_edited_while_building_is_guarded_and_left_alone(
    tmp_path: Path,
) -> None:
    fake = FakeVco()
    store = FolderStore(tmp_path, "lab")
    _ = await run(fake, DOCS, store, limit=5)
    qos = await hub_module(fake, store, "QOS")
    fake.store.other_writer(qos, lower_default_rule)
    edited = fake.store.rows[qos]["data"]
    stored = store_text(tmp_path)
    fake.calls.clear()
    report = await run(fake, DOCS, store)
    assert report.refused is None
    assert report.guarded == blocked_by_hub((UDP_PRIORITY,))
    assert not report.ok
    assert report.schedule is not None
    assert report.schedule.steps == ()
    assert writes(fake) == []
    assert fake.store.rows[qos]["data"] == edited
    assert store_text(tmp_path) == stored
    assert render_report(report).endswith(
        "Profile ut1-hub: changed outside the run since its last verified step:"
        ' segments["Global Segment"].default_rules.Default-Internet-UDP.priority;'
        " not overwritten\n"
        f"Profile ut1-spoke: {WAITS}\n"
        f"Edge ut1-hub-1: {WAITS}\n"
        f"Edge ut1-spoke-1: {WAITS}\n"
        f"Edge ut1-spoke-2: {WAITS}\n"
    )


async def test_an_outside_edit_equal_to_the_step_in_flight_is_accepted(
    tmp_path: Path,
) -> None:
    fake = FakeVco()
    store = FolderStore(tmp_path, "lab")
    _ = await run(fake, DOCS, store, limit=4)
    fake.fail_next(UPDATE)
    stopped = await run(fake, DOCS, store)
    assert stopped.executed is not None
    assert stopped.executed.stop is not None
    assert store.load().building[HUB].sending is not None
    params: Any = next(p for m, p in reversed(fake.calls) if m == UPDATE)
    sent = params["_update"]["data"]
    assert fake.store.rows[params["id"]]["data"] != sent

    def as_sent(row: dict[str, Any]) -> None:
        row["data"] = sent

    fake.store.other_writer(params["id"], as_sent)
    report = await run(fake, DOCS, store)
    assert report.guarded == ()
    assert report.ok
    assert store.load().building == {}


async def test_a_guarded_new_edge_gets_no_creation_call(tmp_path: Path) -> None:
    fake = FakeVco()
    store = FolderStore(tmp_path, "lab")
    first = await run(fake, DOCS, store, limit=7)
    assert first.schedule is not None
    assert render_step(first.schedule.steps[7]) == (
        "turn device secrets off on Edge ut1-hub-1"
    )
    edge = store.load().building[HUB_1]
    store.write_building(HUB_1, Building({**edge.reading, ("licence",): "other"}))
    fake.calls.clear()
    report = await run(fake, DOCS, store)
    assert {g.key: g for g in report.guarded}[HUB_1] == Guarded(HUB_1, (("licence",),))
    assert report.refused is None
    assert fake.count(SECRETS) == 0
    assert writes(fake) == []


async def test_a_claimed_create_is_not_guarded(tmp_path: Path) -> None:
    fake = FakeVco()
    store = FolderStore(tmp_path, "lab")
    fake.lose_next("enterprise/insertObjectGroup")
    assert not (await run(fake, GROUP_ONLY, store)).ok
    assert store.load().pending == {GROUP}
    report = await run(fake, GROUP_ONLY, store)
    assert set(report.claims.claimed) == {GROUP}
    assert report.guarded == ()
    assert report.ok
    assert store.load().building == {}
