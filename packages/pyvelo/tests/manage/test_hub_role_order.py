import copy
from collections.abc import AsyncIterator, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Final, NamedTuple, Protocol

import pytest
from execute_helpers import (
    configuration_named,
    edge_named,
    fail_read_after,
    record_in,
    run,
    writes,
)
from fake_vco import (
    DELETE_EDGE,
    DISABLE_BACKHAUL,
    ENABLE_BACKHAUL,
    ENABLE_HUB,
    UPDATE,
    FakeVco,
    held,
)
from lab_stages import SPOKE_EDGES_STAGE
from pyvelo.manage.draft import ApplyStoppedError, edit
from pyvelo.manage.load import Documents
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.model.common import GLOBAL_SEGMENT
from pyvelo.manage.model.profile import Vpn
from pyvelo.manage.operations.roles import EnableBackhaul
from pyvelo.manage.read import render_observations
from schedule_documents import DOCS, with_profile
from schedule_helpers import SPOKE, observed

HUB: Final = "ut1-hub-1"
OTHER: Final = "ut1-spoke-2"
HUB_ONLY: Final = Vpn(hubs=(HUB,))
BACKHAUL: Final = Vpn(hubs=(HUB,), backhaul=(HUB,))
OFF: Final = None
READ_AFTER: Final = "the step was sent, but the re-read after it failed"
CALLS: Final = {
    "enable hub": ENABLE_HUB,
    "enable backhaul": ENABLE_BACKHAUL,
    "disable backhaul": DISABLE_BACKHAUL,
    "write Profile": UPDATE,
}


def both(*backhaul: str) -> Vpn:
    return Vpn(hubs=(HUB, OTHER), backhaul=backhaul)


class Case(NamedTuple):
    before: Vpn | None
    after: Vpn | None
    calls: tuple[str, ...]


CASES: Final = {
    "add backhaul: enable, then write": Case(
        HUB_ONLY, BACKHAUL, (ENABLE_BACKHAUL, UPDATE)
    ),
    "remove backhaul: write, then disable": Case(
        BACKHAUL, HUB_ONLY, (UPDATE, DISABLE_BACKHAUL)
    ),
    "add and remove: enable, write, disable": Case(
        both(HUB), both(OTHER), (ENABLE_BACKHAUL, UPDATE, DISABLE_BACKHAUL)
    ),
    "add a hub and remove: enables, write, disable": Case(
        BACKHAUL,
        both(OTHER),
        (ENABLE_HUB, ENABLE_BACKHAUL, UPDATE, DISABLE_BACKHAUL),
    ),
    "drop a hub: write alone": Case(both(HUB, OTHER), BACKHAUL, (UPDATE,)),
    "drop a hub and remove: write, then disable the one kept": Case(
        both(HUB, OTHER), HUB_ONLY, (UPDATE, DISABLE_BACKHAUL)
    ),
    "drop every hub: write alone": Case(BACKHAUL, Vpn(), (UPDATE,)),
    "vpn off: write, then disable": Case(BACKHAUL, OFF, (UPDATE, DISABLE_BACKHAUL)),
    "vpn off, two hubs: write, then disables": Case(
        both(HUB, OTHER), OFF, (UPDATE, DISABLE_BACKHAUL, DISABLE_BACKHAUL)
    ),
    "vpn off, no backhaul: write alone": Case(HUB_ONLY, OFF, (UPDATE,)),
    "vpn on with backhaul: enable, then write": Case(
        OFF, BACKHAUL, (ENABLE_BACKHAUL, UPDATE)
    ),
    "vpn on without backhaul: write alone": Case(OFF, HUB_ONLY, (UPDATE,)),
    "swap hubs: enables, then write": Case(
        BACKHAUL,
        Vpn(hubs=(OTHER,), backhaul=(OTHER,)),
        (ENABLE_HUB, ENABLE_BACKHAUL, UPDATE),
    ),
}


class Way(Protocol):
    async def apply(self, vpn: Vpn | None) -> str | None: ...


def documents(vpn: Vpn | None) -> Documents:
    profile = DOCS.profiles[SPOKE.name]
    segment = profile.segments[GLOBAL_SEGMENT].model_copy(update={"vpn": vpn})
    changed = {"segments": {**profile.segments, GLOBAL_SEGMENT: segment}}
    return with_profile(DOCS, profile.model_copy(update=changed))


@dataclass(frozen=True)
class Files:
    fake: FakeVco
    root: Path

    async def apply(self, vpn: Vpn | None) -> str | None:
        report = await run(self.fake, documents(vpn), self.root)
        assert report.executed is not None, report.refused
        assert report.schedule is not None
        assert report.ok == (report.executed.stop is None)
        return None if report.executed.stop is None else report.executed.stop.reason


@dataclass(frozen=True)
class Draft:
    fake: FakeVco

    async def apply(self, vpn: Vpn | None) -> str | None:
        async with edit(self.fake.client()) as draft:
            handle = (await draft.profile(SPOKE.name)).vpn
            if vpn is None:
                handle.turn_off()
            else:
                handle.hubs = vpn.hubs
                handle.backhaul = vpn.backhaul
                handle.conditional_backhaul = False
            plan = await draft.plan()
            assert plan.refused == ()
            since = len(self.fake.calls)
            try:
                _ = await draft.apply()
            except ApplyStoppedError as stopped:
                return str(stopped)
            assert planned(plan.calls) == writes(self.fake, since)
            return None


def planned(calls: Sequence[str]) -> list[str]:
    return [
        next(method for start, method in CALLS.items() if call.startswith(start))
        for call in calls
    ]


@pytest.fixture(params=["files", "draft"])
async def way(
    request: pytest.FixtureRequest, tmp_path: Path
) -> AsyncIterator[tuple[FakeVco, Way]]:
    fake = FakeVco(SPOKE_EDGES_STAGE)
    if request.param == "files":
        await record_in(fake, DOCS, tmp_path)
        yield fake, Files(fake, tmp_path)
    else:
        yield fake, Draft(fake)


def spoke_vpn(fake: FakeVco) -> dict[str, Any]:
    settings = held(fake, configuration_named(fake, SPOKE.name))
    vpn: dict[str, Any] = settings["data"]["segments"][0]["vpn"]
    return vpn


def backhaul_roles(fake: FakeVco) -> set[str]:
    profile = configuration_named(fake, SPOKE.name)
    return {
        fake.store.edges[row["edgeId"]]["name"]
        for row in fake.store.objects.values()
        if row["type"] == "edgeHub"
        and f"_{profile}_" in row["name"]
        and row["data"]["roles"]["backHaulEdge"]
    }


def set_role(fake: FakeVco, *, on: bool) -> None:
    (row,) = (r for r in fake.store.objects.values() if r["type"] == "edgeHub")
    row["data"]["roles"]["backHaulEdge"] = on


async def at(fake: FakeVco, way: Way, vpn: Vpn | None) -> None:
    assert await way.apply(vpn) is None
    assert await way.apply(vpn) is None
    assert backhaul_roles(fake) == set(() if vpn is None else vpn.backhaul)


@pytest.mark.parametrize("case", CASES.values(), ids=CASES.keys())
async def test_hub_roles_are_enabled_before_the_write_and_disabled_after_it(
    way: tuple[FakeVco, Way], case: Case
) -> None:
    fake, by = way
    await at(fake, by, case.before)
    since = len(fake.calls)
    await at(fake, by, case.after)
    assert writes(fake, since) == [*case.calls]


STOPS: Final = [
    pytest.param(case, sent, id=f"{name}; stopped after call {sent}")
    for name, case in CASES.items()
    for sent in range(1, len(case.calls) + 1)
]


@pytest.mark.parametrize(("case", "sent"), STOPS)
async def test_a_run_after_a_stop_sends_only_the_calls_that_were_left(
    way: tuple[FakeVco, Way], case: Case, sent: int
) -> None:
    fake, by = way
    await at(fake, by, case.before)
    since, last = len(fake.calls), case.calls[sent - 1]
    fail_read_after(fake, last, case.calls[:sent].count(last))
    stopped = await by.apply(case.after)
    assert stopped is not None
    assert READ_AFTER in stopped
    assert writes(fake, since) == [*case.calls[:sent]]
    await at(fake, by, case.after)
    assert writes(fake, since) == [*case.calls]


async def test_a_write_that_did_not_clear_the_list_keeps_the_role(
    way: tuple[FakeVco, Way],
) -> None:
    fake, by = way
    await at(fake, by, BACKHAUL)
    since = len(fake.calls)
    fake.leave_unchanged(UPDATE)
    stopped = await by.apply(HUB_ONLY)
    assert stopped is not None
    assert "reads differently after the write" in stopped
    assert writes(fake, since) == [UPDATE]


@pytest.mark.parametrize(
    ("vpn", "role", "call"),
    [
        (OFF, True, DISABLE_BACKHAUL),
        (HUB_ONLY, True, DISABLE_BACKHAUL),
        (BACKHAUL, False, ENABLE_BACKHAUL),
    ],
    ids=["vpn off, role left", "not listed, role left", "listed, role gone"],
)
async def test_a_role_that_differs_from_the_list_is_a_call_to_make(
    way: tuple[FakeVco, Way], vpn: Vpn | None, *, role: bool, call: str
) -> None:
    fake, by = way
    await at(fake, by, vpn)
    set_role(fake, on=role)
    since = len(fake.calls)
    await at(fake, by, vpn)
    assert writes(fake, since) == [call]


async def test_a_draft_shows_a_role_to_change_when_nothing_was_edited(
    fake: FakeVco,
) -> None:
    await at(fake, Draft(fake), HUB_ONLY)
    set_role(fake, on=True)
    async with edit(fake.client()) as draft:
        _ = await draft.profile(SPOKE.name)
        plan = await draft.plan()
        assert plan.changes == ()
        call = f"disable backhaul {HUB} on Profile {SPOKE.name} ({GLOBAL_SEGMENT})"
        assert plan.calls == (call,)
        assert str(plan) == f"writes\n  {call}"
        applied = await draft.apply()
        assert str(applied) == f"applied\nwrites\n  {call}"
        assert str(await draft.plan()) == "no changes"


async def test_a_draft_leaves_the_roles_of_a_profile_it_did_not_open(
    fake: FakeVco,
) -> None:
    await at(fake, Draft(fake), HUB_ONLY)
    set_role(fake, on=True)
    since = len(fake.calls)
    async with edit(fake.client()) as draft:
        edge = await draft.edge("ut1-spoke-1")
        edge.bgp.local_as = 65001
        plan = await draft.plan()
        assert plan.refused == ()
        _ = await draft.apply()
    assert writes(fake, since) == [UPDATE]
    assert backhaul_roles(fake) == {HUB}


@pytest.mark.parametrize("role", [True, False])
async def test_a_hub_the_files_and_the_vco_list_differently_keeps_its_role(
    tmp_path: Path, *, role: bool
) -> None:
    fake = FakeVco(SPOKE_EDGES_STAGE)
    await record_in(fake, DOCS, tmp_path)
    await at(fake, Files(fake, tmp_path), BACKHAUL)
    spoke_vpn(fake)["backHaulEdges"] = []
    set_role(fake, on=role)
    since = len(fake.calls)
    report = await run(fake, documents(BACKHAUL), tmp_path)
    assert not report.ok
    assert writes(fake, since) == []


async def test_a_hub_someone_else_listed_without_backhaul_keeps_its_role(
    tmp_path: Path,
) -> None:
    fake = FakeVco(SPOKE_EDGES_STAGE)
    await record_in(fake, DOCS, tmp_path)
    files = Files(fake, tmp_path)
    await at(fake, files, HUB_ONLY)
    await at(fake, Draft(fake), both())
    for row in fake.store.objects.values():
        if (
            row["type"] == "edgeHub"
            and fake.store.edges[row["edgeId"]]["name"] == OTHER
        ):
            row["data"]["roles"]["backHaulEdge"] = True
    since = len(fake.calls)
    assert not (await run(fake, documents(HUB_ONLY), tmp_path)).ok
    assert writes(fake, since) == []
    assert backhaul_roles(fake) == {OTHER}


async def test_no_role_is_given_to_a_hub_someone_else_took_off_the_list(
    tmp_path: Path,
) -> None:
    fake = FakeVco(SPOKE_EDGES_STAGE)
    await record_in(fake, DOCS, tmp_path)
    await at(fake, Files(fake, tmp_path), HUB_ONLY)
    await at(fake, Draft(fake), Vpn())
    since = len(fake.calls)
    assert not (await run(fake, documents(BACKHAUL), tmp_path)).ok
    assert writes(fake, since) == []


async def test_a_hub_someone_else_listed_does_not_stop_the_rest_of_the_run(
    tmp_path: Path,
) -> None:
    fake = FakeVco(SPOKE_EDGES_STAGE)
    edges = {name: edge for name, edge in DOCS.edges.items() if name != OTHER}
    docs = copy.replace(documents(HUB_ONLY), edges=edges)
    await at(fake, Draft(fake), HUB_ONLY)
    await record_in(fake, docs, tmp_path)
    assert (await run(fake, docs, tmp_path)).ok
    await at(fake, Draft(fake), both(OTHER))
    for row in fake.store.objects.values():
        if row["type"] == "edgeHub":
            row["data"]["roles"]["backHaulEdge"] = False
    since = len(fake.calls)
    report = await run(fake, docs, tmp_path)
    assert report.refused is None
    assert writes(fake, since) == []


async def test_a_role_given_to_a_hub_that_was_never_listed_is_taken_away(
    way: tuple[FakeVco, Way],
) -> None:
    fake, by = way
    await at(fake, by, HUB_ONLY)
    since = len(fake.calls)
    fail_read_after(fake, ENABLE_BACKHAUL, 1)
    assert await by.apply(both(OTHER)) is not None
    await at(fake, by, HUB_ONLY)
    assert writes(fake, since) == [ENABLE_HUB, ENABLE_BACKHAUL, DISABLE_BACKHAUL]


async def test_a_role_left_on_an_unlisted_hub_goes_with_the_next_settings_write(
    way: tuple[FakeVco, Way],
) -> None:
    fake, by = way
    await at(fake, by, HUB_ONLY)
    since = len(fake.calls)
    fail_read_after(fake, ENABLE_BACKHAUL, 1)
    assert await by.apply(both(OTHER)) is not None
    await at(fake, by, BACKHAUL)
    assert writes(fake, since) == [
        ENABLE_HUB,
        ENABLE_BACKHAUL,
        ENABLE_BACKHAUL,
        UPDATE,
    ]


async def test_a_role_left_from_a_vpn_that_was_off_does_not_stop_the_vpn_coming_on(
    way: tuple[FakeVco, Way],
) -> None:
    fake, by = way
    await at(fake, by, OFF)
    set_role(fake, on=True)
    await at(fake, by, Vpn(hubs=(OTHER,)))
    assert spoke_vpn(fake)["enabled"] is True


async def test_a_vpn_that_stops_being_readable_before_its_write_stops_the_run(
    tmp_path: Path,
) -> None:
    fake = FakeVco(SPOKE_EDGES_STAGE)
    await record_in(fake, DOCS, tmp_path)
    await at(fake, Files(fake, tmp_path), BACKHAUL)
    method = "enterprise/getEnterpriseServices"
    reads = fake.count(method)

    def give_the_bridge_role() -> None:
        if fake.count(method) == reads + 1:
            fake.edit_before_next(method, give_the_bridge_role)
            return
        for row in fake.store.objects.values():
            if row["type"] == "edgeHub":
                row["data"]["roles"]["edgeToEdgeBridge"] = True

    fake.edit_before_next(method, give_the_bridge_role)
    since = len(fake.calls)
    report = await run(fake, documents(both(HUB)), tmp_path)
    assert not report.ok
    assert UPDATE not in writes(fake, since)
    assert len(spoke_vpn(fake)["edgeToEdgeHub"]["vpnHubs"]) == 1


async def test_a_role_is_taken_away_before_its_hub_is_deleted(tmp_path: Path) -> None:
    fake = FakeVco(SPOKE_EDGES_STAGE)
    await record_in(fake, DOCS, tmp_path)
    await at(fake, Files(fake, tmp_path), BACKHAUL)
    docs = documents(OFF)
    retire = docs.target.retire.model_copy(update={"edges": (HUB,)})
    target = docs.target.model_copy(update={"retire": retire})
    edges = {name: edge for name, edge in docs.edges.items() if name != HUB}
    docs = copy.replace(docs, target=target, edges=edges)
    since = len(fake.calls)
    stopped = await run(fake, docs, tmp_path, limit=1)
    assert stopped.executed is not None
    assert writes(fake, since) == [UPDATE]
    assert (await run(fake, docs, tmp_path)).ok
    assert writes(fake, since) == [UPDATE, DISABLE_BACKHAUL, DELETE_EDGE]
    assert HUB not in {row["name"] for row in fake.store.edges.values()}


async def test_a_role_of_a_hub_the_files_do_not_manage_is_taken_away(
    tmp_path: Path,
) -> None:
    fake = FakeVco(SPOKE_EDGES_STAGE)
    edges = {name: edge for name, edge in DOCS.edges.items() if name != HUB}
    docs = copy.replace(documents(OFF), edges=edges)
    hub = edge_named(fake, HUB)
    vpn = spoke_vpn(fake)
    vpn |= {"enabled": False, "backHaulEdges": [], "conditionalBackhaul": False}
    vpn["edgeToEdgeHub"] |= {"enabled": False, "vpnHubs": []}
    await record_in(fake, docs, tmp_path)
    assert (await run(fake, docs, tmp_path)).ok
    set_role(fake, on=True)
    since = len(fake.calls)
    assert (await run(fake, docs, tmp_path)).ok
    assert writes(fake, since) == [DISABLE_BACKHAUL]
    (sent,) = (p for m, p in fake.calls[since:] if m == DISABLE_BACKHAUL)
    assert sent["id"] == hub


def test_a_reading_shows_a_role_that_differs_from_the_backhaul_list() -> None:
    settings = observed(DOCS)[SPOKE]
    hub = ResourceKey("Edge", HUB)
    role = EnableBackhaul(SPOKE, hub, GLOBAL_SEGMENT)
    text = render_observations({SPOKE: replace(settings, shown=frozenset({role}))})
    assert f"{HUB} has the backhaul role" not in text
    text = render_observations({SPOKE: replace(settings, shown=frozenset())})
    line = f'segments["{GLOBAL_SEGMENT}"].vpn.backhaul: {HUB} lacks the backhaul role'
    assert f"  ! {line} but is listed\n" in text
