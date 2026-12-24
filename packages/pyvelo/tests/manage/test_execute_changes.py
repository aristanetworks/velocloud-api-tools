from dataclasses import replace
from functools import reduce
from pathlib import Path, PurePosixPath
from typing import Final

import pytest
from change_sets import CHANGES, sets_in_order
from execute_helpers import (
    chain,
    converged,
    edge_configuration_named,
    ids_of,
    others,
    run,
    store_text,
    u1_applied,
    with_group,
    writes,
)
from fake_vco import DELETE_EDGE, ENABLE_HUB, PROVISION, UPDATE, FakeVco, held
from fake_vco_groups import DELETE_GROUP
from pyvelo.core.json import Json
from pyvelo.manage.compare import RefusalKind
from pyvelo.manage.load import Documents, load_documents
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.schedule_io import render_schedule
from pyvelo.manage.steps import render_step
from pyvelo.manage.validate import validate
from schedule_documents import DOCS, GROUP_OF_EACH_KIND, WEB_GROUP_KEY, retiring
from schedule_edits import SPOKE_FILE, add_hub_2, only_the_target
from schedule_helpers import GROUP, copy_hub_and_spokes, drop, edit, load, write

HUB_2_FILE: Final = "edges/ut1-hub-2.yaml"
SPOKE_3_FILE: Final = "edges/ut1-spoke-3.yaml"
HUB_PROFILE: Final = ResourceKey("Profile", "ut1-hub")


def owned_by_either(first: Documents, second: Documents) -> Documents:
    return replace(
        second,
        profiles={**first.profiles, **second.profiles},
        edges={**first.edges, **second.edges},
        address_groups={**first.address_groups, **second.address_groups},
    )


def profile_writes(fake: FakeVco, docs: Documents, since: int) -> list[int]:
    store = fake.store
    profiles = {
        c for c, row in store.configurations.items() if row["name"] in docs.profiles
    }
    modules = [p["id"] for m, p in fake.calls[since:] if m == UPDATE]
    return [
        n
        for n in modules
        if isinstance(n, int) and store.rows[n]["configurationId"] in profiles
    ]


def hub_neighbors(fake: FakeVco) -> list[str]:
    settings = held(fake, edge_configuration_named(fake, "ut1-hub-1"))
    return [
        n["neighborIp"] for n in settings["data"]["segments"][0]["bgp"]["neighbors"]
    ]


def every_set() -> Documents:
    return reduce(owned_by_either, (load(f) for _, f in sets_in_order()), DOCS)


def edge_ids(fake: FakeVco, docs: Documents) -> set[int]:
    return {e for e, row in fake.store.edges.items() if row["name"] in docs.edges}


def not_of(found: dict[str, Json], edges: set[int]) -> dict[str, Json]:
    return {
        k: v
        for k, v in found.items()
        if not (isinstance(v, dict) and v.get("edgeId") in edges)
    }


async def test_the_change_chain_converges_after_every_set(tmp_path: Path) -> None:
    fake, state = FakeVco(), tmp_path / "state"
    owned = every_set()
    untouched = others(fake, owned)
    assert (await run(fake, DOCS, state)).ok
    managed = edge_ids(fake, owned)
    async for applied in chain(fake, state, sets_in_order()):
        report = applied.report
        assert report.ok, applied.name
        assert report.schedule is not None
        golden = (CHANGES / f"{applied.name}.schedule.txt").read_text()
        assert render_schedule(report.schedule) == golden, applied.name
        assert report.executed is not None
        assert report.executed.done == len(report.schedule.steps)
        assert not_of(others(fake, owned), managed) == untouched, applied.name
        assert await converged(fake, applied.documents, state), applied.name
        managed |= edge_ids(fake, owned)


class LeftoverVnfError(AssertionError):
    pass


def is_security_vnf(found: Json) -> bool:
    return isinstance(found, dict) and found.get("type") == "securityVnf"


@pytest.mark.xfail(
    strict=True,
    raises=LeftoverVnfError,
    reason="needs a capture: whether deleteEdge removes the edge's security VNF"
    " service",
)
async def test_retiring_an_edge_leaves_no_object_of_it(tmp_path: Path) -> None:
    fake, state = await u1_applied(tmp_path)
    owned = every_set()
    untouched = others(fake, owned)
    async for applied in chain(fake, state, sets_in_order()):
        assert applied.report.ok, applied.name
    after = others(fake, owned)
    assert {k: after.get(k) for k in untouched} == untouched
    left = [found for k, found in after.items() if k not in untouched]
    assert all(map(is_security_vnf, left)), left
    if left:
        raise LeftoverVnfError(left)


def spoke_3_alone(tmp_path: Path) -> Documents:
    files = copy_hub_and_spokes(tmp_path)
    edge = (CHANGES / "u3-new-spoke" / SPOKE_3_FILE).read_text()
    write(files, SPOKE_3_FILE, edge.replace("  lab: {address: 10.3.40.1/24}\n", ""))
    return load(files)


async def test_u3_alone_provisions_one_edge(tmp_path: Path) -> None:
    fake, state = await u1_applied(tmp_path)
    docs, since = spoke_3_alone(tmp_path), len(fake.calls)
    report = await run(fake, docs, state)
    assert report.ok
    assert writes(fake, since).count(PROVISION) == 1
    assert profile_writes(fake, docs, since) == []
    assert await converged(fake, docs, state)


async def test_u2_2_deletes_only_the_old_neighbor(tmp_path: Path) -> None:
    fake, state = await u1_applied(tmp_path)
    [(_, _, added)] = [a async for a in chain(fake, state, sets_in_order()[:1])]
    assert added.ok
    assert hub_neighbors(fake) == ["192.0.2.1", "192.0.2.3"]
    since = len(fake.calls)
    [(_, docs, report)] = [a async for a in chain(fake, state, sets_in_order()[1:2])]
    assert report.ok
    assert hub_neighbors(fake) == ["192.0.2.3"]
    assert profile_writes(fake, docs, since) == []
    assert await converged(fake, docs, state)


def hub_2_listed(tmp_path: Path) -> Path:
    files = copy_hub_and_spokes(tmp_path)
    add_hub_2(files)
    edit(files, SPOKE_FILE, "hubs: [ut1-hub-1]", "hubs: [ut1-hub-1, ut1-hub-2]")
    return files


def hub_2_retired(files: Path) -> Documents:
    drop(files, HUB_2_FILE)
    with (files / "target.yaml").open("a") as target:
        target.write("retire:\n  edges: [ut1-hub-2]\n")
    [problem] = validate(load_documents(files))
    assert problem.file == PurePosixPath(SPOKE_FILE)
    assert "ut1-hub-2" in problem.message
    edit(files, SPOKE_FILE, "hubs: [ut1-hub-1, ut1-hub-2]", "hubs: [ut1-hub-1]")
    return load(files)


async def test_retiring_a_hub_unlists_it_first(tmp_path: Path) -> None:
    fake, state = await u1_applied(tmp_path)
    files, enabled = hub_2_listed(tmp_path), fake.count(ENABLE_HUB)
    assert (await run(fake, load(files), state)).ok
    assert fake.count(ENABLE_HUB) == enabled + 1
    docs, since = hub_2_retired(files), len(fake.calls)
    report = await run(fake, docs, state)
    assert report.ok
    assert report.plan is not None
    assert HUB_PROFILE not in {r.key for r in report.plan.resources}
    assert report.schedule is not None
    assert [render_step(s) for s in report.schedule.steps] == [
        "write Profile ut1-spoke device settings",
        "delete Edge ut1-hub-2",
    ]
    assert writes(fake, since) == [
        UPDATE,
        DELETE_EDGE,
    ]
    [written] = profile_writes(fake, docs, since)
    spoke = fake.store.rows[written]["configurationId"]
    assert fake.store.configurations[spoke]["name"] == "ut1-spoke"
    assert await converged(fake, docs, state)


def with_another_change(docs: Documents, key: ResourceKey) -> Documents:
    if key == GROUP:
        web = docs.service_groups[WEB_GROUP_KEY.name]
        return replace(
            docs,
            service_groups={web.name: web.model_copy(update={"udp": ()})},
        )
    return with_group(docs, GROUP.name, None)


@pytest.mark.parametrize("key", [GROUP, WEB_GROUP_KEY], ids=lambda key: key.kind)
async def test_a_group_taken_out_of_the_files_is_kept(
    tmp_path: Path, key: ResourceKey
) -> None:
    fake, docs = FakeVco(), GROUP_OF_EACH_KIND
    assert (await run(fake, docs, tmp_path)).ok
    since, before = len(fake.calls), store_text(tmp_path)
    changed = with_another_change(docs, key)
    kept = await run(fake, changed.without((key,)), tmp_path)
    assert kept.refused == f"refused: {key.label}: {RefusalKind.NOT_RETIRED}"
    assert writes(fake, since) == []
    assert store_text(tmp_path) == before
    listed = retiring(docs, key)
    assert (await run(fake, listed, tmp_path)).ok
    assert writes(fake, since) == [DELETE_GROUP]
    assert key not in ids_of(tmp_path)
    assert await converged(fake, listed, tmp_path)


async def test_retire_all_with_the_list(tmp_path: Path) -> None:
    fake, state = await u1_applied(tmp_path)
    reports = [a.report async for a in chain(fake, state, sets_in_order())]
    assert all(r.ok for r in reports)
    last = load(sets_in_order()[-1][1])
    files = only_the_target(tmp_path)
    with (files / "target.yaml").open("a") as target:
        target.write(
            f"retire:\n  profiles: [{', '.join(sorted(last.profiles))}]\n"
            f"  edges: [{', '.join(sorted(last.edges))}]\n"
            f"  address_groups: [{', '.join(sorted(last.address_groups))}]\n"
        )
    docs = load(files)
    report = await run(fake, docs, state)
    assert report.ok
    store = fake.store
    named = [
        *(c["name"] for c in store.configurations.values()),
        *(e["name"] for e in store.edges.values()),
        *(o["name"] for o in store.objects.values() if o["type"] == "address_group"),
    ]
    assert not [n for n in named if n.startswith("ut1-")]
    assert "lab/ids.yaml" not in store_text(state)
    assert await converged(fake, docs, state)
