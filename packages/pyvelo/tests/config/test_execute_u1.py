from dataclasses import replace
from pathlib import Path
from typing import Final

from execute_helpers import converged, others, requests, run, store_text
from fake_vco import FakeVco, snapshot_of
from pyvelo.config.compare import Action
from pyvelo.config.model import Profile
from pyvelo.config.model.common import GLOBAL_SEGMENT
from pyvelo.config.read import read_snapshot
from pyvelo.config.schedule_io import plan_from
from pyvelo.config.steps import render_step
from schedule_documents import DOCS, SPOKE

CLONE: Final = "configuration/cloneEnterpriseTemplate"
RETIRED: Final = replace(DOCS, address_groups={}, profiles={}, edges={}, files={})


async def spoke_profile(fake: FakeVco) -> Profile:
    found = read_snapshot(await snapshot_of(fake, DOCS))[SPOKE].value
    assert isinstance(found, Profile)
    return found


async def test_u1_applies(tmp_path: Path) -> None:
    fake = FakeVco()
    before = others(fake, DOCS)
    report = await run(fake, DOCS, tmp_path)
    assert report.ok
    assert report.schedule is not None
    assert report.executed is not None
    full = report.schedule.steps
    assert len(full) == 22
    assert report.executed.done == 22
    seen = read_snapshot(await snapshot_of(fake, DOCS))
    final = plan_from(DOCS, {}, seen, set(seen))
    assert len(final.resources) == 6
    assert {c.action for c in final.resources} == {Action.NONE}
    assert others(fake, DOCS) == before
    assert await converged(fake, DOCS, tmp_path)


async def test_u1_state_holds_every_resource(tmp_path: Path) -> None:
    assert (await run(FakeVco(), DOCS, tmp_path)).ok
    stored = store_text(tmp_path)
    ids = stored["lab/ids.yaml"].splitlines()
    assert len(ids) == 6
    assert not any("pending" in line for line in ids)
    assert len([p for p in stored if p.startswith("lab/resources/")]) == 6
    assert not [p for p in stored if p.startswith("lab/building/")]
    assert stored["lab/applied.yaml"] == 'commit: "test"\n'


async def test_interrupted_u1_removes_the_new_profiles_template(
    tmp_path: Path,
) -> None:
    fake = FakeVco()
    first = await run(fake, DOCS, tmp_path, limit=10)
    assert first.schedule is not None
    assert render_step(first.schedule.steps[9]) == "create Profile ut1-spoke"
    assert not first.ok
    resumed = await run(fake, DOCS, tmp_path)
    assert resumed.ok
    spoke, wanted = await spoke_profile(fake), DOCS.profiles[SPOKE.name]
    assert "Corporate" not in spoke.vlans
    assert spoke.vlans == wanted.vlans
    assert spoke.models == wanted.models
    segment, stated = spoke.segments[GLOBAL_SEGMENT], wanted.segments[GLOBAL_SEGMENT]
    assert segment.firewall == stated.firewall
    assert segment.business_policy == stated.business_policy
    assert requests(fake, CLONE) == 2
    assert await converged(fake, DOCS, tmp_path)


async def test_retire_all(tmp_path: Path) -> None:
    fake = FakeVco()
    assert (await run(fake, DOCS, tmp_path)).ok
    report = await run(fake, RETIRED, tmp_path)
    assert report.ok
    assert report.schedule is not None
    assert [render_step(s) for s in report.schedule.steps] == [
        "delete Edge ut1-spoke-1",
        "delete Edge ut1-spoke-2",
        "delete Profile ut1-spoke",
        "delete AddressGroup ut1-dc-servers",
        "delete Edge ut1-hub-1",
        "delete Profile ut1-hub",
    ]
    store = fake.store
    named = [
        *(c["name"] for c in store.configurations.values()),
        *(e["name"] for e in store.edges.values()),
        *(o["name"] for o in store.objects.values() if o["type"] == "address_group"),
    ]
    assert not [n for n in named if n.startswith("ut1-")]
    stored = store_text(tmp_path)
    assert stored.get("lab/ids.yaml", "") == ""
    assert not [p for p in stored if p.startswith("lab/resources/")]
    assert await converged(fake, RETIRED, tmp_path)
