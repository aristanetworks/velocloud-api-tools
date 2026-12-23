from pathlib import Path

from execute_helpers import (
    U1,
    device_settings_row,
    edge_configuration,
    ids_of,
    record_all,
    run,
    sent_since,
)
from fake_vco import UPDATE, FakeVco
from lab_stages import SPOKE_EDGES_STAGE
from pyvelo.manage.load import Documents
from pyvelo.manage.model.common import GLOBAL_SEGMENT
from pyvelo.manage.state_folder import FolderStore
from schedule_documents import with_edge, with_guest_lease, with_profile
from schedule_helpers import HUB_1, SPOKE


def with_first_rule_flipped(docs: Documents) -> Documents:
    spoke = docs.profiles[SPOKE.name]
    segment = spoke.segments[GLOBAL_SEGMENT]
    first, *rest = segment.firewall
    action = "deny" if first.action == "allow" else "allow"
    rules = (first.model_copy(update={"action": action}), *rest)
    changed = segment.model_copy(update={"firewall": rules})
    segments = {**spoke.segments, GLOBAL_SEGMENT: changed}
    return with_profile(docs, spoke.model_copy(update={"segments": segments}))


async def with_an_unreadable_vlan(root: Path) -> FakeVco:
    fake = FakeVco(SPOKE_EDGES_STAGE)
    row = device_settings_row(fake, await _recorded(fake, root))
    row["data"]["lan"]["networks"][0]["dhcp"]["leaseTimeSeconds"] = "soon"
    return fake


async def _recorded(fake: FakeVco, root: Path) -> int:
    await record_all(fake, U1, FolderStore(root, U1.target.name))
    return ids_of(root)[SPOKE]


async def test_an_unreadable_setting_does_not_stop_a_write_to_another_module(
    tmp_path: Path,
) -> None:
    fake = await with_an_unreadable_vlan(tmp_path)
    report = await run(fake, with_first_rule_flipped(U1), tmp_path)
    assert report.executed is not None
    assert report.executed.stop is None
    ((method, sent),) = sent_since(fake)
    firewall = fake.store.module_row(ids_of(tmp_path)[SPOKE], "firewall")
    assert (method, sent["id"]) == (UPDATE, firewall["id"])


async def test_an_unreadable_setting_still_holds_its_own_module(tmp_path: Path) -> None:
    fake = await with_an_unreadable_vlan(tmp_path)
    docs = with_profile(U1, with_guest_lease(U1.profiles[SPOKE.name], 12))
    report = await run(fake, docs, tmp_path)
    assert report.schedule is not None
    assert report.schedule.held
    assert sent_since(fake) == []


async def test_an_unreadable_port_of_an_edge_holds_its_other_settings(
    tmp_path: Path,
) -> None:
    fake = FakeVco(SPOKE_EDGES_STAGE)
    _ = await _recorded(fake, tmp_path)
    row = device_settings_row(fake, edge_configuration(fake, tmp_path, HUB_1))
    row["data"]["routedInterfaces"][0]["override"] = "bad"
    hub = U1.edges[HUB_1.name]
    segment = hub.segments[GLOBAL_SEGMENT]
    assert segment.bgp is not None
    bgp = segment.bgp.model_copy(update={"local_as": 65001})
    changed = {GLOBAL_SEGMENT: segment.model_copy(update={"bgp": bgp})}
    docs = with_edge(U1, hub.model_copy(update={"segments": changed}))
    report = await run(fake, docs, tmp_path)
    assert report.schedule is not None
    assert {hold.field for hold in report.schedule.held} == {("interfaces",)}
    assert sent_since(fake) == []
