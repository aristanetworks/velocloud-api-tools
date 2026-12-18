from pathlib import Path
from typing import Final

from execute_helpers import (
    context_for,
    converged,
    device_settings_row,
    edit_corp_address,
    ids_of,
    network_named,
    others,
    run,
    steps_of,
    u1_applied,
    writes,
)
from fake_vco import DISABLE_HUB, ENABLE_BACKHAUL, ENABLE_HUB, UPDATE, FakeVco
from pyvelo.config.compare import RefusalKind
from pyvelo.config.load import Documents
from pyvelo.config.model import ResourceKey
from pyvelo.config.state_folder import FolderStore
from pyvelo.config.steps import render_step
from schedule_documents import DOCS
from schedule_edits import (
    SPOKE_EDGE_FILES,
    add_hub_2,
    add_lab_vlan,
    add_spoke_b,
    change_corp_vlan_id,
    move_spoke_1,
    remove_block_x,
    remove_guest_addresses,
    remove_guest_vlan,
    swap_spoke_hub,
    turn_spoke_vpn_off,
    two_hubs,
)
from schedule_helpers import SPOKE, SPOKE_1, copy_hub_and_spokes, load, renamed

SPOKE_WRITE: Final = "write Profile ut1-spoke deviceSettings"
ROLE_CALL: Final = "enable backhaul ut1-hub-2 on Profile ut1-spoke (Global Segment)"


async def applies_and_converges(
    fake: FakeVco, after: Documents, state: Path, owned: Documents | None = None
) -> None:
    owned = after if owned is None else owned
    before = others(fake, owned)
    report = await run(fake, after, state)
    assert report.refused is None
    assert report.executed is not None
    assert report.executed.stop is None
    assert report.ok
    assert others(fake, owned) == before
    assert await converged(fake, after, state)


async def test_adding_a_vlan_converges(tmp_path: Path) -> None:
    fake, state = await u1_applied(tmp_path)
    files = copy_hub_and_spokes(tmp_path)
    add_lab_vlan(files)
    await applies_and_converges(fake, load(files), state)


async def test_removing_a_vlan_converges(tmp_path: Path) -> None:
    fake, state = await u1_applied(tmp_path)
    files = copy_hub_and_spokes(tmp_path)
    remove_guest_vlan(files)
    remove_guest_addresses(files, *SPOKE_EDGE_FILES)
    await applies_and_converges(fake, load(files), state)


async def test_vlan_id_change_on_a_trunk_converges(tmp_path: Path) -> None:
    fake, state = await u1_applied(tmp_path)
    files = copy_hub_and_spokes(tmp_path)
    change_corp_vlan_id(files)
    await applies_and_converges(fake, load(files), state)


async def test_a_vlan_id_change_stopped_before_the_edge_writes_resumes(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    files = copy_hub_and_spokes(tmp_path)
    change_corp_vlan_id(files)
    docs = load(files)
    first = await run(fake, docs, state, limit=1)
    assert first.executed is not None
    assert first.executed.done == 1
    await applies_and_converges(fake, docs, state)


async def test_a_vlan_id_change_keeps_an_edge_address_drifted_in_the_vco(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    edge_configuration = fake.store.stacks[ids_of(state)[SPOKE_1]][0]
    edit_corp_address(fake, edge_configuration, "10.1.10.5")
    files = copy_hub_and_spokes(tmp_path)
    change_corp_vlan_id(files)
    report = await run(fake, load(files), state)
    assert report.executed is not None
    assert report.executed.stop is None
    rows = device_settings_row(fake, edge_configuration)["data"]["lan"]["networks"]
    assert {row["vlanId"]: row["cidrIp"] for row in rows}[11] == "10.1.10.5"
    again = await run(fake, load(files), state)
    assert not again.ok
    assert again.executed is not None
    assert again.executed.sent == 0


async def test_a_drifted_address_stays_drift_after_a_stopped_vlan_id_change(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    edge_configuration = fake.store.stacks[ids_of(state)[SPOKE_1]][0]
    network_named(fake, edge_configuration, "guest")["cidrIp"] = "10.1.20.9"
    files = copy_hub_and_spokes(tmp_path)
    change_corp_vlan_id(files)
    docs = load(files)
    assert (await run(fake, docs, state, limit=1)).executed is not None
    again = await run(fake, docs, state)
    assert not again.ok
    assert network_named(fake, edge_configuration, "guest")["cidrIp"] == "10.1.20.9"


async def test_an_edge_renamed_in_a_stopped_vlan_id_change_resumes(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    files = copy_hub_and_spokes(tmp_path)
    change_corp_vlan_id(files)
    renamed(files, SPOKE_1, ResourceKey("Edge", "ut1-spoke-9"))
    docs = load(files)
    first = await run(fake, docs, state, limit=1)
    assert first.executed is not None
    assert first.executed.done == 1
    assert (await run(fake, docs, state)).ok
    assert await converged(fake, docs, state)


async def test_moving_an_edge_converges(tmp_path: Path) -> None:
    fake, state = await u1_applied(tmp_path)
    files = copy_hub_and_spokes(tmp_path)
    add_spoke_b(files)
    move_spoke_1(files)
    await applies_and_converges(fake, load(files), state)


async def swapped(tmp_path: Path) -> tuple[FakeVco, Path, Documents, int]:
    fake, state = await u1_applied(tmp_path)
    files = copy_hub_and_spokes(tmp_path)
    add_hub_2(files)
    swap_spoke_hub(files)
    docs = load(files)
    store = FolderStore(state, docs.target.name)
    steps = [
        render_step(s) for s in steps_of(await context_for(fake, docs, store), docs)
    ]
    assert steps[steps.index(SPOKE_WRITE) - 1] == ROLE_CALL
    return fake, state, docs, steps.index(SPOKE_WRITE)


async def test_swapping_a_spoke_profiles_hub_converges(tmp_path: Path) -> None:
    fake, state, docs, _ = await swapped(tmp_path)
    await applies_and_converges(fake, docs, state)
    assert fake.count(DISABLE_HUB) == 0


async def test_a_hub_swap_stopped_before_the_spoke_write_resumes(
    tmp_path: Path,
) -> None:
    fake, state, docs, before_write = await swapped(tmp_path)
    first = await run(fake, docs, state, limit=before_write)
    assert first.executed is not None
    assert first.executed.done == before_write
    await applies_and_converges(fake, docs, state)
    assert fake.count(DISABLE_HUB) == 0


async def test_a_hub_swap_whose_spoke_write_answer_is_lost_resumes(
    tmp_path: Path,
) -> None:
    fake, state, docs, before_write = await swapped(tmp_path)
    assert (await run(fake, docs, state, limit=before_write)).executed is not None
    fake.lose_next(UPDATE)
    lost = await run(fake, docs, state)
    assert lost.executed is not None
    assert lost.executed.stop is not None
    assert lost.executed.stop.rendered == SPOKE_WRITE
    await applies_and_converges(fake, docs, state)
    assert fake.count(DISABLE_HUB) == 0


async def test_two_hubs_listed_on_each_others_profiles_converge(
    tmp_path: Path,
) -> None:
    await applies_and_converges(FakeVco(), two_hubs(tmp_path), tmp_path / "state")


async def test_removing_a_firewall_rule_and_its_address_group_converges(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    after = remove_block_x(copy_hub_and_spokes(tmp_path))
    await applies_and_converges(fake, after, state, DOCS)


async def test_turning_off_a_spokes_vpn_that_lists_a_hub_converges(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    files = copy_hub_and_spokes(tmp_path)
    turn_spoke_vpn_off(files)
    await applies_and_converges(fake, load(files), state)
    assert fake.count(DISABLE_HUB) == 0


async def test_turning_a_spokes_vpn_back_on_sends_no_role_call(tmp_path: Path) -> None:
    fake, state = await u1_applied(tmp_path)
    files = copy_hub_and_spokes(tmp_path)
    turn_spoke_vpn_off(files)
    await applies_and_converges(fake, load(files), state)
    roles = [fake.count(m) for m in (ENABLE_HUB, ENABLE_BACKHAUL)]
    await applies_and_converges(fake, load(copy_hub_and_spokes(tmp_path / "on")), state)
    assert [fake.count(m) for m in (ENABLE_HUB, ENABLE_BACKHAUL)] == roles


async def test_a_dropped_profile_not_retired_is_refused(tmp_path: Path) -> None:
    fake, state = await u1_applied(tmp_path)
    sent = writes(fake)
    edges = [ResourceKey("Edge", n) for n in ("ut1-spoke-1", "ut1-spoke-2")]
    report = await run(fake, DOCS.without({SPOKE, *edges}), state)
    assert report.refused == "\n".join(
        f"refused: {key.label}: {RefusalKind.NOT_RETIRED}" for key in (SPOKE, *edges)
    )
    assert writes(fake) == sent
