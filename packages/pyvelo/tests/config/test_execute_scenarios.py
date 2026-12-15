from pathlib import Path
from typing import Final

import pytest
from execute_helpers import (
    context_for,
    converged,
    others,
    requests,
    run,
    steps_of,
    u1_applied,
)
from fake_vco import FakeVco
from fake_vco_behaviours import NotModelled
from pyvelo.config.load import Documents
from pyvelo.config.state_folder import FolderStore
from pyvelo.config.steps import render_step
from schedule_documents import DOCS
from schedule_edits import (
    SPOKE_EDGE_FILES,
    add_hub_2,
    add_lab_vlan,
    add_spoke_b,
    change_corp_vlan_id,
    load,
    move_spoke_1,
    remove_block_x,
    remove_guest_addresses,
    remove_guest_vlan,
    swap_spoke_hub,
    turn_spoke_vpn_off,
    two_hubs,
)
from schedule_helpers import copy_hub_and_spokes

UPDATE: Final = "configuration/updateConfigurationModule"
DISABLE_HUB: Final = "edge/disableEdgeForEdgeHub"
ENABLE_HUB: Final = "edge/enableEdgeForEdgeHub"
ENABLE_BACKHAUL: Final = "edge/enableEdgeForBackHaul"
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


@pytest.mark.xfail(
    strict=True,
    raises=NotModelled,
    reason="needs a capture: a profile write changing a VLAN's ID, and the edge rows"
    " after",
)
async def test_vlan_id_change_on_a_trunk_converges(tmp_path: Path) -> None:
    fake, state = await u1_applied(tmp_path)
    files = copy_hub_and_spokes(tmp_path)
    change_corp_vlan_id(files)
    await applies_and_converges(fake, load(files), state)


@pytest.mark.xfail(
    strict=True,
    raises=NotModelled,
    reason="needs a capture: edge/setEdgeEnterpriseConfiguration and the edge's VLAN"
    " rows after",
)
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
    assert requests(fake, DISABLE_HUB) == 0


async def test_a_hub_swap_stopped_before_the_spoke_write_resumes(
    tmp_path: Path,
) -> None:
    fake, state, docs, before_write = await swapped(tmp_path)
    first = await run(fake, docs, state, limit=before_write)
    assert first.executed is not None
    assert first.executed.done == before_write
    await applies_and_converges(fake, docs, state)
    assert requests(fake, DISABLE_HUB) == 0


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
    assert requests(fake, DISABLE_HUB) == 0


@pytest.mark.xfail(
    strict=True,
    raises=NotModelled,
    reason="needs a capture: a profile write changing the interfaces of a profile"
    " an Edge is already provisioned on, and the Edge's routed interface rows after",
)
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
    assert requests(fake, DISABLE_HUB) == 0


@pytest.mark.xfail(
    strict=True,
    raises=AssertionError,
    reason="needs a capture: a profile deviceSettings write turning conditional"
    " backhaul back on over QoS rules whose allowConditionalBh is false, and the QoS"
    " module after",
)
async def test_turning_a_spokes_vpn_back_on_sends_no_role_call(tmp_path: Path) -> None:
    fake, state = await u1_applied(tmp_path)
    files = copy_hub_and_spokes(tmp_path)
    turn_spoke_vpn_off(files)
    await applies_and_converges(fake, load(files), state)
    roles = [requests(fake, m) for m in (ENABLE_HUB, ENABLE_BACKHAUL)]
    await applies_and_converges(fake, load(copy_hub_and_spokes(tmp_path / "on")), state)
    assert [requests(fake, m) for m in (ENABLE_HUB, ENABLE_BACKHAUL)] == roles
