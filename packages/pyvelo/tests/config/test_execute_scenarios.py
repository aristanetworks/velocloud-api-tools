from pathlib import Path

import pytest
from execute_helpers import converged, others, run, u1_applied
from fake_vco import FakeVco
from fake_vco_behaviours import NotModelled
from pyvelo.config.load import Documents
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
    two_hubs,
)
from schedule_helpers import copy_hub_and_spokes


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


@pytest.mark.xfail(
    strict=True,
    reason="the spoke's device settings write unlists ut1-hub-1 while its hub object"
    " stands, and the VCO refuses a hub list that differs from the hub objects;"
    " the hub is disabled only after that write",
)
async def test_swapping_a_spoke_profiles_hub_converges(tmp_path: Path) -> None:
    fake, state = await u1_applied(tmp_path)
    files = copy_hub_and_spokes(tmp_path)
    add_hub_2(files)
    swap_spoke_hub(files)
    await applies_and_converges(fake, load(files), state)


@pytest.mark.xfail(
    strict=True,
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
