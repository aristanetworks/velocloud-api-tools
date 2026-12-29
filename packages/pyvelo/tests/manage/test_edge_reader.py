from pathlib import Path
from typing import Final

import pytest
from execute_helpers import (
    edge_lists_with_configuration,
    provision_spoke,
    stack_reads,
    u1_applied,
)
from fake_vco import STACK, FakeVco, snapshot_of
from pyvelo.manage.checks.edge_reader import EdgeReader
from pyvelo.manage.observe import ObserveError
from pyvelo.manage.plan_run import Planned, plan_unwritten
from pyvelo.manage.snapshot import vco_id, vco_name
from schedule_documents import DOCS
from schedule_edits import SPOKE_EDGE_FILES, SPOKE_FILE, make_ge3_access
from schedule_helpers import HUB, SPOKE, copy_hub_and_spokes, edit, load
from state_helpers import stored

VPN: Final = (
    "    vpn:\n      hubs: [ut1-hub-1]\n      backhaul: [ut1-hub-1]\n"
    "      conditional_backhaul: true\n"
)
UNMANAGED: Final = "other-1"


async def planned(fake: FakeVco, files: Path, state: Path) -> Planned:
    found = await plan_unwritten(load(files), fake.client(), stored(state))
    assert isinstance(found, Planned)
    assert found.plan.resources
    return found


async def test_a_plan_that_two_checks_need_an_edge_for_reads_it_once(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    edge = provision_spoke(fake, UNMANAGED)
    files = copy_hub_and_spokes(tmp_path)
    make_ge3_access(files)
    edit(files, SPOKE_FILE, VPN, "")
    _ = await planned(fake, files, state)
    assert stack_reads(fake, edge) == 1
    assert edge_lists_with_configuration(fake) == 1


async def test_an_edge_that_the_wan_link_and_port_checks_need_is_read_once(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    edge = provision_spoke(fake, UNMANAGED)
    fake.store.edges[edge].update(
        edgeState="OFFLINE", activationState="ACTIVATED", recentLinks=[]
    )
    files = copy_hub_and_spokes(tmp_path)
    overlay = "GE4: {mode: routed, role: wan, addressing: dhcp, advertise: false"
    edit(files, SPOKE_FILE, f"{overlay}}}", f"{overlay}, overlay: user_defined}}")
    for spoke in SPOKE_EDGE_FILES:
        with (files / spoke).open("a") as file:
            _ = file.write("wan_links:\n  isp: {mode: public, interfaces: [GE4]}\n")
    make_ge3_access(files)
    _ = await planned(fake, files, state)
    assert stack_reads(fake, edge) == 1


async def test_a_plan_without_a_change_that_needs_edges_reads_no_unmanaged_edge(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    edge = provision_spoke(fake, UNMANAGED)
    files = copy_hub_and_spokes(tmp_path)
    edit(files, SPOKE_FILE, "lease: 4h", "lease: 12h")
    _ = await planned(fake, files, state)
    assert stack_reads(fake, edge) == 0
    assert edge_lists_with_configuration(fake) == 0


async def reading(tmp_path: Path) -> tuple[FakeVco, int, EdgeReader]:
    fake, _ = await u1_applied(tmp_path)
    edge = provision_spoke(fake, UNMANAGED)
    return fake, edge, EdgeReader(fake.client(), await snapshot_of(fake, DOCS))


async def test_an_edge_that_cannot_be_read_is_asked_for_again(tmp_path: Path) -> None:
    fake, edge, reader = await reading(tmp_path)
    fake.fail_next(STACK)
    record = {"id": edge, "name": UNMANAGED}
    with pytest.raises(ObserveError, match=f"cannot read edge '{UNMANAGED}'"):
        _ = await reader.wire(record)
    found = await reader.wire(record)
    assert vco_id(found.record) == edge
    assert await reader.wire(record) is found
    assert stack_reads(fake, edge) == 2


async def test_the_edges_of_two_profiles_take_one_edge_list(tmp_path: Path) -> None:
    fake, edge, reader = await reading(tmp_path)
    names = [
        {vco_name(found.record) for found in await reader.on_profile(profile)}
        for profile in (HUB, SPOKE)
    ]
    assert names == [{"ut1-hub-1"}, {"ut1-spoke-1", "ut1-spoke-2", UNMANAGED}]
    assert edge_lists_with_configuration(fake) == 1
    assert stack_reads(fake, edge) == 1
