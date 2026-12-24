from collections.abc import Callable
from pathlib import Path
from typing import Final

import pytest
from execute_helpers import context_for, converged, run, u1_applied, writes
from fake_vco import (
    DISABLE_BACKHAUL,
    ENABLE_BACKHAUL,
    ENABLE_HUB,
    MOVE,
    FakeVco,
)
from fake_vco_renames import UPDATE_GROUP
from pyvelo.manage.execute import Stop, execute
from pyvelo.manage.model.common import GLOBAL_SEGMENT
from pyvelo.manage.operations.roles import DisableBackhaul
from pyvelo.manage.state_store import Store
from pyvelo.manage.steps import Call
from schedule_documents import DOCS
from schedule_edits import (
    GROUP_FILE,
    add_hub_2,
    add_spoke_b,
    move_spoke_1,
    swap_spoke_hub,
)
from schedule_helpers import HUB_1, SPOKE, copy_hub_and_spokes, edit, load
from state_helpers import stored

NOT_SHOWN: Final = "the re-read does not show the call's effect"
type Edits = tuple[Callable[[Path], None], ...]


def add_a_prefix(root: Path) -> None:
    edit(root, GROUP_FILE, "[10.99.0.0/16]", "[10.99.0.0/16, 10.98.0.0/16]")


def add_a_domain(root: Path) -> None:
    edit(root, GROUP_FILE, "prefixes:", "domains: [login.example.com]\nprefixes:")


MOVE_SPOKE: Final[Edits] = (add_spoke_b, move_spoke_1)
SWAP_HUB: Final[Edits] = (add_hub_2, swap_spoke_hub)
CASES: Final = {
    "assign": (
        MOVE_SPOKE,
        MOVE,
        Stop(
            8,
            "assign Edge ut1-spoke-1 to ut1-spoke-b",
            "Edge ut1-spoke-1 reads differently after the call: profile",
        ),
    ),
    "prefix update": (
        (add_a_prefix,),
        UPDATE_GROUP,
        Stop(
            1,
            "update AddressGroup ut1-dc-servers prefixes",
            "AddressGroup ut1-dc-servers reads differently after the call:"
            ' prefixes["10.98.0.0/16"]',
        ),
    ),
    "enable hub": (
        SWAP_HUB,
        ENABLE_HUB,
        Stop(
            4, "enable hub ut1-hub-2 on Profile ut1-spoke (Global Segment)", NOT_SHOWN
        ),
    ),
    "enable backhaul": (
        SWAP_HUB,
        ENABLE_BACKHAUL,
        Stop(
            5,
            "enable backhaul ut1-hub-2 on Profile ut1-spoke (Global Segment)",
            NOT_SHOWN,
        ),
    ),
}


def edited(tmp_path: Path, edits: Edits) -> Path:
    files = copy_hub_and_spokes(tmp_path)
    for change in edits:
        change(files)
    return files


@pytest.mark.parametrize(("edits", "method", "stop"), CASES.values(), ids=CASES)
async def test_a_call_that_does_not_read_back_stops_the_run(
    tmp_path: Path, edits: Edits, method: str, stop: Stop
) -> None:
    fake, state = await u1_applied(tmp_path)
    docs = load(edited(tmp_path, edits))
    fake.leave_unchanged(method)
    report = await run(fake, docs, state)
    assert report.executed is not None
    assert report.executed.stop == stop
    assert writes(fake)[-1] == method


async def test_a_prefix_update_converges(tmp_path: Path) -> None:
    fake, state = await u1_applied(tmp_path)
    docs = load(edited(tmp_path, (add_a_prefix,)))
    assert (await run(fake, docs, state)).ok
    assert await converged(fake, docs, state)


async def test_a_prefix_and_domain_change_sends_one_update_and_converges(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    docs = load(edited(tmp_path, (add_a_prefix, add_a_domain)))
    assert (await run(fake, docs, state)).ok
    assert writes(fake).count(UPDATE_GROUP) == 1
    assert await converged(fake, docs, state)


async def disable_backhaul(fake: FakeVco, state: Path) -> Stop | None:
    store = Store(stored(state))
    context = await context_for(fake, DOCS, store)
    step = Call(DisableBackhaul(SPOKE, HUB_1, GLOBAL_SEGMENT))
    done = await execute([step], context, store)
    assert fake.count(DISABLE_BACKHAUL) == 1
    return done.stop


async def test_a_disable_backhaul_that_reads_back_passes(tmp_path: Path) -> None:
    fake, state = await u1_applied(tmp_path)
    assert await disable_backhaul(fake, state) is None


async def test_a_role_call_the_vco_already_shows_done_is_not_sent(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    assert await disable_backhaul(fake, state) is None
    assert await disable_backhaul(fake, state) is None


async def test_a_disable_backhaul_that_does_not_read_back_stops_the_run(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    fake.leave_unchanged(DISABLE_BACKHAUL)
    assert await disable_backhaul(fake, state) == Stop(
        1, "disable backhaul ut1-hub-1 on Profile ut1-spoke (Global Segment)", NOT_SHOWN
    )
