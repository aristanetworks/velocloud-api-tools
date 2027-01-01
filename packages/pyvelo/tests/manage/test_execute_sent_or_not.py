from pathlib import Path
from typing import Final

import pytest
from execute_helpers import (
    context_for,
    converged,
    record_all,
    run,
    stopped,
    store_text,
    u1_applied,
)
from fake_vco import (
    CLONE,
    DISABLE_BACKHAUL,
    ENABLE_BACKHAUL,
    ENABLE_HUB,
    LICENCES,
    PROVISION,
    UPDATE,
    FakeVco,
)
from fake_vco_groups import INSERT_GROUP
from fake_vco_seed import LICENCE
from hub_role_ways import OTHER, Wanted, documents, files_at
from pyvelo.core.json import Json
from pyvelo.manage.execute import execute
from pyvelo.manage.model.profile import Vpn
from pyvelo.manage.operations.create import ProvisionEdge
from pyvelo.manage.state_store import Store
from pyvelo.manage.steps import Call
from schedule_documents import DOCS, with_guest_lease, with_profile
from schedule_helpers import SPOKE, SPOKE_1
from state_helpers import stored

UNREADABLE: Final[Json] = {"id": "?"}
MAY_BE_DONE: Final = "; the VCO may have applied it"
NO_HUB: Final = Wanted(None)
WITH_HUB: Final = Wanted(Vpn(hubs=(OTHER,), backhaul=(OTHER,)), {"web": (OTHER,)})
BAD_GATEWAY: Final = "HTTP 502: simulated status"


@pytest.mark.parametrize("made", [True, False], ids=["made", "not made"])
@pytest.mark.parametrize("answer", ["status", "null", "unreadable"])
@pytest.mark.parametrize(
    ("method", "creates"),
    [
        (CLONE, len(DOCS.profiles)),
        (PROVISION, len(DOCS.edges)),
        (INSERT_GROUP, len(DOCS.address_groups) + len(DOCS.service_groups)),
    ],
)
async def test_a_create_without_a_usable_answer_may_be_done_and_is_not_repeated(
    tmp_path: Path, method: str, creates: int, answer: str, *, made: bool
) -> None:
    fake, root = FakeVco(), tmp_path
    if not made:
        fake.leave_unchanged(method, nth=1)
    if answer == "status":
        fake.answer_next_with_status(method, 502)
        told = f"answered with {BAD_GATEWAY}"
    else:
        fake.answer_next(method, None if answer == "null" else UNREADABLE)
        told = "the VCO did not confirm the step"
        if answer == "unreadable":
            told += f": the answer to {method} cannot be read"
    executed, stop = stopped(await run(fake, DOCS, root))
    assert stop.reason == f"the step was sent, but {told}{MAY_BE_DONE}"
    assert executed.sent == executed.done + 1
    assert len(stored(root).pending) == 1
    assert (await run(fake, DOCS, root)).ok
    assert fake.count(method) == creates + (not made)
    assert await converged(fake, DOCS, root)


@pytest.mark.parametrize("kept", [True, False], ids=["stored", "not stored"])
async def test_a_module_write_answered_with_a_server_error_may_be_done(
    tmp_path: Path, *, kept: bool
) -> None:
    fake, root = await u1_applied(tmp_path)
    docs = with_profile(DOCS, with_guest_lease(DOCS.profiles[SPOKE.name], 12))
    if not kept:
        fake.leave_unchanged(UPDATE, nth=1)
    fake.answer_next_with_status(UPDATE, 502)
    executed, stop = stopped(await run(fake, docs, root))
    assert (executed.done, executed.sent) == (0, 1)
    assert stop.reason == (
        f"the step was sent, but answered with {BAD_GATEWAY}{MAY_BE_DONE}"
    )
    assert (await run(fake, docs, root)).ok
    assert await converged(fake, docs, root)


@pytest.mark.parametrize(
    ("method", "before", "after"),
    [
        (ENABLE_HUB, NO_HUB, WITH_HUB),
        (ENABLE_BACKHAUL, NO_HUB, WITH_HUB),
        (DISABLE_BACKHAUL, WITH_HUB, NO_HUB),
    ],
)
async def test_a_run_goes_on_when_the_reread_shows_an_unconfirmed_hub_role(
    tmp_path: Path, method: str, before: Wanted, after: Wanted
) -> None:
    fake, _ = await files_at(tmp_path, before)
    count = fake.count(method)
    fake.answer_next(method, UNREADABLE)
    assert (await run(fake, documents(after), tmp_path)).ok
    assert fake.count(method) == count + 1
    assert await converged(fake, documents(after), tmp_path)


@pytest.mark.parametrize(
    ("status", "told"),
    [
        (403, "HTTP 403: simulated status"),
        (429, "Rate limited: retries exhausted after 1 attempts"),
    ],
)
async def test_a_refused_create_is_told_as_refused_and_is_not_looked_for_later(
    tmp_path: Path, status: int, told: str
) -> None:
    fake = FakeVco()
    fake.leave_unchanged(CLONE, nth=1)
    fake.answer_next_with_status(CLONE, status)
    executed, stop = stopped(await run(fake, DOCS, tmp_path))
    assert stop.reason == f"the VCO refused the call: {told}"
    assert executed.sent == executed.done
    assert stored(tmp_path).pending == frozenset()


async def test_a_refused_module_write_leaves_the_state_as_it_was(
    tmp_path: Path,
) -> None:
    fake, root = await u1_applied(tmp_path)
    docs, before = (
        with_profile(DOCS, with_guest_lease(DOCS.profiles[SPOKE.name], 12)),
        store_text(root),
    )
    fake.leave_unchanged(UPDATE, nth=1)
    fake.answer_next_with_status(UPDATE, 403)
    executed, _ = stopped(await run(fake, docs, root))
    assert executed.sent == 0
    assert store_text(root) == before


async def test_a_licence_read_that_fails_is_not_told_as_a_sent_create() -> None:
    fake, store = FakeVco("08-hub-designated"), Store()
    await record_all(fake, DOCS, store)
    context = await context_for(fake, DOCS, store)
    fake.answer_next_with_status(LICENCES, 502)
    step = Call(ProvisionEdge(SPOKE_1, SPOKE, "edge6X0", LICENCE))
    done = await execute([step], context, store)
    assert done.stop is not None
    assert (done.sent, done.stop.reason) == (
        0,
        f"the call failed: cannot read the licences: {BAD_GATEWAY}; nothing sent",
    )
    assert fake.count(PROVISION) == 0
    assert SPOKE_1 not in store.id_lines()
