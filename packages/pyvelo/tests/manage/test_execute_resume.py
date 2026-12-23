import asyncio
from pathlib import Path
from typing import Final

import pytest
from execute_helpers import READ, converged, fail_read_after, run
from fake_vco import UPDATE, FakeVco
from schedule_documents import DOCS

ONCE: Final = {
    "configuration/cloneEnterpriseTemplate": 2,
    "edge/edgeProvision": 3,
    "enterprise/insertObjectGroup": 1,
    "edge/enableEdgeForEdgeHub": 1,
    "edge/enableEdgeForBackHaul": 1,
}


@pytest.fixture(scope="module")
def updates(tmp_path_factory: pytest.TempPathFactory) -> int:
    fake = FakeVco()
    report = asyncio.run(run(fake, DOCS, tmp_path_factory.mktemp("baseline")))
    assert report.ok
    assert {m: fake.count(m) for m in ONCE} == ONCE
    return fake.count(UPDATE)


@pytest.mark.parametrize("k", range(1, 22))
async def test_u1_resumes_after_every_step(
    k: int, updates: int, tmp_path: Path
) -> None:
    fake = FakeVco()
    first = await run(fake, DOCS, tmp_path, limit=k)
    assert first.executed is not None
    assert first.executed.done == k
    resumed = await run(fake, DOCS, tmp_path)
    assert resumed.ok
    assert await converged(fake, DOCS, tmp_path)
    assert {m: fake.count(m) for m in ONCE} == ONCE
    assert fake.count(UPDATE) == updates


@pytest.mark.parametrize(
    ("method", "nth"),
    [
        ("configuration/cloneEnterpriseTemplate", 1),
        ("configuration/cloneEnterpriseTemplate", 2),
        ("edge/edgeProvision", 1),
        ("edge/edgeProvision", 2),
        ("edge/edgeProvision", 3),
        ("enterprise/insertObjectGroup", 1),
    ],
)
async def test_u1_resumes_after_a_failed_read_following_a_create(
    method: str, nth: int, tmp_path: Path
) -> None:
    fake = FakeVco()
    fail_read_after(fake, method, nth)
    first = await run(fake, DOCS, tmp_path)
    assert first.executed is not None
    assert first.executed.stop is not None
    assert READ in first.executed.stop.reason
    resumed = await run(fake, DOCS, tmp_path)
    assert resumed.guarded == ()
    assert resumed.ok
    assert await converged(fake, DOCS, tmp_path)
    assert {m: fake.count(m) for m in ONCE} == ONCE


async def test_hub_and_spoke_resumes_after_a_failed_read_following_a_first_write(
    tmp_path: Path,
) -> None:
    fake = FakeVco()
    fail_read_after(fake, UPDATE, 1)
    first = await run(fake, DOCS, tmp_path)
    assert first.executed is not None
    assert first.executed.stop is not None
    assert first.executed.stop.reason.startswith(
        "the step was sent, but the re-read after it failed: "
    )
    resumed = await run(fake, DOCS, tmp_path)
    assert resumed.ok
    assert await converged(fake, DOCS, tmp_path)
