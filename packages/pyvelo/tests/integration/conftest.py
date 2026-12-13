"""Session-scoped fixtures for live VCO integration tests.

All connection details are injected via environment variables:

    VCO_HOST            required — VCO FQDN (e.g. vco123.velocloud.net)
    VCO_TOKEN           required — API token
    VCO_ENTERPRISE_ID   required — enterprise ID
"""

from __future__ import annotations

import os
import time
from contextlib import contextmanager
from typing import TYPE_CHECKING

import httpx2
import pytest
import pytest_asyncio
from pyvelo.client import VcoClient
from pyvelo.client.exceptions import VcoOperationError
from pyvelo.core import ApiInterval
from pyvelo.frames import FrameReader
from pyvelo.frames.frame import Frame

from ._discovery import VcoTestContext, discover

if TYPE_CHECKING:
    from collections.abc import AsyncGenerator, Generator


def _env(name: str, *, required: bool = False) -> str | None:
    val = os.environ.get(name)
    if required and not val:
        pytest.skip(f"{name} not set")
    return val


@pytest.fixture(scope="session")
def interval() -> ApiInterval:
    now_ms = int(time.time() * 1000)
    return ApiInterval.model_validate(
        {"start": now_ms - 14 * 86_400_000, "end": now_ms - 3_600_000}
    )


@pytest_asyncio.fixture(scope="session", loop_scope="session")
async def vco_client() -> AsyncGenerator[VcoClient]:
    host = _env("VCO_HOST", required=True)
    token = _env("VCO_TOKEN", required=True)
    assert host is not None
    assert token is not None
    async with VcoClient(vco_fqdn=host, token=token, read_only=True) as client:
        yield client


@pytest.fixture(scope="session")
def enterprise_id() -> int:
    val = _env("VCO_ENTERPRISE_ID", required=True)
    assert val is not None
    return int(val)


@pytest_asyncio.fixture(scope="session", loop_scope="session")
async def ctx(vco_client: VcoClient, enterprise_id: int) -> VcoTestContext:
    return await discover(vco_client, enterprise_id)


@pytest_asyncio.fixture(scope="session", loop_scope="session")
async def reader(vco_client: VcoClient, enterprise_id: int) -> FrameReader:
    return FrameReader(vco_client, enterprise_id=enterprise_id)


GROUP_LABELS = (
    "app_name",
    "dest_ip",
    "dest_fqdn",
    "dest_domain",
    "source_ip",
    "source_mac",
    "app_category",
    "segment_name",
)


def assert_frame_valid(frame: Frame, *, check_other: bool = True) -> None:
    assert isinstance(frame, Frame)
    if not check_other:
        return
    labels = [c for c in GROUP_LABELS if c in frame.columns]
    for row in frame.rows:
        for label in labels:
            value = row.get(label)
            assert not (isinstance(value, str) and value.lower() == "other"), (
                f"'other' bucket row leaked through: {row}"
            )


def skip_unless(condition: bool, reason: str) -> pytest.MarkDecorator:  # noqa: FBT001 (mirrors pytest.mark.skipif, whose condition is positional)
    return pytest.mark.skipif(not condition, reason=reason)


@contextmanager
def skip_on_vco_limitation() -> Generator[None]:
    try:
        yield
    except VcoOperationError as exc:
        msg = str(exc)
        if "does not have privilege" in msg:
            pytest.skip(f"Token lacks required privilege: {exc}")
        if "invalid enterprise context" in msg:
            pytest.skip(f"Requires operator context: {exc}")
        raise
    except httpx2.ReadTimeout:
        pytest.skip("VCO request timed out")
