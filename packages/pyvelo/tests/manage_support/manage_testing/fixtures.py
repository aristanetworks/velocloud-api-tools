"""Reusable fakes and factories for tests."""

from collections.abc import Callable
from typing import Any

import httpx2
from pydantic import MISSING
from pyvelo.client import RequestObserver, VcoClient

from manage_testing.jsonrpc import make_transport


def make_module_json(  # noqa: PLR0913 (existing: split it when it next changes)
    name: str,
    data: object,
    *,
    module_id: int = 1,
    configuration_id: int = 100,
    version: str | None = "v1",
    refs: object = MISSING,
) -> dict[str, Any]:
    """Build a configuration module row in wire form.

    ``refs`` is included only when given.
    """
    row: dict[str, Any] = {
        "id": module_id,
        "type": "ENTERPRISE",
        "created": "2024-01-01T00:00:00.000Z",
        "modified": "2024-01-01T00:00:00.000Z",
        "description": None,
        "configurationId": configuration_id,
        "enterpriseLogicalId": None,
        "schemaVersion": None,
        "version": version,
        "metadata": None,
        "name": name,
        "data": data,
    }
    if refs is not MISSING:
        row["refs"] = refs
    return row


class MockVcoClientFactory:
    """The ``mock_vco_client`` fixture: builds clients of a fake VCO."""

    async def __call__(  # noqa: PLR0913 (mirrors the VcoClient options)
        self,
        handler: Callable[[httpx2.Request], httpx2.Response],
        *,
        max_retries: int = 5,
        max_concurrent_requests: int | None = None,
        max_requests_per_window: int | None = None,
        read_only: bool = False,
        request_observer: RequestObserver | None = None,
        token: str = "test-token",  # noqa: S107 (a fixed test value)
    ) -> VcoClient:
        """A client of a fake VCO that answers each request with *handler*."""
        return VcoClient(
            "test.velocloud.net",
            token,
            max_retries=max_retries,
            max_concurrent_requests=max_concurrent_requests,
            max_requests_per_window=max_requests_per_window,
            transport=make_transport(handler),
            read_only=read_only,
            request_observer=request_observer,
        )
