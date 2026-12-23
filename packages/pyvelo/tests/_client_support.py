from collections.abc import Callable

import httpx2
from pyvelo.client import VcoClient
from pyvelo.testing import make_transport


def make_client(
    handler: Callable[[httpx2.Request], httpx2.Response],
    *,
    token: str = "test-token",  # noqa: S107 (invented token)
    enterprise_id: int | None = None,
    read_only: bool = False,
) -> VcoClient:
    return VcoClient(
        "test.velocloud.net",
        token,
        enterprise_id=enterprise_id,
        transport=make_transport(handler),
        read_only=read_only,
    )
