from collections.abc import Callable

import httpx2
from pyvelo.client import VcoClient, VcoClientProtocol
from pyvelo.testing import make_transport


def make_client(
    handler: Callable[[httpx2.Request], httpx2.Response],
    *,
    token: str = "test-token",  # noqa: S107 (invented token)
    read_only: bool = False,
) -> VcoClient:
    return VcoClient(
        "test.velocloud.net",
        token,
        transport=make_transport(handler),
        read_only=read_only,
    )


def whole_or_of_enterprise_1(
    whole: VcoClient, *, of_one_enterprise: bool
) -> VcoClientProtocol:
    return whole.for_enterprise(1) if of_one_enterprise else whole
