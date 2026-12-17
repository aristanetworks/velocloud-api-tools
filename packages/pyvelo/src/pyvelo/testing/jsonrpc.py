"""JSON-RPC 2.0 envelopes and a mock transport for tests."""

from collections.abc import Callable
from typing import Any

import httpx2

from pyvelo.testing.answers import RpcError


def make_jsonrpc_response(
    result: Any = None,
    error: dict[str, Any] | None = None,
    id_: int = 1,
) -> dict[str, Any]:
    """Build a JSON-RPC 2.0 response envelope."""
    resp: dict[str, Any] = {"jsonrpc": "2.0", "id": id_}
    if error is not None:
        resp["error"] = error
    else:
        resp["result"] = result
    return resp


def make_error_response(error: RpcError) -> dict[str, Any]:
    """Build the JSON-RPC 2.0 error response for *error*."""
    return make_jsonrpc_response(
        error={"code": error.code, "message": error.message, "data": error.data}
    )


def make_transport(
    handler: Callable[[httpx2.Request], httpx2.Response],
) -> httpx2.MockTransport:
    """Wrap a handler into a mock transport."""
    return httpx2.MockTransport(handler)
