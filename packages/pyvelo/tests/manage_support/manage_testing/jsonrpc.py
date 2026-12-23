"""JSON-RPC 2.0 envelopes and a mock transport for tests."""

from collections.abc import Callable, Mapping

import httpx2
from pyvelo.core.base import JsonObject

from manage_testing.answers import RpcError


def make_jsonrpc_response(
    result: object = None,
    error: Mapping[str, object] | None = None,
    id_: int = 1,
) -> JsonObject:
    """Build a JSON-RPC 2.0 response envelope."""
    if error is not None:
        return {"jsonrpc": "2.0", "id": id_, "error": error}
    return {"jsonrpc": "2.0", "id": id_, "result": result}


def make_error_response(error: RpcError) -> JsonObject:
    """Build the JSON-RPC 2.0 error response for *error*."""
    return make_jsonrpc_response(
        error={"code": error.code, "message": error.message, "data": error.data}
    )


def make_transport(
    handler: Callable[[httpx2.Request], httpx2.Response],
) -> httpx2.MockTransport:
    """Wrap a handler into a mock transport."""
    return httpx2.MockTransport(handler)
