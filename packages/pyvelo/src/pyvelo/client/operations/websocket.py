"""Mixin for VCO WebSocket remote diagnostics."""

# The mixin manages the client's private cache and the transport it owns.
# pyright: reportPrivateUsage=false

from __future__ import annotations

from typing import TYPE_CHECKING, Protocol

from pyvelo.client.websocket import VcoWebSocket

if TYPE_CHECKING:
    from pyvelo.client._client_protocol import VcoClientBaseProtocol


class RemoteDiagnosticsMixin(Protocol):
    """Keep one diagnostics connection for the lifetime of the client."""

    _ws_cache: VcoWebSocket | None

    def websocket(self: VcoClientBaseProtocol) -> VcoWebSocket:
        """Borrow the client's WebSocket with `async with client.websocket() as ws`.

        Sequential, nested and concurrent callers share the connection. Leaving
        the block does not close it. Use close_websocket() for early teardown.
        """
        if self._ws_cache is None or self._ws_cache._closing:
            ws = VcoWebSocket(
                self._vco_fqdn, self._http_client(), read_only=self.read_only
            )
            ws._client_owned = True
            self._ws_cache = ws
        return self._ws_cache

    async def close_websocket(self: VcoClientBaseProtocol) -> None:
        """Close the shared connection for every caller and fail pending requests."""
        ws = self._ws_cache
        if ws is not None:
            await ws._close()
            if self._ws_cache is ws:
                self._ws_cache = None
