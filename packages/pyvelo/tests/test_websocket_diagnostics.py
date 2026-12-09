import asyncio
import uuid
from typing import Any, final, override

import httpx2
import pytest
from pyvelo.client.exceptions import VcoWebSocketError
from pyvelo.client.websocket import VcoWebSocket

EDGE = uuid.UUID(int=123)


@final
class DiagnosticSocket(VcoWebSocket):
    def __init__(self, http: httpx2.AsyncClient) -> None:
        super().__init__("example.invalid", http)
        self.sent = asyncio.Queue[str]()
        self.release_send = asyncio.Event()
        self.fail_send = False

    @override
    async def _send(self, action: str, data: dict[str, Any], *, dest: str = "") -> None:
        assert action == "runDiagnostics"
        assert dest == str(EDGE)
        await self.sent.put(data["test"])
        await self.release_send.wait()
        if self.fail_send:
            raise OSError("scripted send failure")

    def reply(self, test: str) -> None:
        self._dispatch(
            {"action": "runDiagnostics", "data": {"logicalId": str(EDGE), "test": test}}
        )


async def test_duplicate_run_preserves_submitted_waiter() -> None:
    async with httpx2.AsyncClient() as http:
        socket = DiagnosticSocket(http)
        submit = asyncio.create_task(socket.submit_diagnostic(EDGE, "ARP"))
        assert await socket.sent.get() == "ARP"
        socket.release_send.set()
        first = await submit

        with pytest.raises(VcoWebSocketError, match="already pending"):
            _ = await socket.run_diagnostic(EDGE, "ARP", timeout=0.01)

        socket.reply("ARP")
        assert (await first)["test"] == "ARP"


async def test_failed_send_releases_key_for_retry() -> None:
    async with httpx2.AsyncClient() as http:
        socket = DiagnosticSocket(http)
        socket.release_send.set()
        socket.fail_send = True
        with pytest.raises(OSError, match="scripted"):
            _ = await socket.submit_diagnostic(EDGE, "ARP")
        socket.fail_send = False

        retry = await socket.submit_diagnostic(EDGE, "ARP")
        socket.reply("ARP")
        assert (await retry)["test"] == "ARP"


async def test_cancellation_releases_key_and_preserves_independent_requests() -> None:
    async with httpx2.AsyncClient() as http:
        socket = DiagnosticSocket(http)
        socket.release_send.set()
        arp = asyncio.create_task(socket.run_diagnostic(EDGE, "ARP"))
        ping = asyncio.create_task(socket.run_diagnostic(EDGE, "PING"))
        assert {await socket.sent.get(), await socket.sent.get()} == {"ARP", "PING"}
        arp.cancel()
        with pytest.raises(asyncio.CancelledError):
            _ = await arp

        retry = await socket.submit_diagnostic(EDGE, "ARP")
        socket.reply("PING")
        socket.reply("ARP")
        assert (await retry)["test"] == "ARP"
        assert (await ping)["test"] == "PING"


async def test_cancelled_submitted_waiter_releases_key() -> None:
    async with httpx2.AsyncClient() as http:
        socket = DiagnosticSocket(http)
        socket.release_send.set()
        pending = await socket.submit_diagnostic(EDGE, "ARP")
        waiting = asyncio.Event()

        async def wait_for_reply() -> None:
            waiting.set()
            _ = await pending

        waiter = asyncio.create_task(wait_for_reply())
        await waiting.wait()
        waiter.cancel()
        with pytest.raises(asyncio.CancelledError):
            await waiter

        retry = await socket.submit_diagnostic(EDGE, "ARP")
        socket.reply("ARP")
        assert (await retry)["test"] == "ARP"
