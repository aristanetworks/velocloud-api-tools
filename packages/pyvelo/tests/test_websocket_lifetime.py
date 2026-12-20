"""HTTPX WebSocket sessions own an AnyIO task group throughout the connection."""

import asyncio
import uuid
from collections.abc import AsyncGenerator, Awaitable, Callable, MutableMapping
from contextlib import asynccontextmanager
from unittest.mock import AsyncMock, patch

import anyio
import anyio.lowlevel
import httpx2
import pytest
from httpx2.websockets import ASGIWebSocketTransport, WebSocketDisconnect
from pyvelo.client import VcoClient, VcoWebSocketConnectionError


@pytest.mark.parametrize("reconnect", [False, True])
async def test_reader_owns_each_session_even_when_closed_by_a_different_task(
    *, reconnect: bool
) -> None:
    receiving = asyncio.Event()
    opened = closed = 0

    @asynccontextmanager
    async def session(_url: str) -> AsyncGenerator[AsyncMock]:
        nonlocal opened, closed
        opened += 1
        owner = asyncio.current_task()
        messages = 0

        async def receive() -> str:
            nonlocal messages
            messages += 1
            if messages == 1:
                return '{"token": "test-token"}'
            if reconnect and opened == 1:
                raise WebSocketDisconnect
            receiving.set()
            await asyncio.Event().wait()
            raise AssertionError

        ws = AsyncMock()
        ws.receive_text.side_effect = receive
        async with anyio.create_task_group():
            try:
                yield ws
            finally:
                assert asyncio.current_task() is owner
                closed += 1

    async with (
        asyncio.timeout(2),
        VcoClient("vco.example.net", "test-token") as client,
    ):
        with patch.object(httpx2.AsyncClient, "websocket", staticmethod(session)):
            async with client.websocket() as ws:
                await receiving.wait()
                assert ws.connected
                await asyncio.create_task(client.close_websocket())
                assert not ws.connected
    assert opened == 1 + int(reconnect)
    assert closed == opened


@pytest.mark.parametrize("mode", ["group", "invalid", "cancel"])
async def test_handshake_failure_closes_session(mode: str) -> None:
    listening = asyncio.Event()
    closed = asyncio.Event()

    async def receive() -> str:
        listening.set()
        if mode == "invalid":
            return "{}"
        await asyncio.Event().wait()
        raise AssertionError

    @asynccontextmanager
    async def session(_url: str) -> AsyncGenerator[AsyncMock]:
        ws = AsyncMock()
        ws.receive_text.side_effect = receive
        async with anyio.create_task_group():
            try:
                yield ws
            finally:
                with anyio.CancelScope(shield=True):
                    await anyio.lowlevel.checkpoint()
                    closed.set()

    async with (
        asyncio.timeout(2),
        VcoClient("vco.example.net", "test-token") as client,
    ):

        async def connect() -> None:
            async with client.websocket():
                pytest.fail("unexpected successful handshake")

        with patch.object(httpx2.AsyncClient, "websocket", staticmethod(session)):
            if mode == "group":
                async with anyio.create_task_group() as workers:
                    workers.start_soon(connect)
                    await listening.wait()
                    workers.cancel_scope.cancel()
            elif mode == "cancel":
                task = asyncio.create_task(connect())
                await listening.wait()
                _ = task.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await task
            else:
                with pytest.raises(VcoWebSocketConnectionError):
                    await connect()
            assert closed.is_set()


@pytest.mark.parametrize("cancel_worker", [False, True])
async def test_httpx_session_round_trip_and_close(*, cancel_worker: bool) -> None:
    edge = uuid.uuid4()
    disconnected = asyncio.Event()

    async def echo(
        _scope: MutableMapping[str, object],
        receive: Callable[[], Awaitable[MutableMapping[str, object]]],
        send: Callable[[MutableMapping[str, object]], Awaitable[None]],
    ) -> None:
        assert (await receive())["type"] == "websocket.connect"
        await send({"type": "websocket.accept"})
        await send({"type": "websocket.send", "text": '{"token":"test-token"}'})
        request = await receive()
        await send({"type": "websocket.send", "text": request["text"]})
        assert (await receive())["type"] == "websocket.disconnect"
        disconnected.set()

    async with (
        asyncio.timeout(3),
        VcoClient(
            "vco.example.net",
            "test-token",
            transport=ASGIWebSocketTransport(echo),
        ) as client,
    ):
        ws = client.websocket()
        received = anyio.Event()

        async def worker() -> None:
            async with ws:
                assert await ws.list_diagnostics(edge) == {"logicalId": str(edge)}
                received.set()
                await disconnected.wait()

        async with anyio.create_task_group() as workers:
            workers.start_soon(worker)
            await received.wait()
            if cancel_worker:
                workers.cancel_scope.cancel()
            else:
                await client.close_websocket()
        await disconnected.wait()
        assert not ws.connected
