"""HTTPX WebSocket sessions own an AnyIO task group throughout the connection."""

import asyncio
import json
import logging
import uuid
from collections.abc import AsyncGenerator, Awaitable, Callable, MutableMapping
from unittest.mock import AsyncMock, patch

import anyio
import anyio.lowlevel
import httpx2
import pytest
from httpx2.websockets import ASGIWebSocketTransport, WebSocketDisconnect
from pyvelo.client import (
    VcoClient,
    VcoClientNotInitializedError,
    VcoWebSocket,
    VcoWebSocketConnectionError,
    VcoWebSocketError,
    VcoWebSocketTimeoutError,
)

from ._websocket_support import messages_after_token, mock_session


@pytest.mark.parametrize("reconnect", [False, True])
async def test_reader_owns_each_session_even_when_closed_by_a_different_task(
    *, reconnect: bool
) -> None:
    receiving = asyncio.Event()
    opened = closed = 0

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
        with mock_session(session):
            async with client.websocket() as ws:
                await receiving.wait()
                assert ws.connected
                await asyncio.create_task(client.close_websocket())
                assert not ws.connected
    assert opened == 1 + int(reconnect)
    assert closed == opened


@pytest.mark.parametrize("mode", ["group", "invalid", "cancel"])
async def test_handshake_failure_closes_session(
    mode: str, caplog: pytest.LogCaptureFixture
) -> None:
    listening = asyncio.Event()
    closed = asyncio.Event()

    async def receive() -> str:
        listening.set()
        if mode == "invalid":
            return "{}"
        await asyncio.Event().wait()
        raise AssertionError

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

        with mock_session(session):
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
                assert "WebSocket reader failed" in caplog.text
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
        if cancel_worker:
            assert ws.connected
            assert not disconnected.is_set()
            await client.close_websocket()
        await disconnected.wait()
        assert not ws.connected


async def test_the_debug_log_holds_no_value_sent_or_received(
    caplog: pytest.LogCaptureFixture,
) -> None:
    edge = uuid.uuid4()
    data = {"logicalId": str(edge), "test": "PING", "output": "received-value"}
    reply = {"action": "runDiagnostics", "token": "session-token", "data": data}
    messages: asyncio.Queue[str] = asyncio.Queue()
    messages.put_nowait('{"token":"session-token"}')

    async def session(_url: str) -> AsyncGenerator[AsyncMock]:
        ws = AsyncMock()
        ws.receive_text = messages.get
        ws.send_text.side_effect = lambda _text: messages.put_nowait(json.dumps(reply))
        yield ws

    caplog.set_level(logging.DEBUG, logger="pyvelo")
    with mock_session(session):
        async with (
            asyncio.timeout(3),
            VcoClient("vco.example.net", "api-token") as client,
            client.websocket() as ws,
        ):
            answer = await ws.run_diagnostic(edge, "PING", {"key": "sent-value"})
    assert answer == data
    for value in ("session-token", "sent-value", "received-value"):
        assert value not in caplog.text
    assert "Sending data with fields" in caplog.text
    assert "Received message with fields" in caplog.text


async def test_concurrent_and_nested_borrowers_share_one_client_session() -> None:
    opening = asyncio.Event()
    release = asyncio.Event()
    closed = asyncio.Event()
    opens = 0

    async def session(_url: str) -> AsyncGenerator[AsyncMock]:
        nonlocal opens
        opens += 1
        opening.set()
        await release.wait()
        ws = AsyncMock()
        ws.receive_text.side_effect = messages_after_token()
        try:
            yield ws
        finally:
            closed.set()

    with mock_session(session):
        async with (
            asyncio.timeout(2),
            VcoClient("vco.example.net", "test-token") as client,
        ):

            async def borrow() -> VcoWebSocket:
                async with client.websocket() as ws:
                    return ws

            first = asyncio.create_task(borrow())
            await opening.wait()
            second = asyncio.create_task(borrow())
            await asyncio.sleep(0)
            release.set()
            shared = await first
            assert await second is shared
            async with client.websocket() as outer:
                async with client.websocket() as inner:
                    assert inner is outer is shared
                assert outer.connected
            assert opens == 1
            assert not closed.is_set()
        assert closed.is_set()


async def test_buffered_disconnect_waits_for_replacement_handshake() -> None:
    replacing = asyncio.Event()
    release = asyncio.Event()

    async def session(_url: str) -> AsyncGenerator[AsyncMock]:
        ws = AsyncMock()
        if not replacing.is_set():
            replacing.set()
            ws.receive_text.side_effect = ['{"token":"first"}', WebSocketDisconnect()]
        else:
            await release.wait()
            ws.receive_text.side_effect = messages_after_token()
        yield ws

    async with asyncio.timeout(2), VcoClient("vco.example.net", "test-token") as client:

        async def enter() -> bool:
            async with client.websocket() as ws:
                return ws.connected

        with mock_session(session):
            task = asyncio.create_task(enter())
            await replacing.wait()
            await asyncio.sleep(0)
            release.set()
            assert await task


async def test_cancelled_close_releases_pending_before_transport_finishes() -> None:
    sent = asyncio.Event()
    draining = asyncio.Event()
    release = asyncio.Event()
    closed = asyncio.Event()

    async def session(_url: str) -> AsyncGenerator[AsyncMock]:
        ws = AsyncMock()
        ws.receive_text.side_effect = messages_after_token()
        ws.send_text.side_effect = lambda _payload: sent.set()
        try:
            yield ws
        finally:
            draining.set()
            await release.wait()
            closed.set()

    async with asyncio.timeout(2), VcoClient("vco.example.net", "test-token") as client:
        with mock_session(session):
            async with client.websocket() as ws:
                pending = asyncio.create_task(ws.list_diagnostics(uuid.uuid4()))
                await sent.wait()
                closing = asyncio.create_task(client.close_websocket())
                await draining.wait()
                _ = closing.cancel()
                try:
                    with pytest.raises(asyncio.CancelledError):
                        await closing
                    with pytest.raises(VcoWebSocketError, match="closed"):
                        _ = await pending
                finally:
                    release.set()
                    await closed.wait()


async def test_duplicate_request_keeps_original_reply() -> None:
    edge = uuid.uuid4()
    sent = asyncio.Event()
    reply = asyncio.Event()

    async def session(_url: str) -> AsyncGenerator[AsyncMock]:
        messages = 0

        async def receive() -> str:
            nonlocal messages
            messages += 1
            if messages == 1:
                return '{"token":"test-token"}'
            if messages == 2:
                await reply.wait()
                return json.dumps(
                    {"action": "listDiagnostics", "data": {"logicalId": str(edge)}}
                )
            await asyncio.Event().wait()
            raise AssertionError

        ws = AsyncMock()
        ws.receive_text.side_effect = receive
        ws.send_text.side_effect = lambda _payload: sent.set()
        yield ws

    with mock_session(session):
        async with (
            asyncio.timeout(2),
            VcoClient("vco.example.net", "test-token") as client,
            client.websocket() as ws,
        ):
            first = asyncio.create_task(ws.list_diagnostics(edge))
            await sent.wait()
            with pytest.raises(VcoWebSocketError, match="already pending"):
                _ = await ws.list_diagnostics(edge)
            reply.set()
            assert await first == {"logicalId": str(edge)}


async def test_standalone_socket_closes_on_last_exit() -> None:
    closed = asyncio.Event()

    async def session(_url: str) -> AsyncGenerator[AsyncMock]:
        ws = AsyncMock()
        ws.receive_text.side_effect = messages_after_token()
        try:
            yield ws
        finally:
            closed.set()

    with mock_session(session):
        async with httpx2.AsyncClient() as http:
            socket = VcoWebSocket("vco.example.net", http)
            async with socket:
                async with socket:
                    assert socket.connected
                assert socket.connected
            assert closed.is_set()


@pytest.mark.parametrize("failure", [ValueError, asyncio.CancelledError])
async def test_reader_failure_releases_replies_before_session_exit(
    failure: type[ValueError | asyncio.CancelledError],
) -> None:
    sent = asyncio.Event()
    draining = asyncio.Event()
    release = asyncio.Event()

    async def session(_url: str) -> AsyncGenerator[AsyncMock]:
        initial = True

        async def receive() -> str:
            nonlocal initial
            if initial:
                initial = False
                return '{"token":"test-token"}'
            await sent.wait()
            raise failure("receive failed")

        transport = AsyncMock()
        transport.receive_text.side_effect = receive
        transport.send_text.side_effect = lambda _payload: sent.set()
        try:
            yield transport
        finally:
            draining.set()
            await release.wait()

    with mock_session(session):
        async with (
            asyncio.timeout(2),
            VcoClient("vco.example.net", "test-token") as client,
            client.websocket() as ws,
        ):
            pending = await ws.submit_diagnostic(uuid.uuid4(), "ARP_DUMP")
            await draining.wait()
            try:
                assert pending.done
                assert not ws.connected
                with pytest.raises(VcoWebSocketError, match=r"failed|stopped"):
                    _ = await pending
            finally:
                release.set()


async def test_client_exit_refuses_a_new_socket_while_the_reader_drains() -> None:
    draining = asyncio.Event()
    release = asyncio.Event()
    client = VcoClient("vco.example.net", "test-token")

    async def session(_url: str) -> AsyncGenerator[AsyncMock]:
        transport = AsyncMock()
        transport.receive_text.side_effect = messages_after_token()
        try:
            yield transport
        finally:
            draining.set()
            await release.wait()

    async def run() -> None:
        async with client, client.websocket():
            pass

    with mock_session(session):
        async with asyncio.timeout(2):
            task = asyncio.create_task(run())
            await draining.wait()
            try:
                with pytest.raises(VcoClientNotInitializedError):
                    _ = client.websocket()
            finally:
                release.set()
                await task


async def test_cancelled_scope_skips_handshake_and_send() -> None:
    transport = AsyncMock()
    transport.receive_text.side_effect = messages_after_token()

    async def session(_url: str) -> AsyncGenerator[AsyncMock]:
        yield transport

    with mock_session(session):
        async with (
            asyncio.timeout(2),
            VcoClient("vco.example.net", "test-token") as client,
        ):
            with anyio.CancelScope() as scope:
                scope.cancel()
                async with client.websocket():
                    pytest.fail("entered a cancelled handshake")
            assert scope.cancelled_caught
            transport.receive_text.assert_not_awaited()

            async with client.websocket() as ws:
                edge = uuid.uuid4()
                with anyio.CancelScope() as scope:
                    scope.cancel()
                    _ = await ws.submit_diagnostic(edge, "ARP_DUMP")
                assert scope.cancelled_caught
                transport.send_text.assert_not_awaited()
                with pytest.raises(VcoWebSocketTimeoutError):
                    _ = await ws.run_diagnostic(edge, "ARP_DUMP", timeout=0)
                transport.send_text.assert_awaited_once()


async def test_cancelled_borrower_leaves_shared_handshake_running() -> None:
    opening = asyncio.Event()
    joined = asyncio.Event()
    release = asyncio.Event()
    closed = asyncio.Event()

    async def session(_url: str) -> AsyncGenerator[AsyncMock]:
        opening.set()
        try:
            await release.wait()
            transport = AsyncMock()
            transport.receive_text.side_effect = messages_after_token()
            yield transport
        finally:
            closed.set()

    with mock_session(session):
        async with (
            asyncio.timeout(2),
            VcoClient("vco.example.net", "test-token") as client,
        ):
            ws = client.websocket()

            async def borrow() -> None:
                async with ws:
                    assert ws.connected

            async def join() -> None:
                await opening.wait()
                joined.set()
                await borrow()

            survivor = asyncio.create_task(join())
            async with anyio.create_task_group() as workers:
                workers.start_soon(borrow)
                await joined.wait()
                workers.cancel_scope.cancel()
            assert not closed.is_set()
            release.set()
            await survivor
            assert ws.connected
        assert closed.is_set()


async def test_last_borrower_cancellation_stops_reconnect_backoff() -> None:
    sleeping = asyncio.Event()
    stopped = asyncio.Event()
    opens = 0

    async def session(_url: str) -> AsyncGenerator[AsyncMock]:
        nonlocal opens
        opens += 1
        if opens > 1:
            raise OSError("reconnect failed")
        transport = AsyncMock()
        transport.receive_text.side_effect = [
            '{"token":"first"}',
            WebSocketDisconnect(),
        ]
        yield transport

    async def backoff(delay: float) -> None:
        assert delay > 0
        sleeping.set()
        try:
            await anyio.sleep_forever()
        finally:
            stopped.set()

    with (
        mock_session(session),
        patch("pyvelo.client.websocket.sleep", backoff),
    ):
        async with (
            asyncio.timeout(2),
            VcoClient("vco.example.net", "test-token") as client,
        ):

            async def borrow() -> None:
                async with client.websocket():
                    pytest.fail("disconnected session was handed to a borrower")

            async with anyio.create_task_group() as workers:
                workers.start_soon(borrow)
                await sleeping.wait()
                workers.cancel_scope.cancel()
            assert stopped.is_set()
            assert opens == 2


async def test_session_exit_error_during_close_is_quiet(
    caplog: pytest.LogCaptureFixture,
) -> None:
    async def session(_url: str) -> AsyncGenerator[AsyncMock]:
        transport = AsyncMock()
        transport.receive_text.side_effect = messages_after_token()
        try:
            yield transport
        finally:
            raise OSError("connection already closed")

    with mock_session(session):
        async with (
            VcoClient("vco.example.net", "test-token") as client,
            client.websocket(),
        ):
            await client.close_websocket()
    assert "WebSocket reader failed" not in caplog.text
