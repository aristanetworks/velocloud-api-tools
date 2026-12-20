"""Whole-read cancellation and deadline tests across shared client paths."""

import asyncio
import json
import uuid
from datetime import UTC, datetime, timedelta
from typing import Never, Self, override
from unittest.mock import AsyncMock, patch

import anyio
import httpx2
import pytest
from pyvelo.client import RequestObservation, VcoClient, VcoClientNotInitializedError
from pyvelo.client.schemas.event import GetEnterpriseEvents
from pyvelo.core import ApiInterval, VcoModel
from pyvelo.frames import FrameReader

_HOST = "vco.example.net"
_TOKEN = "test-token"
_START = datetime(2026, 1, 1, tzinfo=UTC)
_WINDOW = ApiInterval(start=_START, end=_START + timedelta(hours=1))


class _Value(VcoModel):
    value: int = 1


async def _read(client: VcoClient) -> _Value:
    return await client.portal("test/get", _Value(), _Value)


async def _stall(_request: httpx2.Request) -> Never:
    await asyncio.Event().wait()
    raise AssertionError


async def test_cancelled_scope_prevents_dispatch() -> None:
    handler = AsyncMock()
    async with VcoClient(
        _HOST, _TOKEN, transport=httpx2.MockTransport(handler)
    ) as client:
        with anyio.CancelScope() as scope:
            scope.cancel()
            _ = await _read(client)
        assert scope.cancelled_caught
        handler.assert_not_called()


async def test_group_cancellation_interrupts_429_sleep_and_releases_permit() -> None:
    sent = asyncio.Event()
    observed: list[RequestObservation] = []

    def handler(request: httpx2.Request) -> httpx2.Response:
        assert request.extensions["timeout"]["connect"] == 8
        if not sent.is_set():
            sent.set()
            return httpx2.Response(429, headers={"Retry-After": "120"})
        return httpx2.Response(200, json={"result": {"value": 2}})

    async with VcoClient(
        _HOST,
        _TOKEN,
        timeout=8,
        max_concurrent_requests=1,
        request_observer=observed.append,
        transport=httpx2.MockTransport(handler),
    ) as client:
        async with asyncio.timeout(2):
            async with anyio.create_task_group() as workers:
                workers.start_soon(_read, client)
                await sent.wait()
                workers.cancel_scope.cancel()
            assert [(r.http_attempts, r.outcome) for r in observed] == [(1, "canceled")]
            assert (await _read(client)).value == 2


async def test_deadline_includes_wait_for_concurrency_and_is_task_local() -> None:
    started = asyncio.Event()
    release = asyncio.Event()

    async def handler(_request: httpx2.Request) -> httpx2.Response:
        started.set()
        await release.wait()
        return httpx2.Response(200, json={"result": {}})

    async with VcoClient(
        _HOST,
        _TOKEN,
        transport=httpx2.MockTransport(handler),
        max_concurrent_requests=1,
    ) as client:
        first = asyncio.create_task(_read(client))
        await started.wait()
        with pytest.raises(TimeoutError):
            async with asyncio.timeout(0.03), asyncio.timeout(30):
                _ = await _read(client)
        release.set()
        assert await first == await _read(client)


async def test_native_and_anyio_deadlines_propagate() -> None:
    async with VcoClient(
        _HOST, _TOKEN, transport=httpx2.MockTransport(_stall)
    ) as client:
        with pytest.raises(TimeoutError):
            async with asyncio.timeout_at(asyncio.get_running_loop().time() + 0.02):
                _ = await _read(client)
        with pytest.raises(TimeoutError), anyio.fail_after(0.02):
            _ = await _read(client)
        await asyncio.sleep(0)
        task = asyncio.current_task()
        assert task is not None
        assert not task.cancelling()


@pytest.mark.parametrize("mode", ["paged", "frame", "poll"])
async def test_cancel_stalled_read_without_returning_partial_data(mode: str) -> None:
    stalled = asyncio.Event()
    closed = asyncio.Event()
    calls = 0

    async def handler(request: httpx2.Request) -> httpx2.Response:
        nonlocal calls
        calls += 1
        if mode == "paged" and calls == 1:
            return httpx2.Response(
                200,
                json={
                    "result": {
                        "data": [],
                        "metaData": {
                            "limit": 2,
                            "more": True,
                            "nextPageLink": "second",
                        },
                    }
                },
            )
        if (
            mode == "frame"
            and json.loads(request.content)["method"] == "event/getEnterpriseEvents"
        ):
            return httpx2.Response(
                200,
                json={
                    "result": {"data": [], "metaData": {"limit": 2048, "more": False}}
                },
            )
        stalled.set()
        try:
            return await _stall(request)
        finally:
            closed.set()

    async with VcoClient(
        _HOST, _TOKEN, transport=httpx2.MockTransport(handler)
    ) as client:

        async def run() -> None:
            if mode == "paged":
                _ = await client.event.get_enterprise_events.send(
                    GetEnterpriseEvents(enterprise_id=1)
                )
            elif mode == "frame":
                _ = await FrameReader(client, enterprise_id=1).collect_events(_WINDOW)
            else:
                _ = await client.event.poll_events(enterprise_id=1, start=_START)

        async with asyncio.timeout(2), anyio.create_task_group() as workers:
            workers.start_soon(run)
            await stalled.wait()
            workers.cancel_scope.cancel()
        assert closed.is_set()
        assert mode != "paged" or calls == 2


async def test_native_task_cancellation_propagates() -> None:
    started = asyncio.Event()
    async with VcoClient(
        _HOST, _TOKEN, transport=httpx2.MockTransport(_stall)
    ) as client:

        async def run() -> None:
            async with asyncio.timeout(60):
                started.set()
                _ = await _read(client)

        before = asyncio.all_tasks()
        task = asyncio.create_task(run())
        await started.wait()
        _ = task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert asyncio.all_tasks() <= before


async def test_caller_cancels_idle_stream() -> None:
    async with VcoClient(
        _HOST, _TOKEN, transport=httpx2.MockTransport(_stall)
    ) as client:
        stream = client.event.stream_events(1)
        first = await anext(stream)
        assert not first.events
        async with asyncio.timeout(2):
            with anyio.CancelScope() as scope:
                _ = asyncio.get_running_loop().call_soon(scope.cancel)
                _ = await anext(stream)
            assert scope.cancelled_caught


@pytest.mark.parametrize("mode", ["get", "collect", "poll"])
async def test_connection_timeout_stops_event_probes(mode: str) -> None:
    calls = 0

    def handler(request: httpx2.Request) -> Never:
        nonlocal calls
        calls += 1
        raise httpx2.ConnectTimeout("connection timed out", request=request)

    async with VcoClient(
        _HOST, _TOKEN, transport=httpx2.MockTransport(handler)
    ) as client:

        async def run() -> None:
            if mode == "get":
                _ = await client.event.get_enterprise_events.send(
                    GetEnterpriseEvents(enterprise_id=1)
                )
            elif mode == "collect":
                _ = await FrameReader(client, enterprise_id=1).collect_events(_WINDOW)
            else:
                _ = await client.event.poll_events(enterprise_id=1, start=_START)

        with pytest.raises(httpx2.ConnectTimeout):
            await run()
        assert calls == 1


@pytest.mark.parametrize("caller", ["asyncio", "anyio"])
async def test_cancelling_read_closes_stalled_tls_connection(caller: str) -> None:
    accepted: asyncio.Future[tuple[asyncio.StreamReader, asyncio.StreamWriter]] = (
        asyncio.Future()
    )

    def connected(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        accepted.set_result((reader, writer))

    server = await asyncio.start_server(connected, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    try:
        async with (
            asyncio.timeout(3),
            VcoClient(f"127.0.0.1:{port}", _TOKEN) as client,
        ):

            async def wait_for_handshake() -> None:
                reader, _ = await accepted
                assert await reader.read(4096)  # Deliberately leave TLS unanswered.

            if caller == "asyncio":
                task = asyncio.create_task(_read(client))
                await wait_for_handshake()
                _ = task.cancel()
                with pytest.raises(asyncio.CancelledError):
                    _ = await task
            else:
                async with anyio.create_task_group() as workers:
                    workers.start_soon(_read, client)
                    await wait_for_handshake()
                    workers.cancel_scope.cancel()
            reader, _ = accepted.result()
            _ = await reader.read()  # EOF while the client is still open.
    finally:
        server.close()
        if accepted.done() and not accepted.cancelled():
            _, writer = accepted.result()
            writer.close()
        await server.wait_closed()


@pytest.mark.parametrize("submitted", [True, False])
async def test_websocket_cancellation_forgets_pending_reply_without_retry(
    *, submitted: bool
) -> None:
    edge = uuid.uuid4()
    async with VcoClient(_HOST, _TOKEN) as client:
        ws = client.websocket()
        send = AsyncMock()
        with (
            patch.object(ws, "_send", send),
            patch.object(ws, "_pending", {}) as replies,
            patch.object(ws, "_recent_sends", []) as sends,
        ):

            async def run() -> None:
                if submitted:
                    pending = await ws.submit_diagnostic(
                        edge, "ARP_DUMP", max_retries=2
                    )
                    _ = await pending
                else:
                    _ = await ws.run_diagnostic(edge, "ARP_DUMP", max_retries=2)

            async with asyncio.timeout(2):
                with anyio.CancelScope() as scope:
                    _ = asyncio.get_running_loop().call_soon(scope.cancel)
                    await run()
                assert scope.cancelled_caught
            send.assert_awaited_once()
            assert not replies
            assert not sends


async def test_native_timeout_includes_local_rate_limit() -> None:
    sent: list[httpx2.Request] = []

    def handler(request: httpx2.Request) -> httpx2.Response:
        sent.append(request)
        return httpx2.Response(200, json={"result": {}})

    async with VcoClient(
        _HOST,
        _TOKEN,
        max_requests_per_window=1,
        transport=httpx2.MockTransport(handler),
    ) as client:
        _ = await _read(client)
        with pytest.raises(TimeoutError):
            async with asyncio.timeout(0.05):
                _ = await _read(client)
        assert len(sent) == 1


async def test_caller_cancels_concurrent_event_slices() -> None:
    # The month boundary requires a sweep for late arrivals alongside the page.
    end = datetime(2025, 2, 1, tzinfo=UTC)
    interval = ApiInterval(start=end - timedelta(hours=1), end=end)
    stalled = asyncio.Event()
    blocked = 0
    closed = 0

    async def handler(request: httpx2.Request) -> httpx2.Response:
        nonlocal blocked, closed
        blocked += 1
        if blocked == 2:
            stalled.set()
        try:
            return await _stall(request)
        finally:
            closed += 1

    async with (
        asyncio.timeout(2),
        VcoClient(_HOST, _TOKEN, transport=httpx2.MockTransport(handler)) as client,
    ):
        with patch.object(client.event, "_event_age_bracket", return_value=None):
            async with anyio.create_task_group() as workers:
                workers.start_soon(client.event.read_enterprise_events, 1, interval)
                await stalled.wait()
                workers.cancel_scope.cancel()
        assert blocked == 2
        assert closed == 2


def test_rate_limited_client_constructed_before_loop() -> None:
    def handler(_request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(200, json={"result": {}})

    client = VcoClient(
        _HOST,
        _TOKEN,
        max_requests_per_window=1,
        max_concurrent_requests=1,
        transport=httpx2.MockTransport(handler),
    )

    async def read() -> None:
        async with client:
            assert await _read(client) == _Value()

    asyncio.run(read())


async def test_group_cancellation_during_rate_sleep_preserves_window() -> None:
    sleeping = asyncio.Event()
    observed: list[RequestObservation] = []

    async def sleep(delay: float) -> None:
        assert delay > 0
        if not sleeping.is_set():
            sleeping.set()
            await anyio.sleep_forever()

    def handler(_request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(200, json={"result": {}})

    async with (
        asyncio.timeout(2),
        VcoClient(
            _HOST,
            _TOKEN,
            max_requests_per_window=1,
            max_concurrent_requests=1,
            request_observer=observed.append,
            transport=httpx2.MockTransport(handler),
        ) as client,
    ):
        _ = await _read(client)
        with patch("pyvelo.client.vco_client.sleep", side_effect=sleep) as wait:
            async with anyio.create_task_group() as workers:
                workers.start_soon(_read, client)
                await sleeping.wait()
                workers.cancel_scope.cancel()
            assert await _read(client) == _Value()
            assert wait.await_count == 2
    assert [(r.http_attempts, r.outcome) for r in observed] == [
        (1, "http_response"),
        (0, "canceled"),
        (1, "http_response"),
    ]


async def test_nested_request_can_use_a_second_permit_in_the_same_task() -> None:
    calls = 0

    async def handler(_request: httpx2.Request) -> httpx2.Response:
        nonlocal calls
        calls += 1
        if calls == 1:
            assert await _read(client) == _Value()
        return httpx2.Response(200, json={"result": {}})

    async with (
        asyncio.timeout(2),
        VcoClient(
            _HOST,
            _TOKEN,
            max_concurrent_requests=2,
            transport=httpx2.MockTransport(handler),
        ) as client,
    ):
        _ = await _read(client)
        assert calls == 2


async def test_cancellation_at_permit_handoff_returns_the_permit() -> None:
    started = asyncio.Event()
    release = asyncio.Event()
    observed: list[RequestObservation] = []

    async def handler(_request: httpx2.Request) -> httpx2.Response:
        started.set()
        await release.wait()
        return httpx2.Response(200, json={"result": {}})

    def observe(record: RequestObservation) -> None:
        observed.append(record)
        if len(observed) == 1:
            # The owner just released its permit but the waiter has not resumed.
            _ = waiter.cancel()

    async def queued_read(client: VcoClient) -> _Value:
        release.set()
        return await _read(client)

    async with (
        asyncio.timeout(2),
        VcoClient(
            _HOST,
            _TOKEN,
            max_concurrent_requests=1,
            request_observer=observe,
            transport=httpx2.MockTransport(handler),
        ) as client,
    ):
        owner = asyncio.create_task(_read(client))
        await started.wait()
        waiter = asyncio.create_task(queued_read(client))
        _ = await owner
        with pytest.raises(asyncio.CancelledError):
            _ = await waiter
        assert await _read(client) == _Value()
    assert [(r.http_attempts, r.outcome) for r in observed] == [
        (1, "http_response"),
        (0, "canceled"),
        (1, "http_response"),
    ]


async def test_zero_request_limit_waits_until_group_cancellation() -> None:
    started = asyncio.Event()
    handler = AsyncMock()
    observed: list[RequestObservation] = []

    async def read(client: VcoClient) -> None:
        started.set()
        _ = await _read(client)

    async with (
        asyncio.timeout(2),
        VcoClient(
            _HOST,
            _TOKEN,
            max_concurrent_requests=0,
            request_observer=observed.append,
            transport=httpx2.MockTransport(handler),
        ) as client,
        anyio.create_task_group() as workers,
    ):
        workers.start_soon(read, client)
        await started.wait()
        workers.cancel_scope.cancel()
    handler.assert_not_called()
    assert [(r.http_attempts, r.outcome) for r in observed] == [(0, "canceled")]


async def test_anyio_deadline_allows_transport_cleanup() -> None:
    closed = asyncio.Event()

    class Transport(httpx2.AsyncBaseTransport):
        @override
        async def aclose(self) -> None:
            await anyio.lowlevel.checkpoint()
            closed.set()

    client = VcoClient(_HOST, _TOKEN, transport=Transport())
    with pytest.raises(TimeoutError), anyio.fail_after(0):
        async with client:
            await anyio.lowlevel.checkpoint()
    assert closed.is_set()
    with pytest.raises(VcoClientNotInitializedError):
        _ = await _read(client)


async def test_cancel_during_websocket_close_still_exits_http() -> None:
    closing = asyncio.Event()
    transport = httpx2.MockTransport(_stall)
    client = VcoClient(_HOST, _TOKEN, transport=transport)

    async def stall_close() -> None:
        closing.set()
        await anyio.sleep_forever()

    async def run() -> None:
        async with client:
            pass

    with (
        patch.object(client, "close_websocket", stall_close),
        patch.object(transport, "aclose") as close,
    ):
        async with asyncio.timeout(2):
            task = asyncio.create_task(run())
            await closing.wait()
            _ = task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
        close.assert_awaited_once()
    with pytest.raises(VcoClientNotInitializedError):
        _ = await _read(client)


async def test_failed_transport_close_detaches_http_client() -> None:
    transport = httpx2.MockTransport(_stall)
    client = VcoClient(_HOST, _TOKEN, transport=transport)
    error = OSError("transport close failed")
    with (
        patch.object(transport, "aclose", side_effect=error),
        pytest.raises(OSError, match="transport close failed") as raised,
    ):
        async with client:
            pass
    assert raised.value is error
    with pytest.raises(VcoClientNotInitializedError):
        _ = await _read(client)


async def test_transport_can_exit_its_own_cancel_scope() -> None:
    scope = anyio.CancelScope()

    class ScopedTransport(httpx2.AsyncBaseTransport):
        @override
        async def __aenter__(self) -> Self:
            _ = scope.__enter__()
            return self

        @override
        async def aclose(self) -> None:
            _ = scope.__exit__(None, None, None)

    with anyio.CancelScope() as outer:
        async with VcoClient(_HOST, _TOKEN, transport=ScopedTransport()):
            outer.cancel()
    assert outer.cancelled_caught


async def test_caller_can_cancel_a_stalled_transport_close() -> None:
    transport = httpx2.MockTransport(_stall)
    client = VcoClient(_HOST, _TOKEN, transport=transport)

    async def stall() -> None:
        scope.cancel()
        await anyio.sleep_forever()

    async with asyncio.timeout(2):
        with anyio.CancelScope() as scope, patch.object(transport, "aclose", stall):
            async with client:
                pass
        assert scope.cancelled_caught
    with pytest.raises(VcoClientNotInitializedError):
        _ = await _read(client)


async def test_explicit_http_transport_gets_a_shield_on_cancelled_exit() -> None:
    transport = httpx2.AsyncHTTPTransport(retries=2)
    client = VcoClient(_HOST, _TOKEN, transport=transport)
    closed = asyncio.Event()

    async def close(*_args: object) -> None:
        await anyio.lowlevel.checkpoint()
        await transport.aclose()
        closed.set()

    with (
        patch.object(httpx2.AsyncHTTPTransport, "__aexit__", close),
        anyio.CancelScope() as scope,
    ):
        async with client:
            scope.cancel()
            await anyio.lowlevel.checkpoint()
    assert scope.cancelled_caught
    assert closed.is_set()


async def test_stalled_shielded_http_close_preserves_caller_cancellation() -> None:
    transport = httpx2.MockTransport(_stall)
    client = VcoClient(_HOST, _TOKEN, transport=transport)
    stopped = asyncio.Event()

    async def stall() -> None:
        try:
            await anyio.sleep_forever()
        finally:
            stopped.set()

    async with asyncio.timeout(2):
        with (
            patch.object(transport, "aclose", stall),
            patch("pyvelo.client.protocol._CANCELLED_CLOSE_TIMEOUT", 0),
            anyio.CancelScope() as scope,
        ):
            async with client:
                scope.cancel()
                await anyio.lowlevel.checkpoint()
        assert scope.cancelled_caught
        assert stopped.is_set()


async def test_collect_events_preserves_multiple_slice_failures() -> None:
    # A month boundary starts both the page read and a late-arrival sweep.
    end = datetime(2025, 2, 1, tzinfo=UTC)
    interval = ApiInterval(start=end - timedelta(hours=1), end=end)
    ready = asyncio.Event()

    async def handler(request: httpx2.Request) -> Never:
        if ready.is_set():
            raise httpx2.ReadTimeout("second request", request=request)
        ready.set()
        try:
            return await _stall(request)
        except asyncio.CancelledError as exc:
            raise httpx2.ReadTimeout("first request", request=request) from exc

    async with (
        asyncio.timeout(2),
        VcoClient(_HOST, _TOKEN, transport=httpx2.MockTransport(handler)) as client,
    ):
        reader = FrameReader(client, enterprise_id=1)
        with (
            patch.object(client.event, "_event_age_bracket", return_value=None),
            pytest.raises(ExceptionGroup) as raised,
        ):
            _ = await reader.collect_events(interval)
        assert {str(error) for error in raised.value.exceptions} == {
            "first request",
            "second request",
        }
