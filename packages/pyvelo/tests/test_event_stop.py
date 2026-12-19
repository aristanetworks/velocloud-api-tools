"""Cooperative shutdown of one poll or a continuous stream."""

import asyncio
import json
from datetime import UTC, datetime, timedelta

import httpx2
import pytest
from event_poll_vco import PollVco
from event_rows import EventsVco, event_item, event_wire
from pyvelo.client import VcoClient
from pyvelo.testing import MockVcoClientFactory

_NOW = datetime(2026, 12, 1, 12, tzinfo=UTC)
_START = _NOW - timedelta(minutes=5)


async def test_pre_set_stop_starts_no_reads(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    vco = PollVco(now=_NOW)
    client = await mock_vco_client(vco.handler)
    stop = asyncio.Event()
    stop.set()
    assert await client.poll_events(enterprise_id=7, start=_START, stop=stop) is None
    async with asyncio.timeout(2):
        assert [b async for b in client.stream_events(7, start=_START, stop=stop)] == []
    assert not vco.requests


@pytest.mark.parametrize("during_wait", [False, True])
async def test_stop_after_yield_or_during_sleep_finishes_without_another_poll(
    mock_vco_client: MockVcoClientFactory, *, during_wait: bool
) -> None:
    vco = PollVco(now=_NOW)
    client = await mock_vco_client(vco.handler)
    stop = asyncio.Event()
    stream = client.stream_events(7, stop=stop)
    first = await anext(stream)
    assert first.events == ()
    if during_wait:
        _ = asyncio.get_running_loop().call_soon(stop.set)
    else:
        stop.set()
    async with asyncio.timeout(2):
        assert await anext(stream, None) is None
    assert not vco.requests


@pytest.mark.parametrize("streaming", [False, True], ids=["poll", "stream"])
@pytest.mark.parametrize("recovering", [False, True], ids=["live", "history"])
async def test_stop_interrupts_reads_and_leaves_the_checkpoint_replayable(
    monkeypatch: pytest.MonkeyPatch, *, recovering: bool, streaming: bool
) -> None:
    vco = PollVco(now=_START)
    monkeypatch.setattr("pyvelo.client.operations.event.utc_now", vco.clock)
    row = event_item(created=_START, event_time=_START)
    vco.add(row)
    history = EventsVco(
        [event_wire(created=_START, event_time=_START, logical_id=row.logical_id)]
    )
    stop = asyncio.Event()
    cleanup = asyncio.Event()

    async def handler(request: httpx2.Request) -> httpx2.Response:
        body = json.loads(request.content)
        listed = body["method"] == "event/getEnterpriseEventsList"
        live = not listed and any(
            r["field"] == "id" for r in body["params"]["filter"]["rules"]
        )
        if not stop.is_set() and (listed if recovering else live):
            stop.set()
            try:
                await asyncio.Event().wait()
            finally:
                await asyncio.sleep(0)
                cleanup.set()
        return history.handler(request) if recovering else vco.handler(request)

    async with VcoClient(
        "vco.example.net", "test-token", transport=httpx2.MockTransport(handler)
    ) as client:
        initial = await client.poll_events(enterprise_id=7, start=_START)
        vco.now = _NOW + timedelta(days=40 if recovering else 0)
        async with asyncio.timeout(2):
            if streaming:
                stream = client.stream_events(cursor=initial.cursor, stop=stop)
                assert await anext(stream, None) is None
            else:
                assert await client.poll_events(initial.cursor, stop=stop) is None
        assert cleanup.is_set()
        resumed = await client.poll_events(initial.cursor, stop=asyncio.Event())
        assert resumed is not None
        assert [event.logical_id for event in resumed.events] == [row.logical_id]


async def test_external_cancellation_still_propagates_and_closes_the_read() -> None:
    started = asyncio.Event()
    finished = asyncio.Event()

    async def handler(_request: httpx2.Request) -> httpx2.Response:
        started.set()
        try:
            await asyncio.Event().wait()
        finally:
            finished.set()
        raise AssertionError

    async with VcoClient(
        "vco.example.net", "test-token", transport=httpx2.MockTransport(handler)
    ) as client:
        async with asyncio.timeout(2):
            poll = asyncio.create_task(
                client.poll_events(start=_START, stop=asyncio.Event())
            )
            await started.wait()
            _ = poll.cancel()
            with pytest.raises(asyncio.CancelledError):
                await poll
        assert finished.is_set()
