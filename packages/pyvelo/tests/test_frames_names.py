import asyncio
import json
from typing import Any, cast

import anyio
import httpx2
import pytest
from pyvelo.client import VcoClient
from pyvelo.client.enums.metrics import BasicMetricViewBy
from pyvelo.client.exceptions import VcoOperationError
from pyvelo.core import ApiInterval
from pyvelo.core.identity import EdgeName
from pyvelo.frames._names import (
    Lazy,
    NameLookup,
    Names,
    load_applications,
    load_ids,
    load_segments,
)
from pyvelo.frames.reader import FrameReader
from pyvelo.testing import MockVcoClientFactory

from ._replay import Replay, recording_document

APPS = "configuration/getApplications"
SEGMENTS = "enterprise/getEnterpriseNetworkSegments"
EDGES = "enterprise/getEnterpriseEdges"
FLOWS = "metrics/getEnterpriseFlowMetrics"
ROUTES = {APPS: "applications", SEGMENTS: "segments"}


def _methods(replay: Replay) -> list[str]:
    return [body["method"] for body in replay.requests]


async def _reader(
    mock_vco_client: MockVcoClientFactory,
) -> tuple[FrameReader, Replay]:
    replay = Replay(ROUTES, folder="flows_events")
    return FrameReader(await mock_vco_client(replay.handler), enterprise_id=1), replay


async def _names(mock_vco_client: MockVcoClientFactory) -> Names:
    replay = Replay(ROUTES, folder="flows_events")
    client = await mock_vco_client(replay.handler)
    apps, segments = await asyncio.gather(
        load_applications(client, 1), load_segments(client, 1)
    )
    return Names(ids=None, apps=apps, segments=segments)


async def test_names_load_each_resolver_once(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    reader, replay = await _reader(mock_vco_client)
    first, second = await asyncio.gather(
        reader._names("apps"),  # pyright: ignore[reportPrivateUsage]
        reader._names("apps"),  # pyright: ignore[reportPrivateUsage]
    )
    assert first.apps is second.apps
    assert first.segments is None
    assert first.ids is None
    assert _methods(replay) == [APPS]
    names = await reader._names("segments")  # pyright: ignore[reportPrivateUsage]
    again = await reader._names("apps", "segments")  # pyright: ignore[reportPrivateUsage]
    assert names.segments is again.segments
    assert again.apps is first.apps
    assert _methods(replay) == [APPS, SEGMENTS]


async def test_failed_load_is_not_cached(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    replay = Replay(ROUTES, folder="flows_events")
    answers: list[str] = []

    def handler(request: httpx2.Request) -> httpx2.Response:
        body = cast("dict[str, Any]", json.loads(request.content))
        answers.append(body["method"])
        if len(answers) == 1:
            return httpx2.Response(
                200,
                json={
                    "jsonrpc": "2.0",
                    "id": body.get("id"),
                    "error": {"code": -32603, "message": "catalog unavailable"},
                },
            )
        return replay.handler(request)

    reader = FrameReader(await mock_vco_client(handler), enterprise_id=1)
    with pytest.raises(VcoOperationError, match="catalog unavailable"):
        _ = await reader._names("apps")  # pyright: ignore[reportPrivateUsage]
    names = await reader._names("apps")  # pyright: ignore[reportPrivateUsage]
    assert names.app(4094) is not None
    assert answers == [APPS, APPS]


async def test_lazy_loads_once_and_retries_a_failure() -> None:
    calls: list[int] = []

    async def load() -> int:
        calls.append(1)
        await asyncio.sleep(0)
        if len(calls) == 1:
            raise RuntimeError("first load fails")
        return len(calls)

    lazy = Lazy(load)
    with pytest.raises(RuntimeError, match="first load fails"):
        _ = await lazy.get()
    assert await asyncio.gather(lazy.get(), lazy.get()) == [2, 2]
    assert len(calls) == 2


async def test_unknown_app_warns_once(mock_vco_client: MockVcoClientFactory) -> None:
    names = await _names(mock_vco_client)
    assert names.app(9999) is None
    assert names.app(9999) is None
    assert names.warnings == ["app 9999 not in the application catalog"]


async def test_names_resolve_known_ids(mock_vco_client: MockVcoClientFactory) -> None:
    names = await _names(mock_vco_client)
    app = names.app(4094)
    assert app is not None
    assert (app.name, app.category) == ("SD-WAN Control", "SD-WAN")
    assert names.category(20) == "SD-WAN"
    segment = names.segment(2)
    assert segment is not None
    assert segment.name == "segment-1"
    assert names.warnings == []


async def test_unknown_category_and_segment_warn_once(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    names = await _names(mock_vco_client)
    assert names.category(99) is None
    assert names.category(99) is None
    assert names.segment(42) is None
    assert names.segment(42) is None
    assert names.warnings == [
        "category 99 not in the application catalog",
        "segment 42 not found",
    ]


def test_names_without_resolvers_answer_none() -> None:
    names = Names(ids=None, apps=None, segments=None)
    assert names.app(1) is None
    assert names.category(1) is None
    assert names.segment(0) is None
    assert names.edge("e0000004-0004-4000-8000-000000000004") is None
    assert names.link_by_id(1) is None
    assert names.warnings == []


async def test_unknown_edge_and_link_warn_once(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    replay = Replay({"enterprise/getEnterpriseEdges": "edges"}, folder="flows_events")
    ids = await load_ids(await mock_vco_client(replay.handler), 1)
    names = Names(ids=ids, apps=None, segments=None)
    edge = "e0000099-0099-4000-8000-000000000099"
    link = "00000099-0099-4000-8000-000000000099"
    for _ in range(2):
        assert names.edge(edge) is None
        assert names.link(link) is None
        assert names.edge("not-a-uuid") is None
        assert names.edge_by_id(999999) is None
        assert names.link_by_id(999999) is None
    assert names.warnings == [
        f"edge logical ID {edge} not found; edge_id left null",
        f"link internal ID {link} not found; link_id left null",
        "edge logical ID not-a-uuid not found; edge_id left null",
        "edge 999999 not found",
        "link 999999 not found",
    ]


async def test_refresh_names_reloads_edges_added_since_the_first_lookup(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    replay = Replay(
        {FLOWS: "ent_edgeLogicalId", EDGES: "edges", APPS: "applications"},
        folder="flows_events",
    )
    document = recording_document("ent_edgeLogicalId", "flows_events")
    added = document["result"][0]["edgeLogicalId"]
    on_vco = False

    def handler(request: httpx2.Request) -> httpx2.Response:
        response = replay.handler(request)
        if on_vco or replay.requests[-1]["method"] != EDGES:
            return response
        body = cast("dict[str, Any]", response.json())
        data = body["result"]["data"]
        body["result"]["data"] = [e for e in data if e["logicalId"] != added]
        return httpx2.Response(200, json=body)

    reader = FrameReader(await mock_vco_client(handler), enterprise_id=1)
    interval = ApiInterval.model_validate(document["params"]["interval"])

    async def names_by_logical_id() -> dict[str, str | None]:
        frame = await reader.get_enterprise_flow_metrics(
            interval, BasicMetricViewBy.EDGE_LOGICAL_ID
        )
        rows = frame.to_polars().select("edge_logical_id", "edge_name").rows()
        return dict(rows)

    def edge_requests() -> int:
        return _methods(replay).count(EDGES)

    assert (await names_by_logical_id())[added] is None
    one_load = edge_requests()
    on_vco = True
    assert (await names_by_logical_id())[added] is None
    assert edge_requests() == one_load
    reader.refresh_names()
    name = (await names_by_logical_id())[added]
    assert name is not None
    assert edge_requests() == 2 * one_load
    ids = await reader._ids()  # pyright: ignore[reportPrivateUsage]
    edge = ids.find(EdgeName(name))
    assert edge is not None
    assert str(edge.logical_id) == added


async def test_refresh_names_before_any_load_loads_each_once(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    reader, replay = await _reader(mock_vco_client)
    reader.refresh_names()
    reader.refresh_names()
    _ = await reader._names("apps", "segments")  # pyright: ignore[reportPrivateUsage]
    assert sorted(_methods(replay)) == [APPS, SEGMENTS]


async def test_lazy_reset_during_a_load_keeps_its_callers_answered() -> None:
    started = asyncio.Event()
    release = asyncio.Event()
    calls: list[int] = []

    async def load() -> int:
        calls.append(1)
        started.set()
        _ = await release.wait()
        return len(calls)

    lazy = Lazy(load)
    async with asyncio.timeout(5):
        first = asyncio.create_task(lazy.get())
        _ = await started.wait()
        lazy.reset()
        second = asyncio.create_task(lazy.get())
        release.set()
        assert await asyncio.gather(first, second) == [1, 1]
        lazy.reset()
        assert await lazy.get() == 2


async def test_lazy_retries_after_cancelled_owner_and_waiter() -> None:
    started = asyncio.Event()
    waiting = asyncio.Event()

    async def load() -> int:
        if not started.is_set():
            started.set()
            await anyio.sleep_forever()
        return 42

    lazy = Lazy(load)

    async def wait_for_load() -> None:
        waiting.set()
        _ = await lazy.get()

    async with asyncio.timeout(2):
        owner = asyncio.create_task(lazy.get())
        await started.wait()
        async with anyio.create_task_group() as group:
            group.start_soon(wait_for_load)
            await waiting.wait()
            group.cancel_scope.cancel()
        _ = owner.cancel()
        with pytest.raises(asyncio.CancelledError):
            _ = await owner
        assert await lazy.get() == 42


@pytest.mark.parametrize("lookups", [("apps", "segments"), ("edges_links",)])
@pytest.mark.parametrize("failure", [httpx2.ReadTimeout, asyncio.CancelledError])
async def test_failed_resolver_joins_its_sibling_before_returning(
    lookups: tuple[NameLookup, ...],
    failure: type[httpx2.ReadTimeout | asyncio.CancelledError],
) -> None:
    started = asyncio.Event()
    closed = asyncio.Event()
    error = failure("resolver unavailable")

    async def handler(_request: httpx2.Request) -> httpx2.Response:
        if started.is_set():
            raise error
        started.set()
        try:
            await anyio.sleep_forever()
            raise AssertionError
        finally:
            closed.set()

    async with (
        asyncio.timeout(2),
        VcoClient(
            "vco.example.net", "test-token", transport=httpx2.MockTransport(handler)
        ) as client,
    ):
        reader = FrameReader(client, enterprise_id=1)
        with pytest.raises(failure) as raised:
            _ = await reader._names(*lookups)  # pyright: ignore[reportPrivateUsage]
        if isinstance(error, httpx2.ReadTimeout):
            assert raised.value is error
        assert closed.is_set()


async def test_resolver_raises_first_error_when_sibling_cleanup_fails() -> None:
    ready = asyncio.Event()
    first = httpx2.ReadTimeout("first lookup failed")
    second = httpx2.ConnectError("second lookup failed")

    async def handler(_request: httpx2.Request) -> httpx2.Response:
        if ready.is_set():
            raise second
        ready.set()
        try:
            await anyio.sleep_forever()
        except asyncio.CancelledError as exc:
            raise first from exc
        raise AssertionError

    async with (
        asyncio.timeout(2),
        VcoClient(
            "vco.example.net", "test-token", transport=httpx2.MockTransport(handler)
        ) as client,
    ):
        reader = FrameReader(client, enterprise_id=1)
        with pytest.raises(httpx2.ConnectError) as raised:
            _ = await reader._names("apps", "segments")  # pyright: ignore[reportPrivateUsage]
        assert raised.value is second
        group = raised.value.__context__
        assert isinstance(group, ExceptionGroup)
        assert set(group.exceptions) == {first, second}
