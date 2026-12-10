import asyncio
import json
import uuid
from typing import Any, cast, override

import httpx2
import pytest
from pyvelo.analytics._names import Lazy, Names, load_applications, load_segments
from pyvelo.analytics.analytics import Analytics
from pyvelo.client.exceptions import VcoOperationError
from pyvelo.testing import network_segment_wire

from ._replay import Replay, recording_document
from ._type_support import MockVcoClientFactory

APPS = "configuration/getApplications"
SEGMENTS = "enterprise/getEnterpriseNetworkSegments"


def _segments() -> list[dict[str, object]]:
    return [
        network_segment_wire(
            row["name"],
            row["data"]["segmentId"],
            object_id=row["id"],
            logical_id=uuid.UUID(row["logicalId"]),
            type_=row["type"],
        )
        for row in cast(
            "list[dict[str, Any]]",
            recording_document("segments", "flows_events")["result"],
        )
    ]


class Catalog(Replay):
    def __init__(self) -> None:
        super().__init__({APPS: "applications"}, folder="flows_events")

    @override
    def handler(self, request: httpx2.Request) -> httpx2.Response:
        body = cast("dict[str, Any]", json.loads(request.content))
        if body["method"] != SEGMENTS:
            return super().handler(request)
        self.requests.append(body)
        return httpx2.Response(
            200, json={"jsonrpc": "2.0", "id": body.get("id"), "result": _segments()}
        )


def _methods(replay: Replay) -> list[str]:
    return [body["method"] for body in replay.requests]


async def _analytics(
    mock_vco_client: MockVcoClientFactory,
) -> tuple[Analytics, Replay]:
    replay = Catalog()
    return Analytics(await mock_vco_client(replay.handler), enterprise_id=1), replay


async def _names(mock_vco_client: MockVcoClientFactory) -> Names:
    replay = Catalog()
    client = await mock_vco_client(replay.handler)
    apps, segments = await asyncio.gather(
        load_applications(client, 1), load_segments(client, 1)
    )
    return Names(ids=None, apps=apps, segments=segments)


async def test_names_load_each_resolver_once(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    analytics, replay = await _analytics(mock_vco_client)
    first, second = await asyncio.gather(
        analytics._names(apps=True),  # pyright: ignore[reportPrivateUsage]
        analytics._names(apps=True),  # pyright: ignore[reportPrivateUsage]
    )
    assert first.apps is second.apps
    assert first.segments is None
    assert first.ids is None
    assert _methods(replay) == [APPS]
    names = await analytics._names(segments=True)  # pyright: ignore[reportPrivateUsage]
    again = await analytics._names(apps=True, segments=True)  # pyright: ignore[reportPrivateUsage]
    assert names.segments is again.segments
    assert again.apps is first.apps
    assert _methods(replay) == [APPS, SEGMENTS]


async def test_failed_load_is_not_cached(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    replay = Catalog()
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

    analytics = Analytics(await mock_vco_client(handler), enterprise_id=1)
    with pytest.raises(VcoOperationError, match="catalog unavailable"):
        _ = await analytics._names(apps=True)  # pyright: ignore[reportPrivateUsage]
    names = await analytics._names(apps=True)  # pyright: ignore[reportPrivateUsage]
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
