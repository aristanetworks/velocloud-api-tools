"""Count actual HTTP attempts and waits without changing source retry policy."""

import asyncio
import json
import os
import stat
from collections.abc import AsyncGenerator, Awaitable, Callable
from contextlib import asynccontextmanager
from dataclasses import asdict
from pathlib import Path
from typing import Literal, TypedDict, Unpack, cast
from unittest.mock import patch

import httpx2
import pytest
from pydantic import ValidationError
from pyvelo.client import RequestObservation, RequestObserver, VcoClient
from pyvelo.client.enums.edge import (
    GetEdgesWith,
    GetEdgeWith,
    GetEnterpriseEdgeListWith,
)
from pyvelo.client.exceptions import (
    VcoClientNotInitializedError,
    VcoHttpError,
    VcoOperationError,
    VcoRateLimitError,
)
from pyvelo.client.protocol import Exchange, VcoClientProtocol
from pyvelo.client.schemas.edge import EnableEdgeHub, GetEdge
from pyvelo.client.schemas.enterprise import (
    EnterpriseServiceFields,
    GetEnterpriseEdgeList,
    GetEnterpriseEdges,
    UpdateEnterpriseService,
)
from pyvelo.client.schemas.enterprise_proxy import GetEnterpriseProxyProperty
from pyvelo.core import PaginatedVcoModel, VcoModel

from ._type_support import parse_json_object


class Request(VcoModel):
    enterprise_id: int = 42


class PageRequest(PaginatedVcoModel):
    enterprise_id: int = 42


class Result(VcoModel):
    value: int


class ClientOptions(TypedDict, total=False):
    max_retries: int
    max_concurrent_requests: int | None
    max_requests_per_window: int | None


@asynccontextmanager
async def observed_client(
    handler: Callable[[httpx2.Request], httpx2.Response],
    observer: RequestObserver,
    **options: Unpack[ClientOptions],
) -> AsyncGenerator[VcoClient]:
    yield VcoClient(
        "example.test",
        "private-token",
        request_observer=observer,
        transport=httpx2.MockTransport(handler),
        **options,
    )


async def test_retry_after_and_limiter_waits_match_actual_attempts() -> None:
    clock: list[float] = [0.0]
    sleeps: list[float] = []
    records: list[RequestObservation] = []
    calls: list[httpx2.Request] = []

    def handle(request: httpx2.Request) -> httpx2.Response:
        calls.append(request)
        clock[0] += 0.2
        if len(calls) == 1:
            return httpx2.Response(429, headers={"Retry-After": "2.5"})
        return httpx2.Response(200, json={"result": {"value": 1}})

    async def sleep(seconds: float) -> None:
        sleeps.append(seconds)
        clock[0] += seconds

    with (
        patch("pyvelo.client.vco_client.time.monotonic", side_effect=lambda: clock[0]),
        patch("pyvelo.client.vco_client.asyncio.sleep", side_effect=sleep),
    ):
        async with observed_client(
            handle, records.append, max_requests_per_window=1
        ) as client:
            assert (await client.portal("test/get", Request(), Result)).value == 1
    record = records[0]
    assert len(records) == 1
    assert len(calls) == record.http_attempts == 2
    assert record.http_429_count == 1
    assert record.retry_delays == record.retry_after_delays == (2.5,)
    assert record.retry_wait_seconds == pytest.approx(2.5)
    assert record.limiter_wait_seconds == pytest.approx(2.3)
    assert record.http_seconds == pytest.approx(0.4)
    assert record.elapsed_seconds == pytest.approx(5.2)
    assert record.max_requests_per_window == 1
    assert record.rate_limit_window_seconds == 5
    assert record.max_retries == 5
    assert record.last_http_status == 200
    assert sleeps == pytest.approx([2.5, 2.3])
    assert "private-token" not in json.dumps(asdict(record))
    assert record.rpc_method == "test/get"


@pytest.mark.parametrize("variant", ["portal", "list", "paginated"])
async def test_exhaustion_records_all_attempts_with_no_extra_retry(
    variant: Literal["portal", "list", "paginated"],
) -> None:
    records: list[RequestObservation] = []
    exchanges: list[Exchange] = []

    async def sleep(_seconds: float) -> None:
        pass

    with patch("pyvelo.client.vco_client.asyncio.sleep", side_effect=sleep):
        async with observed_client(
            lambda _: httpx2.Response(429, headers={"Retry-After": "0"}),
            records.append,
            max_retries=2,
        ) as client:
            client.on_exchange(exchanges.append)
            attempt: Awaitable[object]
            match variant:
                case "portal":
                    attempt = client.portal("test/get", Request(), Result)
                case "list":
                    attempt = client.portal_list("test/list", Request(), Result)
                case "paginated":
                    attempt = client.portal_paginated_list(
                        "test/page", PageRequest(), Result
                    )
            with pytest.raises(VcoRateLimitError) as error:
                _ = await attempt
    record = records[0]
    assert error.value.attempts == record.http_attempts == record.http_429_count == 3
    assert len(record.retry_delays) == 2
    assert record.outcome == "retries_exhausted"
    assert [exchange.index for exchange in exchanges] == [0, 1, 2]
    assert [exchange.response.status_code for exchange in exchanges] == [429, 429, 429]
    assert [exchange.result_type for exchange in exchanges] == [None, None, Result]


async def test_timeout_is_one_attempt_and_does_not_trigger_retries() -> None:
    records: list[RequestObservation] = []

    def handle(request: httpx2.Request) -> httpx2.Response:
        raise httpx2.ReadTimeout("private diagnostic", request=request)

    async with observed_client(handle, records.append) as client:
        with pytest.raises(httpx2.ReadTimeout):
            _ = await client.portal("test/get", Request(), Result)
    assert records[0].http_attempts == 1
    assert records[0].outcome == "transport_error"
    assert records[0].last_http_status is None
    assert "private diagnostic" not in repr(records)


async def test_cancelled_retry_wait_is_accounted_and_not_retried() -> None:
    records: list[RequestObservation] = []
    sleeping = asyncio.Event()

    async def sleep(_seconds: float) -> None:
        sleeping.set()
        _ = await asyncio.Event().wait()

    with patch("pyvelo.client.vco_client.asyncio.sleep", side_effect=sleep):
        async with observed_client(
            lambda _: httpx2.Response(429, headers={"Retry-After": "3"}), records.append
        ) as client:
            task = asyncio.create_task(client.portal("test/get", Request(), Result))
            _ = await sleeping.wait()
            _ = task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
    assert records[0].http_attempts == 1
    assert records[0].outcome == "cancelled"
    assert records[0].retry_delays == (3.0,)
    assert records[0].retry_wait_seconds >= 0


async def test_pagination_records_separate_source_requests_and_cursor_presence() -> (
    None
):
    records: list[RequestObservation] = []

    def handle(request: httpx2.Request) -> httpx2.Response:
        body = parse_json_object(request.content)
        params = body["params"]
        assert isinstance(params, dict)
        continued = "nextPageLink" in params
        return httpx2.Response(
            200,
            json={
                "result": {
                    "data": [{"value": 1}],
                    "metaData": {
                        "more": not continued,
                        "nextPageLink": None if continued else "private-cursor",
                    },
                }
            },
        )

    async with observed_client(handle, records.append) as client:
        pages = [
            page
            async for page in client.portal_paginated(
                "test/list", PageRequest(), Result
            )
        ]
    assert len(pages) == len(records) == 2
    assert sum(r.http_attempts for r in records) == 2
    assert [r.has_cursor for r in records] == [False, True]
    assert "private-cursor" not in repr(records)


async def test_observer_failure_does_not_change_source_result_or_log_exception(
    caplog: pytest.LogCaptureFixture,
) -> None:
    def observer(_record: RequestObservation) -> None:
        raise ValueError("private credential")

    async with observed_client(
        lambda _: httpx2.Response(200, json={"result": {"value": 1}}), observer
    ) as client:
        assert (await client.portal("test/get", Request(), Result)).value == 1
    assert "private credential" not in caplog.text
    assert "observer failed" in caplog.text


async def test_observer_preparation_failure_preserves_source_error(
    caplog: pytest.LogCaptureFixture,
) -> None:
    records: list[RequestObservation] = []
    failure = httpx2.InvalidURL("original transport error")
    async with observed_client(
        lambda _: httpx2.Response(200), records.append
    ) as client:
        with patch.object(VcoClientProtocol, "_send_request", side_effect=failure):
            send_request = cast(
                "Callable[[str, str], Awaitable[httpx2.Response]]",
                client._send_request,  # pyright: ignore[reportPrivateUsage]  # observation is made in the transport call
            )
            with pytest.raises(httpx2.InvalidURL) as error:
                _ = await send_request("POST", "https://[invalid")
    assert error.value is failure
    assert records == []
    assert "observer failed" in caplog.text


async def test_uninitialized_client_records_no_http_attempt() -> None:
    records: list[RequestObservation] = []
    client = VcoClient("example.test", "private-token", request_observer=records.append)
    with pytest.raises(VcoClientNotInitializedError) as exc:
        _ = await client.portal("test/get", Request(), Result)
    assert str(exc.value) == (
        "VcoClient is not connected. Use it inside "
        "`async with VcoClient(host, token) as client:`; the connection closes when "
        "that block ends, and a client built without a transport has none before it "
        "starts."
    )
    assert records[0].http_attempts == 0


async def test_observation_strips_host_query_and_payload() -> None:
    records: list[RequestObservation] = []
    async with observed_client(
        lambda _: httpx2.Response(200), records.append
    ) as client:
        send_request = cast(
            "Callable[[str, str], Awaitable[httpx2.Response]]",
            client._send_request,  # pyright: ignore[reportPrivateUsage]  # observation is made in the transport call
        )
        _ = await send_request(
            "GET", "https://example.test/rest/test?token=private-query"
        )
    assert records[0].endpoint == "/rest/test"
    assert "private-query" not in repr(records)


async def test_rpc_error_is_distinct_from_http_success() -> None:
    records: list[RequestObservation] = []
    async with observed_client(
        lambda _: httpx2.Response(
            200, json={"error": {"code": 1, "message": "failed"}}
        ),
        records.append,
    ) as client:
        with pytest.raises(VcoOperationError):
            _ = await client.portal("test/get", Request(), Result)
    assert records[0].outcome == "http_response"
    assert records[0].last_http_status == 200


@pytest.mark.parametrize(
    "terminal", ["http_error", "success", "validation", "rpc_error"]
)
async def test_exchange_hook_observes_retries_and_typed_terminal_response(
    terminal: Literal["http_error", "success", "validation", "rpc_error"],
) -> None:
    replies = [
        httpx2.Response(429, headers={"Retry-After": "0"}),
        {
            "http_error": httpx2.Response(503, text="unavailable"),
            "success": httpx2.Response(200, json={"result": {"value": 1}}),
            "validation": httpx2.Response(200, json={"result": {"value": "bad"}}),
            "rpc_error": httpx2.Response(
                200, json={"error": {"code": -1, "message": "fail"}}
            ),
        }[terminal],
    ]
    exchanges: list[Exchange] = []
    async with observed_client(lambda _: replies.pop(0), lambda _: None) as client:
        client.on_exchange(exchanges.append)
        match terminal:
            case "http_error":
                with pytest.raises(VcoHttpError):
                    _ = await client.portal_list("test/list", Request(), Result)
            case "success":
                assert (await client.portal("test/get", Request(), Result)).value == 1
            case "validation":
                with pytest.raises(ValidationError):
                    _ = await client.portal("test/get", Request(), Result)
            case "rpc_error":
                with pytest.raises(VcoOperationError):
                    _ = await client.portal_paginated_list(
                        "test/page", PageRequest(), Result
                    )

    assert replies == []
    assert [exchange.index for exchange in exchanges] == [0, 1]
    assert [exchange.response.status_code for exchange in exchanges] == [
        429,
        503 if terminal == "http_error" else 200,
    ]
    assert exchanges[0].method == exchanges[1].method
    assert exchanges[0].result_type is None
    assert exchanges[1].result_type is Result
    assert (exchanges[1].validation_error is not None) == (terminal == "validation")


async def test_file_dumps_protect_sensitive_exchanges(tmp_path: Path) -> None:
    wire_canary = "synthetic-wire-canary"
    decode_canary = "synthetic-decode-canary"
    opaque_canary = "synthetic-opaque-canary"
    original = tmp_path / "0000_enterprise_updateEnterpriseService_req.json"
    _ = original.write_text("previous contents", encoding="utf-8")
    if os.name == "posix":
        original.chmod(0o644)

    def handle(request: httpx2.Request) -> httpx2.Response:
        method = parse_json_object(request.content)["method"]
        if method == "enterprise/updateEnterpriseService":
            return httpx2.Response(
                200, json={"result": {"rows": 1, "secret": wire_canary}}
            )
        if method == "enterprise/decodeEnterpriseKey":
            return httpx2.Response(200, json={"result": {"key": decode_canary}})
        if method == "configuration/updateConfigurationModule":
            return httpx2.Response(503, text=opaque_canary)
        return httpx2.Response(
            200, json={"result": {"value": 3, "metadata": {"api_token": wire_canary}}}
        )

    async with observed_client(handle, lambda _: None) as client:
        client.enable_dump(tmp_path)
        _ = await client.update_enterprise_service(
            UpdateEnterpriseService(
                id_=1,
                update=EnterpriseServiceFields(data={"sharedSecret": wire_canary}),
            )
        )
        assert await client.decode_enterprise_key(42, decode_canary) == decode_canary
        with pytest.raises(VcoHttpError):
            _ = await client.portal(
                "configuration/updateConfigurationModule", Request(), Result
            )
        assert (await client.portal("test/benign", Request(), Result)).value == 3

    paths = sorted(tmp_path.glob("*.json"))
    assert len(paths) == 8
    for path in paths:
        contents = path.read_text(encoding="utf-8")
        assert all(
            canary not in contents
            for canary in (wire_canary, decode_canary, opaque_canary)
        )
        if os.name == "posix":
            assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert '"value": 3' in paths[-1].read_text(encoding="utf-8")


async def test_file_dumps_protect_edge_drafts_and_proxy_properties(
    tmp_path: Path,
) -> None:
    canary = "synthetic-wrapper-canary"

    def handle(request: httpx2.Request) -> httpx2.Response:
        if parse_json_object(request.content)["method"] == "edge/enableEdgeForEdgeHub":
            result = {
                "id": 1,
                "logicalId": "00000000-0000-0000-0000-000000000001",
                "name": "hub",
                "created": "2026-01-01T00:00:00Z",
                "draftData": canary,
            }
        else:
            result = {"id": 1, "name": "property", "value": canary}
        return httpx2.Response(200, json={"result": result})

    async with observed_client(handle, lambda _: None) as client:
        client.enable_dump(tmp_path)
        service = await client.enable_edge_hub(
            EnableEdgeHub(id_=1, configuration_id=2, module_id=3, segment_object_id=4)
        )
        assert service.draft_data == canary
        prop = await client.get_enterprise_proxy_property(
            GetEnterpriseProxyProperty(name="property")
        )
        assert prop.value == canary

    paths = sorted(tmp_path.glob("*_resp.json"))
    assert len(paths) == 2
    for path in paths:
        assert canary not in path.read_text(encoding="utf-8")


async def test_edge_dumps_omit_configuration_and_keep_inventory(tmp_path: Path) -> None:
    canary = "synthetic-edge-reference"

    def handle(request: httpx2.Request) -> httpx2.Response:
        method = parse_json_object(request.content)["method"]
        edge = {
            "id": 7,
            "name": "Branch Edge",
            "configuration": {
                "enterprise": {
                    "id": 12,
                    "modules": [
                        {
                            "name": "deviceSettings",
                            "edgeSpecificData": {"opaque": canary},
                        },
                    ],
                },
            },
        }
        if method == "edge/getEdge":
            return httpx2.Response(200, json={"result": edge})
        return httpx2.Response(
            200, json={"result": {"data": [edge], "metaData": {"more": False}}}
        )

    async with observed_client(handle, lambda _: None) as client:
        client.enable_dump(tmp_path)
        edge = await client.get_edge(
            GetEdge(id_=7, with_=[GetEdgeWith.CONFIGURATION_WITH_MODULES])
        )
        edges = await client.get_enterprise_edges(
            GetEnterpriseEdges(with_=[GetEdgesWith.CONFIGURATION])
        )
        edge_list = await client.get_enterprise_edge_list(
            GetEnterpriseEdgeList(with_=[GetEnterpriseEdgeListWith.CONFIGURATION])
        )
    assert edge.name == edges[0].name == edge_list[0].name == "Branch Edge"
    dumps = sorted(tmp_path.glob("*_resp.json"))
    assert len(dumps) == 3
    for dump in dumps:
        content = dump.read_text(encoding="utf-8")
        assert "Branch Edge" in content
        assert canary not in content
