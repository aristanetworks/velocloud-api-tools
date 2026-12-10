"""Tests for VcoClient.portal() and its list and pagination variants."""

import asyncio
from collections.abc import Awaitable, Callable
from contextlib import aclosing
from types import CoroutineType
from typing import ClassVar, Self, cast, override
from unittest.mock import patch

import httpx2
import pytest
from pyvelo.client import Paged, VcoAuth, VcoClient
from pyvelo.client.exceptions import (
    VcoApiError,
    VcoClientNotInitializedError,
    VcoCredentialsError,
    VcoEmptyResultError,
    VcoHttpError,
    VcoOperationError,
    VcoRateLimitError,
)
from pyvelo.core import (
    PaginatedResult,
    PaginatedVcoModel,
    VcoModel,
)
from pyvelo.testing import make_transport

from ._type_support import (
    JsonObject,
    JsonRpcResponseFactory,
    MockVcoClientFactory,
    parse_json_object,
)


def _capped(
    handler: Callable[[httpx2.Request], httpx2.Response],
) -> Callable[[httpx2.Request], httpx2.Response]:
    calls = 0

    def capped(request: httpx2.Request) -> httpx2.Response:
        nonlocal calls
        calls += 1
        if calls > 20:
            raise AssertionError("paging did not stop")
        return handler(request)

    return capped


class SampleRequest(VcoModel):
    enterprise_id: int


class SampleResult(VcoModel):
    name: str
    value: int


class SamplePaginatedRequest(PaginatedVcoModel):
    enterprise_id: int


def paged_handler(
    json_rpc_response: JsonRpcResponseFactory,
    page_count: int,
    sent_cursors: list[str | None],
) -> Callable[[httpx2.Request], httpx2.Response]:
    """Serve *page_count* one-item pages linked by ``page<N>`` cursors."""

    def handler(request: httpx2.Request) -> httpx2.Response:
        body = parse_json_object(request.content)
        params = body["params"]
        assert isinstance(params, dict)
        cursor = params.get("nextPageLink")
        assert cursor is None or isinstance(cursor, str)
        sent_cursors.append(cursor)
        index = 1 if cursor is None else int(cursor.removeprefix("page"))
        more = index < page_count
        meta: JsonObject = {
            "more": more,
            "nextPageLink": f"page{index + 1}" if more else None,
        }
        return httpx2.Response(
            200,
            json=json_rpc_response(
                result={
                    "metaData": meta,
                    "data": [{"name": f"item{index}", "value": index}],
                }
            ),
        )

    return handler


class TestPortal:
    async def test_successful_request(
        self,
        mock_vco_client: MockVcoClientFactory,
        json_rpc_response: JsonRpcResponseFactory,
    ) -> None:
        """portal() should deserialize a successful JSON-RPC response."""

        def handler(request: httpx2.Request) -> httpx2.Response:
            body = parse_json_object(request.content)
            assert body["method"] == "test/getStuff"
            params = body["params"]
            assert isinstance(params, dict)
            assert params["enterpriseId"] == 42
            return httpx2.Response(
                200,
                json=json_rpc_response(result={"name": "test", "value": 123}),
            )

        client = await mock_vco_client(handler)
        result = await client.portal(
            "test/getStuff", SampleRequest(enterprise_id=42), SampleResult
        )
        assert result.name == "test"
        assert result.value == 123

    async def test_error_response_raises(
        self,
        mock_vco_client: MockVcoClientFactory,
        json_rpc_response: JsonRpcResponseFactory,
    ) -> None:
        """portal() should raise VcoOperationError on JSON-RPC error."""

        def handler(_request: httpx2.Request) -> httpx2.Response:
            return httpx2.Response(
                200,
                json=json_rpc_response(
                    error={"code": -32600, "message": "Invalid request"}
                ),
            )

        client = await mock_vco_client(handler)
        with pytest.raises(VcoOperationError) as exc_info:
            _ = await client.portal(
                "test/getStuff", SampleRequest(enterprise_id=1), SampleResult
            )
        assert exc_info.value.code == -32600
        assert exc_info.value.error == "Invalid request"
        assert exc_info.value.operation == "test/getStuff"
        assert isinstance(exc_info.value.__cause__, VcoApiError)

    async def test_null_result_raises(
        self,
        mock_vco_client: MockVcoClientFactory,
        json_rpc_response: JsonRpcResponseFactory,
    ) -> None:
        """portal() should raise when result is null."""

        def handler(_request: httpx2.Request) -> httpx2.Response:
            return httpx2.Response(200, json=json_rpc_response(result=None))

        client = await mock_vco_client(handler)
        with pytest.raises(VcoEmptyResultError):
            _ = await client.portal(
                "test/getStuff", SampleRequest(enterprise_id=1), SampleResult
            )

    async def test_auth_header_sent(
        self,
        mock_vco_client: MockVcoClientFactory,
        json_rpc_response: JsonRpcResponseFactory,
    ) -> None:
        """portal() should include the auth token in requests."""

        def handler(request: httpx2.Request) -> httpx2.Response:
            assert "Authorization" in request.headers
            assert request.headers["Authorization"] == "Token test-token"
            return httpx2.Response(
                200,
                json=json_rpc_response(result={"name": "x", "value": 0}),
            )

        client = await mock_vco_client(handler)
        _ = await client.portal(
            "test/getStuff", SampleRequest(enterprise_id=1), SampleResult
        )

    async def test_request_serialized_as_camel_case(
        self,
        mock_vco_client: MockVcoClientFactory,
        json_rpc_response: JsonRpcResponseFactory,
    ) -> None:
        """Request params should be serialized with camelCase aliases."""

        def handler(request: httpx2.Request) -> httpx2.Response:
            body = parse_json_object(request.content)
            params = body["params"]
            assert isinstance(params, dict)
            assert "enterpriseId" in params
            assert "enterprise_id" not in params
            return httpx2.Response(
                200,
                json=json_rpc_response(result={"name": "x", "value": 0}),
            )

        client = await mock_vco_client(handler)
        _ = await client.portal(
            "test/getStuff", SampleRequest(enterprise_id=1), SampleResult
        )


class TestPortalPaginated:
    async def test_single_page(
        self,
        mock_vco_client: MockVcoClientFactory,
        json_rpc_response: JsonRpcResponseFactory,
    ) -> None:
        """portal_paginated() with a single page of results."""

        def handler(_request: httpx2.Request) -> httpx2.Response:
            return httpx2.Response(
                200,
                json=json_rpc_response(
                    result={
                        "metaData": {"limit": 100, "more": False},
                        "data": [
                            {"name": "item1", "value": 1},
                            {"name": "item2", "value": 2},
                        ],
                    }
                ),
            )

        client = await mock_vco_client(handler)
        pages: list[list[SampleResult]] = [
            page.data
            async for page in client.portal_paginated(
                "test/listStuff",
                SamplePaginatedRequest(enterprise_id=1),
                SampleResult,
            )
        ]

        assert len(pages) == 1
        assert len(pages[0]) == 2
        assert pages[0][0].name == "item1"
        assert pages[0][1].value == 2

    async def test_multi_page(
        self,
        mock_vco_client: MockVcoClientFactory,
        json_rpc_response: JsonRpcResponseFactory,
    ) -> None:
        """portal_paginated() should follow pagination links."""
        call_count = 0

        def handler(_request: httpx2.Request) -> httpx2.Response:
            nonlocal call_count
            call_count += 1

            if call_count == 1:
                return httpx2.Response(
                    200,
                    json=json_rpc_response(
                        result={
                            "metaData": {
                                "limit": 1,
                                "more": True,
                                "nextPageLink": "page2",
                            },
                            "data": [{"name": "item1", "value": 1}],
                        }
                    ),
                )
            return httpx2.Response(
                200,
                json=json_rpc_response(
                    result={
                        "metaData": {"limit": 1, "more": False},
                        "data": [{"name": "item2", "value": 2}],
                    }
                ),
            )

        client = await mock_vco_client(handler)
        pages: list[list[SampleResult]] = [
            page.data
            async for page in client.portal_paginated(
                "test/listStuff",
                SamplePaginatedRequest(enterprise_id=1),
                SampleResult,
            )
        ]

        assert len(pages) == 2
        assert call_count == 2

    async def test_repeated_cursor_raises(
        self,
        mock_vco_client: MockVcoClientFactory,
        json_rpc_response: JsonRpcResponseFactory,
    ) -> None:
        call_count = 0

        def handler(_request: httpx2.Request) -> httpx2.Response:
            nonlocal call_count
            call_count += 1
            return httpx2.Response(
                200,
                json=json_rpc_response(
                    result={
                        "metaData": {"more": True, "nextPageLink": "same"},
                        "data": [{"name": "item", "value": call_count}],
                    }
                ),
            )

        client = await mock_vco_client(_capped(handler))
        with pytest.raises(VcoOperationError, match="repeated"):
            async for _ in client.portal_paginated(
                "test/listStuff",
                SamplePaginatedRequest(enterprise_id=1),
                SampleResult,
            ):
                pass
        assert call_count == 2

    async def test_repeated_starting_cursor_raises(
        self,
        mock_vco_client: MockVcoClientFactory,
        json_rpc_response: JsonRpcResponseFactory,
    ) -> None:
        def handler(_request: httpx2.Request) -> httpx2.Response:
            return httpx2.Response(
                200,
                json=json_rpc_response(
                    result={
                        "metaData": {"more": True, "nextPageLink": "start"},
                        "data": [{"name": "item", "value": 1}],
                    }
                ),
            )

        client = await mock_vco_client(_capped(handler))
        request = SamplePaginatedRequest(enterprise_id=1, next_page_link="start")
        with pytest.raises(VcoOperationError, match="repeated"):
            async for _ in client.portal_paginated(
                "test/listStuff", request, SampleResult
            ):
                pass

    async def test_three_empty_pages_with_more_raise(
        self,
        mock_vco_client: MockVcoClientFactory,
        json_rpc_response: JsonRpcResponseFactory,
    ) -> None:
        call_count = 0

        def handler(_request: httpx2.Request) -> httpx2.Response:
            nonlocal call_count
            call_count += 1
            return httpx2.Response(
                200,
                json=json_rpc_response(
                    result={
                        "metaData": {"more": True, "nextPageLink": f"p{call_count}"},
                        "data": [],
                    }
                ),
            )

        client = await mock_vco_client(_capped(handler))
        with pytest.raises(VcoOperationError, match="empty"):
            async for _ in client.portal_paginated(
                "test/listStuff",
                SamplePaginatedRequest(enterprise_id=1),
                SampleResult,
            ):
                pass
        assert call_count == 3

    async def test_empty_pages_below_the_limit_are_read_through(
        self,
        mock_vco_client: MockVcoClientFactory,
        json_rpc_response: JsonRpcResponseFactory,
    ) -> None:
        call_count = 0

        def handler(_request: httpx2.Request) -> httpx2.Response:
            nonlocal call_count
            call_count += 1
            more = call_count != 6
            return httpx2.Response(
                200,
                json=json_rpc_response(
                    result={
                        "metaData": {
                            "more": more,
                            "nextPageLink": f"p{call_count}" if more else None,
                        },
                        "data": [{"name": "item", "value": call_count}]
                        if call_count in {3, 6}
                        else [],
                    }
                ),
            )

        client = await mock_vco_client(_capped(handler))
        rows = await client.paged(
            "test/listStuff", SamplePaginatedRequest(enterprise_id=1), SampleResult
        )

        assert [row.value for row in rows] == [3, 6]
        assert call_count == 6

    async def test_error_response_raises(
        self,
        mock_vco_client: MockVcoClientFactory,
        json_rpc_response: JsonRpcResponseFactory,
    ) -> None:
        """portal_paginated() should raise VcoOperationError on error."""

        def handler(_request: httpx2.Request) -> httpx2.Response:
            return httpx2.Response(
                200,
                json=json_rpc_response(error={"code": -1, "message": "fail"}),
            )

        client = await mock_vco_client(handler)
        with pytest.raises(VcoOperationError) as exc_info:
            async for _ in client.portal_paginated(
                "test/listStuff",
                SamplePaginatedRequest(enterprise_id=1),
                SampleResult,
            ):
                pass
        assert exc_info.value.code == -1
        assert exc_info.value.operation == "test/listStuff"
        assert isinstance(exc_info.value.__cause__, VcoApiError)

    async def test_leaves_the_request_alone(
        self,
        mock_vco_client: MockVcoClientFactory,
        json_rpc_response: JsonRpcResponseFactory,
    ) -> None:
        sent: list[str | None] = []
        client = await mock_vco_client(paged_handler(json_rpc_response, 3, sent))
        request = SamplePaginatedRequest(enterprise_id=1)

        pages: list[PaginatedResult[SampleResult]] = [
            page
            async for page in client.portal_paginated(
                "test/listStuff", request, SampleResult
            )
        ]

        assert [p.metadata.next_page_link for p in pages] == ["page2", "page3", None]
        assert [p.metadata.more for p in pages] == [True, True, False]
        assert sent == [None, "page2", "page3"]
        assert "next_page_link" not in request.model_dump(exclude_unset=True)

    async def test_stops_after_one_page_when_closed(
        self,
        mock_vco_client: MockVcoClientFactory,
        json_rpc_response: JsonRpcResponseFactory,
    ) -> None:
        sent: list[str | None] = []
        client = await mock_vco_client(paged_handler(json_rpc_response, 2, sent))

        async for page in client.portal_paginated(
            "test/listStuff", SamplePaginatedRequest(enterprise_id=1), SampleResult
        ):
            assert [item.value for item in page.data] == [1]
            break

        assert sent == [None]

    async def test_more_without_cursor_raises(
        self,
        mock_vco_client: MockVcoClientFactory,
        json_rpc_response: JsonRpcResponseFactory,
    ) -> None:
        """An incomplete page with no cursor must not resend the same request."""
        calls = 0

        def handler(_request: httpx2.Request) -> httpx2.Response:
            nonlocal calls
            calls += 1
            return httpx2.Response(
                200,
                json=json_rpc_response(result={"metaData": {"more": True}, "data": []}),
            )

        client = await mock_vco_client(handler)
        with pytest.raises(VcoOperationError, match="omitted its continuation cursor"):
            async for _ in client.portal_paginated(
                "test/listStuff", SamplePaginatedRequest(enterprise_id=1), SampleResult
            ):
                pass
        assert calls == 1


class TestPagedOverTransport:
    @staticmethod
    def read(client: VcoClient, request: SamplePaginatedRequest) -> Paged[SampleResult]:
        return Paged(
            lambda r: client.portal_paginated("test/listStuff", r, SampleResult),
            request,
        )

    async def test_reads_every_page(
        self,
        mock_vco_client: MockVcoClientFactory,
        json_rpc_response: JsonRpcResponseFactory,
    ) -> None:
        sent: list[str | None] = []
        client = await mock_vco_client(paged_handler(json_rpc_response, 3, sent))
        paged = self.read(client, SamplePaginatedRequest(enterprise_id=1))

        items = await paged

        assert [item.value for item in items] == [1, 2, 3]
        assert sent == [None, "page2", "page3"]
        assert not paged.has_more
        assert paged.next_page_link is None

    async def test_collect_stops_and_keeps_resume_cursor(
        self,
        mock_vco_client: MockVcoClientFactory,
        json_rpc_response: JsonRpcResponseFactory,
    ) -> None:
        sent: list[str | None] = []
        client = await mock_vco_client(paged_handler(json_rpc_response, 3, sent))
        paged = self.read(client, SamplePaginatedRequest(enterprise_id=1))

        got = await paged.collect(2)

        assert [item.value for item in got.items] == [1, 2]
        assert got.truncated
        assert sent == [None, "page2"]
        assert paged.has_more
        assert paged.next_page_link == "page3"

    async def test_resumes_from_cursor(
        self,
        mock_vco_client: MockVcoClientFactory,
        json_rpc_response: JsonRpcResponseFactory,
    ) -> None:
        sent: list[str | None] = []
        client = await mock_vco_client(paged_handler(json_rpc_response, 3, sent))
        first = self.read(client, SamplePaginatedRequest(enterprise_id=1))
        _ = await first.collect(1)

        cursor = first.next_page_link
        assert cursor is not None
        resumed = self.read(
            client, SamplePaginatedRequest(enterprise_id=1, next_page_link=cursor)
        )
        got = await resumed.collect(1)

        assert [item.value for item in got.items] == [2]
        assert sent == [None, "page2"]
        assert resumed.next_page_link == "page3"


class TestPortalList:
    async def test_successful_list_request(
        self,
        mock_vco_client: MockVcoClientFactory,
        json_rpc_response: JsonRpcResponseFactory,
    ) -> None:
        """portal_list() should deserialize a JSON-RPC response with array result."""

        def handler(request: httpx2.Request) -> httpx2.Response:
            body = parse_json_object(request.content)
            assert body["method"] == "test/listStuff"
            return httpx2.Response(
                200,
                json=json_rpc_response(
                    result=[
                        {"name": "item1", "value": 1},
                        {"name": "item2", "value": 2},
                    ]
                ),
            )

        client = await mock_vco_client(handler)
        result = await client.portal_list(
            "test/listStuff", SampleRequest(enterprise_id=42), SampleResult
        )
        assert len(result) == 2
        assert result[0].name == "item1"
        assert result[1].value == 2

    async def test_error_response_raises(
        self,
        mock_vco_client: MockVcoClientFactory,
        json_rpc_response: JsonRpcResponseFactory,
    ) -> None:
        """portal_list() should raise VcoOperationError on JSON-RPC error."""

        def handler(_request: httpx2.Request) -> httpx2.Response:
            return httpx2.Response(
                200,
                json=json_rpc_response(
                    error={"code": -32600, "message": "Invalid request"}
                ),
            )

        client = await mock_vco_client(handler)
        with pytest.raises(VcoOperationError) as exc_info:
            _ = await client.portal_list(
                "test/listStuff", SampleRequest(enterprise_id=1), SampleResult
            )
        assert exc_info.value.code == -32600
        assert isinstance(exc_info.value.__cause__, VcoApiError)

    async def test_null_result_raises(
        self,
        mock_vco_client: MockVcoClientFactory,
        json_rpc_response: JsonRpcResponseFactory,
    ) -> None:
        """portal_list() should raise when result is null."""

        def handler(_request: httpx2.Request) -> httpx2.Response:
            return httpx2.Response(200, json=json_rpc_response(result=None))

        client = await mock_vco_client(handler)
        with pytest.raises(VcoEmptyResultError):
            _ = await client.portal_list(
                "test/listStuff", SampleRequest(enterprise_id=1), SampleResult
            )

    async def test_empty_list(
        self,
        mock_vco_client: MockVcoClientFactory,
        json_rpc_response: JsonRpcResponseFactory,
    ) -> None:
        """portal_list() should handle empty array result."""

        def handler(_request: httpx2.Request) -> httpx2.Response:
            return httpx2.Response(
                200,
                json=json_rpc_response(result=[]),
            )

        client = await mock_vco_client(handler)
        result = await client.portal_list(
            "test/listStuff", SampleRequest(enterprise_id=1), SampleResult
        )
        assert result == []

    async def test_complete_paginated_envelope_is_unwrapped(
        self,
        mock_vco_client: MockVcoClientFactory,
        json_rpc_response: JsonRpcResponseFactory,
    ) -> None:
        def handler(_request: httpx2.Request) -> httpx2.Response:
            return httpx2.Response(
                200,
                json=json_rpc_response(
                    result={
                        "metaData": {"more": False},
                        "data": [{"name": "item1", "value": 1}],
                    }
                ),
            )

        client = await mock_vco_client(handler)
        result = await client.portal_list(
            "test/listStuff", SampleRequest(enterprise_id=1), SampleResult
        )
        assert [item.value for item in result] == [1]

    @pytest.mark.parametrize(
        ("request_model", "message"),
        [
            (SampleRequest(enterprise_id=1), "pagination is unsupported"),
            (SamplePaginatedRequest(enterprise_id=1), "read with paged"),
        ],
    )
    async def test_incomplete_paginated_envelope_raises_without_following(
        self,
        mock_vco_client: MockVcoClientFactory,
        json_rpc_response: JsonRpcResponseFactory,
        request_model: SampleRequest | SamplePaginatedRequest,
        message: str,
    ) -> None:
        sent: list[str | None] = []
        client = await mock_vco_client(paged_handler(json_rpc_response, 2, sent))

        with pytest.raises(VcoOperationError, match=message):
            _ = await client.portal_list("test/listStuff", request_model, SampleResult)
        assert sent == [None]


class TestRetry429:
    async def test_retries_on_429_then_succeeds(
        self,
        mock_vco_client: MockVcoClientFactory,
        json_rpc_response: JsonRpcResponseFactory,
    ) -> None:
        """_post() should retry on 429 and succeed when server recovers."""
        call_count = 0

        def handler(_request: httpx2.Request) -> httpx2.Response:
            nonlocal call_count
            call_count += 1
            if call_count <= 2:
                return httpx2.Response(429, text="Too Many Requests")
            return httpx2.Response(
                200,
                json=json_rpc_response(result={"name": "ok", "value": 1}),
            )

        with patch("pyvelo.client.vco_client.asyncio.sleep", return_value=None):
            client = await mock_vco_client(handler, max_retries=3)
            result = await client.portal(
                "test/getStuff", SampleRequest(enterprise_id=1), SampleResult
            )

        assert result.name == "ok"
        assert call_count == 3

    async def test_respects_retry_after_header(
        self,
        mock_vco_client: MockVcoClientFactory,
        json_rpc_response: JsonRpcResponseFactory,
    ) -> None:
        """_post() should use Retry-After header value as delay."""
        delays: list[float] = []

        async def mock_sleep(seconds: float) -> None:
            delays.append(seconds)

        call_count = 0

        def handler(_request: httpx2.Request) -> httpx2.Response:
            nonlocal call_count
            call_count += 1
            if call_count == 1:
                return httpx2.Response(
                    429,
                    text="Too Many Requests",
                    headers={"Retry-After": "2.5"},
                )
            return httpx2.Response(
                200,
                json=json_rpc_response(result={"name": "ok", "value": 1}),
            )

        with patch("pyvelo.client.vco_client.asyncio.sleep", side_effect=mock_sleep):
            client = await mock_vco_client(handler, max_retries=3)
            _ = await client.portal(
                "test/getStuff", SampleRequest(enterprise_id=1), SampleResult
            )

        assert len(delays) == 1
        assert delays[0] == 2.5

    async def test_raises_after_retries_exhausted(
        self, mock_vco_client: MockVcoClientFactory
    ) -> None:
        """_post() should raise VcoRateLimitError when max retries exhausted."""

        def handler(_request: httpx2.Request) -> httpx2.Response:
            return httpx2.Response(429, text="Too Many Requests")

        with patch("pyvelo.client.vco_client.asyncio.sleep", return_value=None):
            client = await mock_vco_client(handler, max_retries=2)
            with pytest.raises(VcoRateLimitError) as exc_info:
                _ = await client.portal(
                    "test/getStuff", SampleRequest(enterprise_id=1), SampleResult
                )
            assert exc_info.value.attempts == 3

    async def test_non_429_errors_not_retried(
        self, mock_vco_client: MockVcoClientFactory
    ) -> None:
        """_post() should not retry on non-429 HTTP errors."""
        call_count = 0

        def handler(_request: httpx2.Request) -> httpx2.Response:
            nonlocal call_count
            call_count += 1
            return httpx2.Response(500, text="Internal Server Error")

        client = await mock_vco_client(handler, max_retries=3)
        with pytest.raises(VcoHttpError, match="HTTP 500"):
            _ = await client.portal(
                "test/getStuff", SampleRequest(enterprise_id=1), SampleResult
            )
        assert call_count == 1


class TestConcurrencySemaphore:
    async def test_limits_concurrent_requests(
        self,
        mock_vco_client: MockVcoClientFactory,
        json_rpc_response: JsonRpcResponseFactory,
    ) -> None:
        """Semaphore should limit the number of concurrent in-flight requests."""

        def handler(_request: httpx2.Request) -> httpx2.Response:
            return httpx2.Response(
                200,
                json=json_rpc_response(result={"name": "x", "value": 0}),
            )

        client = await mock_vco_client(
            handler, max_concurrent_requests=2, max_retries=0
        )

        active_count = 0
        peak_count = 0
        count_lock = asyncio.Lock()

        http_client = cast(
            "httpx2.AsyncClient",
            cast("Callable[[], object]", client._http_client)(),  # pyright: ignore[reportPrivateUsage]  # counts requests at the transport
        )
        original_http_post = http_client.post

        def wrap_post[**P](
            post: Callable[P, Awaitable[httpx2.Response]],
        ) -> Callable[P, CoroutineType[object, object, httpx2.Response]]:
            async def counting_post(
                *args: P.args, **kwargs: P.kwargs
            ) -> httpx2.Response:
                nonlocal active_count, peak_count
                async with count_lock:
                    active_count += 1
                    peak_count = max(peak_count, active_count)
                await asyncio.sleep(0.05)
                result = await post(*args, **kwargs)
                async with count_lock:
                    active_count -= 1
                return result

            return counting_post

        http_client.post = wrap_post(original_http_post)

        tasks = [
            asyncio.create_task(
                client.portal("test/get", SampleRequest(enterprise_id=i), SampleResult)
            )
            for i in range(6)
        ]
        _ = await asyncio.gather(*tasks)

        assert peak_count <= 2


class TestRateLimiter:
    async def test_throttles_requests_within_window(
        self,
        mock_vco_client: MockVcoClientFactory,
        json_rpc_response: JsonRpcResponseFactory,
    ) -> None:
        """Rate limiter should throttle when window budget is exhausted."""

        def handler(_request: httpx2.Request) -> httpx2.Response:
            return httpx2.Response(
                200,
                json=json_rpc_response(result={"name": "x", "value": 0}),
            )

        sleep_calls: list[float] = []

        async def mock_sleep(seconds: float) -> None:
            sleep_calls.append(seconds)

        with patch("pyvelo.client.vco_client.asyncio.sleep", side_effect=mock_sleep):
            client = await mock_vco_client(
                handler, max_requests_per_window=3, max_retries=0
            )

            # Fire 4 requests -- the 4th should trigger a rate-limit sleep
            for i in range(4):
                _ = await client.portal(
                    "test/get", SampleRequest(enterprise_id=i), SampleResult
                )

        # At least one sleep call should have been made for rate limiting
        assert len(sleep_calls) >= 1

    async def test_no_throttle_when_disabled(
        self,
        mock_vco_client: MockVcoClientFactory,
        json_rpc_response: JsonRpcResponseFactory,
    ) -> None:
        """No rate limiting when max_requests_per_window is not set."""

        def handler(_request: httpx2.Request) -> httpx2.Response:
            return httpx2.Response(
                200,
                json=json_rpc_response(result={"name": "x", "value": 0}),
            )

        sleep_calls: list[float] = []

        async def mock_sleep(seconds: float) -> None:
            sleep_calls.append(seconds)

        with patch("pyvelo.client.vco_client.asyncio.sleep", side_effect=mock_sleep):
            client = await mock_vco_client(handler, max_retries=0)
            for i in range(10):
                _ = await client.portal(
                    "test/get", SampleRequest(enterprise_id=i), SampleResult
                )

        assert len(sleep_calls) == 0


class TestTransport:
    async def test_a_client_over_a_transport_is_connected_and_keeps_it_under_async_with(
        self, json_rpc_response: JsonRpcResponseFactory
    ) -> None:
        seen: list[httpx2.Request] = []

        def handler(request: httpx2.Request) -> httpx2.Response:
            seen.append(request)
            return httpx2.Response(
                200, json=json_rpc_response(result={"name": "x", "value": 0})
            )

        client = VcoClient(
            "vco.example.invalid", "made-up-token", transport=make_transport(handler)
        )
        request = SampleRequest(enterprise_id=1)
        _ = await client.portal("test/getStuff", request, SampleResult)
        async with client as entered:
            assert entered is client
            _ = await client.portal("test/getStuff", request, SampleResult)
        assert [str(r.url) for r in seen] == ["https://vco.example.invalid/portal/"] * 2
        assert [r.headers["Authorization"] for r in seen] == ["Token made-up-token"] * 2
        assert seen[0].headers["Content-Type"] == "application/json"
        with pytest.raises(VcoClientNotInitializedError):
            _ = await client.portal("test/getStuff", request, SampleResult)

    async def test_a_transport_that_closes_with_the_client_is_entered_again_by_the_next_async_with(  # noqa: E501 (a test's name)
        self, json_rpc_response: JsonRpcResponseFactory
    ) -> None:
        class HoldsConnections(httpx2.AsyncBaseTransport):
            """Like a pool: closing it ends its connections.

            They end until it is entered again.
            """

            def __init__(self) -> None:
                self.closed: bool = False
                self.closings: int = 0
                self.sent: int = 0

            @override
            async def __aenter__(self) -> Self:
                self.closed = False
                return self

            @override
            async def aclose(self) -> None:
                self.closed = True
                self.closings += 1

            @override
            async def handle_async_request(
                self, request: httpx2.Request
            ) -> httpx2.Response:
                assert not self.closed, "request sent over a closed transport"
                self.sent += 1
                return httpx2.Response(
                    200, json=json_rpc_response(result={"name": "x", "value": 0})
                )

        transport = HoldsConnections()
        client = VcoClient("vco.example.invalid", "made-up-token", transport=transport)
        request = SampleRequest(enterprise_id=1)
        for _ in range(2):
            async with client:
                _ = await client.portal("test/getStuff", request, SampleResult)
        assert (transport.sent, transport.closings) == (2, 2)


class TestVcoAuth:
    """VcoAuth should accept tokens with or without a prefix."""

    async def test_raw_token_gets_prefix(
        self,
        mock_vco_client: MockVcoClientFactory,
        json_rpc_response: JsonRpcResponseFactory,
    ) -> None:
        """A bare token should be sent as 'Token <value>'."""

        def handler(request: httpx2.Request) -> httpx2.Response:
            assert request.headers["Authorization"] == "Token test-token"
            return httpx2.Response(
                200,
                json=json_rpc_response(result={"name": "x", "value": 0}),
            )

        client = await mock_vco_client(handler)
        _ = await client.portal(
            "test/getStuff", SampleRequest(enterprise_id=1), SampleResult
        )

    async def test_token_prefix_not_duplicated(
        self, json_rpc_response: JsonRpcResponseFactory
    ) -> None:
        """A token that already starts with 'Token ' must not be double-prefixed."""

        def handler(request: httpx2.Request) -> httpx2.Response:
            assert request.headers["Authorization"] == "Token already-prefixed"
            return httpx2.Response(
                200,
                json=json_rpc_response(result={"name": "x", "value": 0}),
            )

        client = VcoClient(
            "test.velocloud.net",
            "Token already-prefixed",
            transport=make_transport(handler),
        )
        _ = await client.portal(
            "test/getStuff", SampleRequest(enterprise_id=1), SampleResult
        )

    async def test_custom_prefix_preserved(
        self, json_rpc_response: JsonRpcResponseFactory
    ) -> None:
        """A token with an arbitrary prefix must be sent verbatim.

        The prefix is one like 'RandomPrefix '.
        """

        def handler(request: httpx2.Request) -> httpx2.Response:
            assert request.headers["Authorization"] == "RandomPrefix my-jwt"
            return httpx2.Response(
                200,
                json=json_rpc_response(result={"name": "x", "value": 0}),
            )

        client = VcoClient(
            "test.velocloud.net",
            "RandomPrefix my-jwt",
            transport=make_transport(handler),
        )
        _ = await client.portal(
            "test/getStuff", SampleRequest(enterprise_id=1), SampleResult
        )

    REFUSED: ClassVar[str] = (
        "The API token has a character that cannot be sent in an HTTP header: a "
        "line break, a tab, another control character or a character that is not "
        "ASCII. The token is not shown here. Check where it comes from, for "
        "example a file with more than one line or text pasted with its formatting."
    )

    async def test_whitespace_around_the_token_is_stripped(
        self, json_rpc_response: JsonRpcResponseFactory
    ) -> None:
        seen: list[httpx2.Request] = []

        def handler(request: httpx2.Request) -> httpx2.Response:
            seen.append(request)
            return httpx2.Response(
                200, json=json_rpc_response(result={"name": "x", "value": 0})
            )

        client = VcoClient(
            "vco.example.invalid",
            "  made-up-token\r\n",
            transport=make_transport(handler),
        )
        _ = await client.portal(
            "test/getStuff", SampleRequest(enterprise_id=1), SampleResult
        )
        assert seen[0].headers["Authorization"] == "Token made-up-token"

    @pytest.mark.parametrize(
        "token",
        [
            "zzSECRETzz\nX-Injected: 1",
            "zzSECRETzz\x00",
            "Token\tzzSECRETzz",
            "zzSECRETzz\x7f",
            "zzSECRETzz\u00e9",
        ],
    )
    def test_a_token_no_header_can_carry_is_refused_and_not_shown(
        self, token: str
    ) -> None:
        with pytest.raises(VcoCredentialsError) as exc:
            _ = VcoClient("vco.example.invalid", token)
        assert str(exc.value) == self.REFUSED
        assert "SECRET" not in repr(exc.value)
        with pytest.raises(VcoCredentialsError) as direct:
            _ = VcoAuth(token)
        assert str(direct.value) == self.REFUSED

    @pytest.mark.parametrize("token", ["", "   ", "\r\n"])
    def test_an_empty_token_is_refused(self, token: str) -> None:
        expected = (
            "The API token is empty. Give the token, or check the file or "
            "variable it is read from."
        )
        with pytest.raises(VcoCredentialsError) as exc:
            _ = VcoClient("vco.example.invalid", token)
        assert str(exc.value) == expected
        with pytest.raises(VcoCredentialsError) as direct:
            _ = VcoAuth(token)
        assert str(direct.value) == expected

    def test_vco_auth_strips_and_keeps_a_prefix(self) -> None:
        request = httpx2.Request("POST", "https://vco.example.invalid/portal/")
        sent = next(VcoAuth(" Bearer made-up-token\n").auth_flow(request))
        assert sent.headers["Authorization"] == "Bearer made-up-token"


@pytest.mark.parametrize(
    ("links", "max_pages", "refused"),
    [
        (["A", "A"], 0, True),
        (["A", "B", "A"], 0, True),
        (["A", "B"], 2, False),
    ],
)
async def test_pagination_never_requests_a_visited_cursor(
    mock_vco_client: MockVcoClientFactory,
    json_rpc_response: JsonRpcResponseFactory,
    links: list[str],
    max_pages: int,
    *,
    refused: bool,
) -> None:
    sent: list[str | None] = []

    def handler(request: httpx2.Request) -> httpx2.Response:
        params = parse_json_object(request.content)["params"]
        assert isinstance(params, dict)
        cursor = params.get("nextPageLink")
        assert cursor is None or isinstance(cursor, str)
        assert cursor not in sent, "dispatched a repeated cursor"
        sent.append(cursor)
        return httpx2.Response(
            200,
            json=json_rpc_response(
                result={
                    "metaData": {"more": True, "nextPageLink": links[len(sent) - 1]},
                    "data": [{"name": "item", "value": len(sent)}],
                }
            ),
        )

    client = await mock_vco_client(handler)
    request = SamplePaginatedRequest(enterprise_id=1)
    paged = client.paged("test/list", request, SampleResult)
    if refused:
        with pytest.raises(VcoOperationError, match="repeated a page cursor"):
            _ = await paged
    else:
        read: list[list[SampleResult]] = []
        async with aclosing(paged.pages()) as pages:
            async for page in pages:
                read.append(page)
                if len(read) == max_pages:
                    break
        assert len(read) == max_pages
        assert paged.next_page_link == links[-1]
    assert sent == [None, *links[:-1]]
