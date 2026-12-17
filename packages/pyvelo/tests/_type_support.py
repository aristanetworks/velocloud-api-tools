"""Typing helpers shared by the test suite."""

from __future__ import annotations

import json
from contextvars import ContextVar
from typing import TYPE_CHECKING, NamedTuple, Protocol, cast

import httpx2
from pydantic import MISSING, BaseModel
from pyvelo.client.operations.enterprise import EnterpriseMixin
from pyvelo.client.operations.event import EventMixin
from pyvelo.client.paged import Paged
from pyvelo.core import PaginatedResult, PaginationMetadata

if TYPE_CHECKING:
    from collections.abc import AsyncGenerator, Awaitable, Callable, Mapping, Sequence

    from pyvelo.client import RequestObservation, RequestObserver, VcoClient
    from pyvelo.client.protocol import VcoClientProtocol
    from pyvelo.client.schemas.enterprise import (
        EnterpriseEdgeLink,
        GetEnterpriseEdges,
        GetEnterpriseEdgesItem,
    )
    from pyvelo.client.schemas.event import (
        GetEnterpriseEvents,
        GetEnterpriseEventsItem,
    )
    from pyvelo.core import PaginatedVcoModel
    from pyvelo.core.filters import Filter, Sort
    from pyvelo.resolvers.segment import SegmentResolver

type JsonScalar = None | bool | int | float | str
type JsonValue = JsonScalar | list[JsonValue] | dict[str, JsonValue]
type JsonObject = dict[str, JsonValue]


class GetEnterpriseEventsRead(Protocol):
    def __call__(
        self,
        client: object,
        request: GetEnterpriseEvents,
        /,
        *,
        filters: Filter | None = None,
        sort: Sort | None = None,
    ) -> Paged[GetEnterpriseEventsItem]: ...


class GetEnterpriseEdgesRead(Protocol):
    def __call__(
        self,
        client: object,
        request: GetEnterpriseEdges,
        /,
        *,
        filters: Filter | None = None,
        sort: Sort | None = None,
    ) -> Paged[GetEnterpriseEdgesItem]: ...


class GetEnterpriseEdgeLinksRead(Protocol):
    def __call__(
        self,
        client: object,
        request: GetEnterpriseEdges,
        /,
        *,
        filters: Filter | None = None,
        sort: Sort | None = None,
    ) -> Paged[EnterpriseEdgeLink]: ...


class JsonRpcResponseFactory(Protocol):
    def __call__(
        self,
        result: JsonValue = None,
        error: JsonObject | None = None,
        id_: int = 1,
    ) -> JsonObject: ...


class MockVcoClientFactory(Protocol):
    def __call__(  # noqa: PLR0913 (mirrors the VcoClient options)
        self,
        handler: Callable[[httpx2.Request], httpx2.Response],
        *,
        max_retries: int = 5,
        max_concurrent_requests: int | None = None,
        max_requests_per_window: int | None = None,
        read_only: bool = False,
        request_observer: RequestObserver | None = None,
    ) -> Awaitable[VcoClient]: ...


class SegmentResolverFactory(Protocol):
    def __call__(
        self, segments: Sequence[Mapping[str, object]]
    ) -> Awaitable[SegmentResolver]: ...


def parse_json_object(content: bytes | str) -> JsonObject:
    """Decode a JSON object at the stdlib parser's untyped boundary."""
    return cast("JsonObject", json.loads(content))


def json_object(value: JsonValue) -> JsonObject:
    assert isinstance(value, dict)
    return value


def json_list(value: JsonValue) -> list[JsonValue]:
    assert isinstance(value, list)
    return value


def recorder(
    sent: list[JsonObject], result: JsonValue
) -> Callable[[httpx2.Request], httpx2.Response]:
    def handler(request: httpx2.Request) -> httpx2.Response:
        body = parse_json_object(request.content)
        sent.append(json_object(body["params"]))
        return httpx2.Response(
            200, json={"jsonrpc": "2.0", "id": body["id"], "result": result}
        )

    return handler


def paged_rows_handler(
    sent: list[JsonObject],
    rows: Sequence[JsonObject],
    *,
    more: bool = False,
    max_calls: int = 5,
) -> Callable[[httpx2.Request], httpx2.Response]:
    def handler(request: httpx2.Request) -> httpx2.Response:
        body = parse_json_object(request.content)
        assert len(sent) < max_calls
        sent.append(json_object(body["params"]))
        meta: JsonObject = {"more": more}
        if more:
            meta["nextPageLink"] = "next"
        data: list[JsonValue] = [*rows]
        result: JsonObject = {"data": data, "metaData": meta}
        return httpx2.Response(
            200, json={"jsonrpc": "2.0", "id": body["id"], "result": result}
        )

    return handler


class MockPaginatedClient[RequestT: BaseModel, ItemT: BaseModel]:
    def __init__(
        self,
        pages: list[list[ItemT]],
        *,
        on_page: Callable[[int], None] | None = None,
    ) -> None:
        self.pages: list[list[ItemT]] = pages
        self.on_page: Callable[[int], None] | None = on_page
        self.captured_requests: list[RequestT] = []
        self.closed_early: bool = False

    @property
    def protocol(self) -> VcoClientProtocol:
        return cast("VcoClientProtocol", cast("object", self))

    async def portal_paginated(
        self, _method: str, request: RequestT, _item_type: type[ItemT]
    ) -> AsyncGenerator[PaginatedResult[ItemT]]:
        self.captured_requests.append(request)
        last = len(self.pages) - 1
        try:
            for index, page in enumerate(self.pages):
                if self.on_page is not None:
                    self.on_page(index)
                more = index != last
                meta = PaginationMetadata(
                    more=more, next_page_link=f"p{index}" if more else None
                )
                yield PaginatedResult[ItemT].model_construct(metadata=meta, data=page)
        except GeneratorExit:
            self.closed_early = True
            raise

    def _paged(self, method: str, request: RequestT) -> Paged[ItemT]:
        rows = [row for page in self.pages for row in page]
        item_type = type(rows[0]) if rows else cast("type[ItemT]", BaseModel)
        return Paged(
            lambda r: self.portal_paginated(method, cast("RequestT", r), item_type),
            cast("PaginatedVcoModel", request),
        )

    def get_enterprise_events(
        self,
        request: GetEnterpriseEvents,
        *,
        filters: Filter | None = None,
        sort: Sort | None = None,
    ) -> Paged[GetEnterpriseEventsItem]:
        read = cast(
            "GetEnterpriseEventsRead",
            vars(EventMixin)["get_enterprise_events"],
        )
        return read(self, request, filters=filters, sort=sort)

    def paged(
        self, method: str, request: PaginatedVcoModel, _item_type: type[ItemT]
    ) -> Paged[ItemT]:
        return self._paged(method, cast("RequestT", request))

    def get_enterprise_edges(
        self,
        request: GetEnterpriseEdges,
        *,
        filters: Filter | None = None,
        sort: Sort | None = None,
    ) -> Paged[GetEnterpriseEdgesItem]:
        read = cast(
            "GetEnterpriseEdgesRead",
            vars(EnterpriseMixin)["get_enterprise_edges"],
        )
        return read(self, request, filters=filters, sort=sort)

    def get_enterprise_edge_links(
        self,
        request: GetEnterpriseEdges,
        *,
        filters: Filter | None = None,
        sort: Sort | None = None,
    ) -> Paged[EnterpriseEdgeLink]:
        read = cast(
            "GetEnterpriseEdgeLinksRead",
            vars(EnterpriseMixin)["get_enterprise_edge_links"],
        )
        return read(self, request, filters=filters, sort=sort)

    def get_link_degradation_details(self, request: RequestT) -> Paged[ItemT]:
        return self._paged("monitoring/getLinkDegradationDetails", request)


class MockListClient[RequestT: BaseModel, ItemT: BaseModel]:
    def __init__(self, items: Sequence[ItemT]) -> None:
        self.items: Sequence[ItemT] = items
        self.captured_requests: list[RequestT] = []

    @property
    def protocol(self) -> VcoClientProtocol:
        return cast("VcoClientProtocol", cast("object", self))

    async def portal_list(
        self,
        _method: str,
        request: RequestT,
        _item_type: type[ItemT],
        **_kwargs: object,
    ) -> Sequence[ItemT]:
        self.captured_requests.append(request)
        return self.items


def require_present[T](value: T | MISSING) -> T:
    """Return a field value, failing the test if Pydantic left it missing."""
    if value is MISSING:
        raise AssertionError("expected a present model field")
    return value


CALLER_TAG: ContextVar[str | None] = ContextVar("caller_tag", default=None)


class TaggedObservation(NamedTuple):
    observation: RequestObservation
    caller_tag: str | None


class CallerTagObserver:
    def __init__(self) -> None:
        self.seen: list[TaggedObservation] = []

    def __call__(self, observation: RequestObservation) -> None:
        self.seen.append(TaggedObservation(observation, CALLER_TAG.get()))
