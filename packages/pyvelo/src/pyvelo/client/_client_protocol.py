"""The transport contract shared by operation groups."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, Literal, Protocol

from pydantic import BaseModel

if TYPE_CHECKING:
    import uuid
    from collections.abc import AsyncGenerator, Mapping, Sequence

    import httpx2

    from pyvelo.client.paged import Paged
    from pyvelo.client.schemas.search import SearchReply
    from pyvelo.core import PaginatedResult, PaginatedVcoModel, VcoModel


class VcoClientBaseProtocol(Protocol):
    """Send requests without depending on the groups that use them."""

    @property
    def read_only(self) -> bool: ...

    @property
    def vco_fingerprint(self) -> str: ...

    def _http_client(self) -> httpx2.AsyncClient: ...

    async def portal[T: BaseModel](
        self,
        method: str,
        request: VcoModel,
        result_type: type[T],
        *,
        validation_context: dict[str, Any] | None = None,
    ) -> T: ...

    async def portal_list[T: BaseModel](
        self,
        method: str,
        request: VcoModel,
        item_type: type[T],
        *,
        hint: Literal["list"] | None = None,
    ) -> Sequence[T]: ...

    async def search(
        self,
        resource: str,
        enterprise_logical_id: uuid.UUID,
        params: Mapping[str, str],
    ) -> SearchReply: ...

    def portal_paginated[T: BaseModel](
        self, method: str, request: PaginatedVcoModel, item_type: type[T]
    ) -> AsyncGenerator[PaginatedResult[T]]: ...

    def paged[T: BaseModel](
        self,
        method: str,
        request: PaginatedVcoModel,
        item_type: type[T],
        *,
        scan_budget: int | None = None,
    ) -> Paged[T]: ...
