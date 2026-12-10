"""Lazy reads of paginated VCO methods."""

from __future__ import annotations

from collections.abc import AsyncGenerator, Callable, Generator, Sequence
from contextlib import aclosing
from typing import Any, NamedTuple, cast, final, override

from pydantic import MISSING

from pyvelo.core import PaginatedResult, PaginatedVcoModel, PaginationMetadata

type Fetch = Callable[[PaginatedVcoModel], AsyncGenerator[PaginatedResult[Any]]]


class Collected[T](NamedTuple):
    """The items read, and whether *max_items* left some unread."""

    items: list[T]
    truncated: bool


@final
class Paged[T]:
    """A lazy read of a paginated VCO method, one request page at a time."""

    def __init__(self, fetch: Fetch, request: PaginatedVcoModel) -> None:
        """Read *request* through *fetch*; nothing is sent until consumed."""
        self._fetch = fetch
        self._request = request
        self._transform: Callable[[list[Any]], list[T]] = list
        self._has_more = False
        self._next_page_link: str | None = None

    @property
    def has_more(self) -> bool:
        """Whether the VCO had more pages when the last read stopped."""
        return self._has_more

    @property
    def next_page_link(self) -> str | None:
        """The cursor of the next page when the last read stopped, or None."""
        return self._next_page_link

    @override
    def __repr__(self) -> str:
        """The request type and the state the last read left."""
        return (
            f"Paged({type(self._request).__name__}, has_more={self._has_more}, "
            f"next_page_link={self._next_page_link!r})"
        )

    def __await__(self) -> Generator[Any, Any, list[T]]:
        """Read every page into one list."""
        return self._read_all().__await__()

    def __aiter__(self) -> AsyncGenerator[T]:
        """Iterate the items, reading each page as needed."""
        return self._rows()

    def pages(self) -> AsyncGenerator[list[T]]:
        """Each page of items, in order, reading no page the caller does not ask for."""
        return self._pages(None)

    async def collect(self, max_items: int) -> Collected[T]:
        """The first *max_items* items, reading no page past them."""
        if max_items < 1:
            raise ValueError("max_items must be at least 1")
        items: list[T] = []
        async with aclosing(self._pages(max_items)) as pages:
            async for page in pages:
                room = max_items - len(items)
                items.extend(page[:room])
                if len(items) >= max_items:
                    return Collected(items, len(page) > room or self._has_more)
        return Collected(items, truncated=False)

    def filter(self, keep: Callable[[T], bool]) -> Paged[T]:
        """A read of the items *keep* accepts."""
        previous = self._transform
        derived = self._derive()
        derived._transform = lambda page: [x for x in previous(page) if keep(x)]
        return derived

    def map[U](self, fn: Callable[[T], U]) -> Paged[U]:
        """A read of *fn* applied to each item."""
        previous = self._transform
        derived: Paged[U] = self._derive()
        derived._transform = lambda page: [fn(x) for x in previous(page)]
        return derived

    @classmethod
    def from_pages(cls, pages: Sequence[Sequence[T]]) -> Paged[T]:
        """A read over fixed *pages*, for mocks."""
        last = len(pages) - 1

        async def fetch(_request: PaginatedVcoModel) -> AsyncGenerator[Any]:
            for index, page in enumerate(pages):
                more = index < last
                meta = PaginationMetadata(
                    more=more, next_page_link=f"p{index}" if more else None
                )
                yield PaginatedResult.model_construct(metadata=meta, data=list(page))

        return cls(fetch, PaginatedVcoModel())

    def _derive[U](self) -> Paged[U]:
        return Paged(self._fetch, self._request)

    def _first_request(self, max_items: int | None) -> PaginatedVcoModel:
        request = self._request
        cls = type(request)
        unset = (
            "limit" not in request.model_fields_set
            or getattr(request, "limit", None) is MISSING
        )
        if "limit" not in cls.model_fields:
            return request
        if unset:
            return request.model_copy(update={"limit": cls.page_size_for(max_items)})
        limit = cast("int", getattr(request, "limit"))  # noqa: B009
        if limit > cls.max_page_size:
            return request.model_copy(update={"limit": cls.max_page_size})
        return request

    async def _pages(self, max_items: int | None) -> AsyncGenerator[list[T]]:
        self._has_more = False
        self._next_page_link = None
        async with aclosing(self._fetch(self._first_request(max_items))) as results:
            async for result in results:
                meta = result.metadata
                self._has_more = meta.more
                self._next_page_link = meta.next_page_link if meta.more else None
                yield self._transform(result.data)

    async def _rows(self) -> AsyncGenerator[T]:
        async with aclosing(self._pages(None)) as pages:
            async for page in pages:
                for item in page:
                    yield item

    async def _read_all(self) -> list[T]:
        items: list[T] = []
        async with aclosing(self._pages(None)) as pages:
            async for page in pages:
                items.extend(page)
        return items
