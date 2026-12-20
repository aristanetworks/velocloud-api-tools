"""Lazy reads of paginated VCO methods."""

from __future__ import annotations

from collections.abc import (
    AsyncGenerator,
    Callable,
    Generator,
    Iterable,
    Mapping,
    Sequence,
)
from contextlib import aclosing
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Final, Literal, cast, final, override

from pydantic import MISSING

from pyvelo.client.exceptions import VcoScanBudgetError
from pyvelo.core import PaginatedResult, PaginatedVcoModel, PaginationMetadata

if TYPE_CHECKING:
    from pyvelo.client.filters.report import FilterReport

type _Page = PaginatedResult[Any]
type Fetch = Callable[[PaginatedVcoModel], AsyncGenerator[_Page]]
type TruncationReason = Literal[
    "max_items", "scan_budget", "short_of_count", "unverified"
]

FILTERED_SCAN_BUDGET = 20_000
COLLECT_SCAN_FACTOR = 10
_NOT_READ_WHEN_PAGED: Final[Mapping[str, str]] = {
    "count": (
        "count asks the VCO for a total instead of rows, which a paged read does "
        "not read; use the read's count operation where it has one, such as "
        "get_link_degradation_details.count"
    ),
    "prev_page_link": (
        "prev_page_link is not read by a paged read, which pages forward, so the "
        "read would not start where it asks"
    ),
}


@final
@dataclass(frozen=True, slots=True)
class Collected[T]:
    """The items read, whether the read stopped early, and why."""

    items: list[T]
    truncated: bool
    reason: TruncationReason | None = None
    scanned: int = 0
    matched: int = 0
    missing: int = 0
    rest: Paged[T] | None = field(default=None, compare=False, repr=False)
    """The read of what this collect left, from where it stopped; None if nothing."""


@final
@dataclass(slots=True)
class ReadRecord:
    """What a read and the reads derived from it record as they are read."""

    filter_report: FilterReport | None = None
    """What was filtered and sorted on the VCO and what in pyvelo."""
    missing: int = 0
    """Rows the VCO counted that the read could not return."""


@final
class Paged[T]:
    """A lazy read of a paginated VCO method, one request page at a time.

    Awaiting a read the scan budget stopped raises ``VcoScanBudgetError``; ``collect``,
    ``async for`` and ``pages()`` end instead and report it in ``truncated_reason``.
    A ``sorted`` read serves nothing until it has read to the end, and every reading
    mode raises when the budget stopped it first.
    """

    def __init__(
        self,
        fetch: Fetch,
        request: PaginatedVcoModel,
        *,
        scan_budget: int | None = None,
    ) -> None:
        """Read *request* through *fetch*; nothing is sent until consumed."""
        if scan_budget is not None and scan_budget < 0:
            raise ValueError("scan_budget must not be negative")
        for name in request.model_dump(
            by_alias=False, include=set(_NOT_READ_WHEN_PAGED)
        ):
            raise ValueError(_NOT_READ_WHEN_PAGED[name])
        self._fetch = fetch
        self._request = request
        self._scan_budget = scan_budget
        self._filtered = False
        self._scanned = 0
        self._matched = 0
        self._truncated = False
        self._truncated_reason: TruncationReason | None = None
        self._transform: Callable[[list[Any]], list[T]] = list
        self._head: list[Any] = []
        self._head_transform: Callable[[list[Any]], list[T]] = list
        self._sent: PaginatedVcoModel | None = None
        self._has_more = False
        self._next_page_link: str | None = None
        self._record = ReadRecord()
        self._sort: tuple[Callable[[Any], Any], bool] | None = None

    @property
    def filter_report(self) -> FilterReport | None:
        """What was filtered and sorted on the VCO and what in pyvelo, if recorded."""
        return self._record.filter_report

    @property
    def has_more(self) -> bool:
        """Whether the VCO had more pages when the last read stopped."""
        return self._has_more

    @property
    def next_page_link(self) -> str | None:
        """The next page's cursor; a read stopped mid-page loses the rest on resume."""
        return self._next_page_link

    @property
    def scanned(self) -> int:
        """Rows received from the VCO by the last read, before filtering."""
        return self._scanned

    @property
    def matched(self) -> int:
        """Items the last read returned or yielded, after filtering."""
        return self._matched

    @property
    def truncated(self) -> bool:
        """Whether the last read stopped early on a limit or came up short of count."""
        return self._truncated

    @property
    def missing(self) -> int:
        """Rows the VCO counted that the last read lacks so far, whatever stopped it."""
        return self._record.missing

    @property
    def truncated_reason(self) -> TruncationReason | None:
        """The limit that stopped the last read, ``short_of_count``, or None."""
        return self._truncated_reason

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
        if self._sort is not None:
            return self._sorted_pages(self._sort)
        return self._pages(None)

    async def collect(self, max_items: int) -> Collected[T]:
        """The first *max_items* items, reading no page past them."""
        if max_items < 1:
            raise ValueError("max_items must be at least 1")
        if self._sort is not None:
            return await self._collect_sorted(max_items, self._sort)
        items: list[T] = []
        left: list[T] = []
        async with aclosing(self._pages(max_items)) as pages:
            async for page in pages:
                room = max_items - len(items)
                items.extend(page[:room])
                self._matched = len(items)
                if len(items) >= max_items and (len(page) > room or self._has_more):
                    self._truncated = True
                    self._truncated_reason = "max_items"
                    left = page[room:]
                    break
        return self._collected(items, self._continuation(left))

    async def batches(self, size: int) -> AsyncGenerator[list[T]]:
        """Lists of at most *size* items, each collected where the one before stopped.

        Each list gets a fresh scan budget. A budget stop with items yields them and
        reads on; a budget stop with none raises ``VcoScanBudgetError``. A sorted read
        reads to the end once, then serves its lists.
        """
        if size < 1:
            raise ValueError("size must be at least 1")
        read: Paged[T] | None = self
        while read is not None:
            collected = await read.collect(size)
            if not collected.items and collected.reason == "scan_budget":
                raise VcoScanBudgetError(
                    scanned=collected.scanned,
                    matched=0,
                    scan_budget=read._budget(size),
                )
            if collected.items:
                yield collected.items
            read = collected.rest

    def within(self, scan_budget: int) -> Paged[T]:
        """The same read stopping after *scan_budget* VCO rows; 0 is unlimited."""
        if scan_budget < 0:
            raise ValueError("scan_budget must not be negative")
        derived = self._derive()
        derived._scan_budget = scan_budget
        return derived

    def reported(self, report: FilterReport) -> Paged[T]:
        """The same read recording *report* as what was filtered where."""
        derived = self._derive()
        derived._record = ReadRecord(filter_report=report)
        return derived

    def recorded(self, record: ReadRecord) -> Paged[T]:
        """The same read whose report and missing count are *record*'s.

        Its parts only pyvelo tests budget it.
        """
        derived = self._derive()
        derived._record = record
        return derived

    def sorted(self, key: Callable[[T], object], *, reverse: bool = False) -> Paged[T]:
        """The items in *key* order, served once every page is read within the budget.

        A ``filter`` may follow it; ``map`` and ``flat_map`` may not. A budget or
        ``within`` stop before the last page raises in every reading mode, since a
        partly read list is not in order. ``collect(n)`` reads to the end, then cuts.
        """
        if self._sort is not None:
            raise ValueError("this read is already sorted; call sorted() once")
        derived = self._derive()
        derived._sort = (key, reverse)
        return derived

    def filter(self, keep: Callable[[T], bool], *, budgeted: bool = True) -> Paged[T]:
        """A read of the items *keep* accepts; unbudgeted drops spend no scan budget."""
        derived = self._then(lambda page: [x for x in page if keep(x)])
        derived._filtered = self._filtered or budgeted
        return derived

    def map[U](self, fn: Callable[[T], U]) -> Paged[U]:
        """A read of *fn* applied to each item."""
        self._unsorted()
        return self._then(lambda page: [fn(x) for x in page])

    def flat_map[U](self, fn: Callable[[T], Iterable[U]]) -> Paged[U]:
        """A read of the items *fn* makes from each item; ``scanned`` counts rows."""
        self._unsorted()
        return self._then(lambda page: [u for x in page for u in fn(x)])

    @classmethod
    def from_pages(cls, pages: Sequence[Sequence[T]]) -> Paged[T]:
        """A read over fixed *pages*, for mocks."""
        last = len(pages) - 1

        async def fetch(
            request: PaginatedVcoModel,
        ) -> AsyncGenerator[_Page]:
            link = request.next_page_link
            start = 0 if link is MISSING else int(link.removeprefix("p")) + 1
            for index in range(start, len(pages)):
                page = pages[index]
                more = index < last
                meta = PaginationMetadata(
                    more=more, next_page_link=f"p{index}" if more else None
                )
                yield PaginatedResult.model_construct(metadata=meta, data=list(page))

        return cls(fetch, PaginatedVcoModel())

    def _derive[U](self) -> Paged[U]:
        derived: Paged[U] = Paged(
            self._fetch, self._request, scan_budget=self._scan_budget
        )
        derived._filtered = self._filtered
        derived._record = self._record
        derived._sort = self._sort
        derived._transform = cast("Callable[[list[Any]], list[U]]", self._transform)
        derived._head = self._head
        derived._head_transform = cast(
            "Callable[[list[Any]], list[U]]", self._head_transform
        )
        return derived

    def _then[U](self, step: Callable[[list[T]], list[U]]) -> Paged[U]:
        transform, head_transform = self._transform, self._head_transform
        derived: Paged[U] = self._derive()
        derived._transform = lambda page: step(transform(page))
        derived._head_transform = lambda page: step(head_transform(page))
        return derived

    def _continuation(self, left: list[T]) -> Paged[T] | None:
        """The read serving *left*, then the pages after the last one read."""
        link = self._next_page_link
        if self._sent is None:
            fetch, request = self._fetch, self._request
        elif not self._has_more or self._truncated_reason == "short_of_count":
            if not left:
                return None
            fetch, request = _no_pages, self._request
        elif link is None:
            fetch, request = _no_link, self._request
        else:
            fetch = self._fetch
            request = self._sent.model_copy(update={"next_page_link": link})
        rest: Paged[T] = Paged(fetch, request, scan_budget=self._scan_budget)
        rest._filtered = self._filtered
        rest._record = self._record
        rest._transform = self._transform
        rest._head = left
        return rest

    def _collected(self, items: list[T], rest: Paged[T] | None) -> Collected[T]:
        return Collected(
            items,
            self._truncated,
            self._truncated_reason,
            self._scanned,
            self._matched,
            self.missing,
            rest,
        )

    def _unsorted(self) -> None:
        if self._sort is not None:
            raise ValueError(
                "map and flat_map cannot follow sorted(): the sort key reads the "
                "items as they are when sorted() is called; apply them before "
                "sorted()"
            )

    def _budget(self, max_items: int | None) -> int:
        if self._scan_budget is not None:
            return self._scan_budget
        report = self._record.filter_report
        if not self._filtered and (report is None or not report.local_only):
            return 0
        if max_items is None:
            return FILTERED_SCAN_BUDGET
        return COLLECT_SCAN_FACTOR * max_items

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
            size = cls.page_size_for(None if self._filtered else max_items)
            return request.model_copy(update={"limit": size})
        limit = cast("int", getattr(request, "limit"))  # noqa: B009
        if limit > cls.max_page_size:
            return request.model_copy(update={"limit": cls.max_page_size})
        return request

    async def _pages(
        self, max_items: int | None, *, count: bool = True
    ) -> AsyncGenerator[list[T]]:
        self._has_more = False
        self._next_page_link = None
        self._scanned = self._matched = 0
        self._truncated = False
        self._truncated_reason = None
        self._sent = None
        if self._head:
            self._has_more = self._fetch is not _no_pages
            if self._has_more and self._request.next_page_link is not MISSING:
                self._next_page_link = self._request.next_page_link
            head = self._head_transform(self._head)
            if count and max_items is None:
                self._matched += len(head)
            yield head
        self._sent = self._first_request(max_items)
        async with aclosing(self._fetch(self._sent)) as results:
            async for result in results:
                budget = self._budget(max_items)
                meta = result.metadata
                self._has_more = meta.more
                self._next_page_link = meta.next_page_link if meta.more else None
                self._scanned += len(result.data)
                page = self._transform(result.data)
                if count and max_items is None:
                    self._matched += len(page)
                yield page
                if budget and self._scanned >= budget and meta.more:
                    self._truncated = True
                    self._truncated_reason = "scan_budget"
                    return
        if self.missing:
            self._truncated = True
            self._truncated_reason = "short_of_count"

    async def _rows(self) -> AsyncGenerator[T]:
        if self._sort is not None:
            items = await self._read_sorted(self._sort)
            self._matched = 0
            for item in items:
                self._matched += 1
                yield item
            return
        async with aclosing(self._pages(None, count=False)) as pages:
            async for page in pages:
                for item in page:
                    self._matched += 1
                    yield item

    async def _read_sorted(self, sort: tuple[Callable[[Any], Any], bool]) -> list[T]:
        key, reverse = sort
        items: list[T] = []
        async with aclosing(self._pages(None)) as pages:
            async for page in pages:
                items.extend(page)
        if self._truncated_reason == "scan_budget":
            raise VcoScanBudgetError(
                scanned=self._scanned,
                matched=len(items),
                scan_budget=self._budget(None),
                sorted_read=True,
            )
        items.sort(key=key, reverse=reverse)
        return items

    async def _sorted_pages(
        self, sort: tuple[Callable[[Any], Any], bool]
    ) -> AsyncGenerator[list[T]]:
        items = await self._read_sorted(sort)
        self._matched = len(items)
        yield items

    async def _collect_sorted(
        self, max_items: int, sort: tuple[Callable[[Any], Any], bool]
    ) -> Collected[T]:
        items = await self._read_sorted(sort)
        left: list[T] = []
        if len(items) > max_items:
            self._truncated = True
            self._truncated_reason = "max_items"
            items, left = items[:max_items], items[max_items:]
        self._matched = len(items)
        return self._collected(items, self._continuation(left))

    async def _read_all(self) -> list[T]:
        if self._sort is not None:
            items = await self._read_sorted(self._sort)
            self._matched = len(items)
            return items
        items: list[T] = []
        async with aclosing(self._pages(None)) as pages:
            async for page in pages:
                items.extend(page)
        if self._truncated_reason == "scan_budget":
            raise VcoScanBudgetError(
                scanned=self._scanned,
                matched=self._matched,
                scan_budget=self._budget(None),
            )
        return items


_NO_PAGES: Final[tuple[PaginatedResult[Any], ...]] = ()


async def _no_pages(
    _request: PaginatedVcoModel,
) -> AsyncGenerator[_Page]:
    for page in _NO_PAGES:
        yield page


async def _no_link(_request: PaginatedVcoModel) -> AsyncGenerator[_Page]:
    for page in _NO_PAGES:
        yield page
    raise ValueError(
        "this read gives no page link to continue from; read it with async for "
        "or pages() instead of continuing a collect"
    )
