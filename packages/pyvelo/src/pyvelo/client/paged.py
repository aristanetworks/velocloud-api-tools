"""Lazy reads of paginated VCO methods."""

from __future__ import annotations

from collections.abc import AsyncGenerator, Callable, Generator, Iterable, Sequence
from contextlib import aclosing
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Literal, NamedTuple, cast, final, override

from pydantic import MISSING

from pyvelo.client.exceptions import VcoScanBudgetError
from pyvelo.core import PaginatedResult, PaginatedVcoModel, PaginationMetadata

if TYPE_CHECKING:
    from pyvelo.client.filters.report import FilterReport

type Fetch = Callable[[PaginatedVcoModel], AsyncGenerator[PaginatedResult[Any]]]
type TruncationReason = Literal["max_items", "scan_budget", "short_of_count"]

FILTERED_SCAN_BUDGET = 20_000
COLLECT_SCAN_FACTOR = 10


class Collected[T](NamedTuple):
    """The items read, whether the read stopped early, and why."""

    items: list[T]
    truncated: bool
    reason: TruncationReason | None = None
    scanned: int = 0
    matched: int = 0


@final
@dataclass(slots=True)
class LateReport:
    """A read's filter report, recorded when its first page arrives."""

    value: FilterReport | None = None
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
        self._fetch = fetch
        self._request = request
        self._scan_budget = scan_budget
        self._filtered = False
        self._scanned = 0
        self._matched = 0
        self._truncated = False
        self._truncated_reason: TruncationReason | None = None
        self._transform: Callable[[list[Any]], list[T]] = list
        self._has_more = False
        self._next_page_link: str | None = None
        self._filter_report: FilterReport | None = None
        self._late: LateReport | None = None
        self._sort: tuple[Callable[[Any], Any], bool] | None = None

    @property
    def filter_report(self) -> FilterReport | None:
        """What was filtered and sorted on the VCO and what in pyvelo, if recorded."""
        if self._late is not None:
            return self._late.value
        return self._filter_report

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
        return self._late.missing if self._late is not None else 0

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
        async with aclosing(self._pages(max_items)) as pages:
            async for page in pages:
                room = max_items - len(items)
                items.extend(page[:room])
                self._matched = len(items)
                if len(items) >= max_items and (len(page) > room or self._has_more):
                    self._truncated = True
                    self._truncated_reason = "max_items"
                    break
        return Collected(
            items,
            self._truncated,
            self._truncated_reason,
            self._scanned,
            self._matched,
        )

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
        derived._filter_report = report
        derived._late = None
        return derived

    def reported_late(self, cell: LateReport) -> Paged[T]:
        """The same read whose report is *cell*'s; parts only pyvelo tests budget it."""
        derived = self._derive()
        derived._late = cell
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
        previous = self._transform
        derived = self._derive()
        derived._filtered = self._filtered or budgeted
        derived._transform = lambda page: [x for x in previous(page) if keep(x)]
        return derived

    def map[U](self, fn: Callable[[T], U]) -> Paged[U]:
        """A read of *fn* applied to each item."""
        self._unsorted()
        previous = self._transform
        derived: Paged[U] = self._derive()
        derived._transform = lambda page: [fn(x) for x in previous(page)]
        return derived

    def flat_map[U](self, fn: Callable[[T], Iterable[U]]) -> Paged[U]:
        """A read of the items *fn* makes from each item; ``scanned`` counts rows."""
        self._unsorted()
        previous = self._transform
        derived: Paged[U] = self._derive()
        derived._transform = lambda page: [u for x in previous(page) for u in fn(x)]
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
        derived: Paged[U] = Paged(
            self._fetch, self._request, scan_budget=self._scan_budget
        )
        derived._filtered = self._filtered
        derived._filter_report = self._filter_report
        derived._late = self._late
        derived._sort = self._sort
        derived._transform = cast("Callable[[list[Any]], list[U]]", self._transform)
        return derived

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
        late = self._late.value if self._late is not None else None
        if not self._filtered and (late is None or not late.local_only):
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
        async with aclosing(self._fetch(self._first_request(max_items))) as results:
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
        if len(items) > max_items:
            self._truncated = True
            self._truncated_reason = "max_items"
            items = items[:max_items]
        self._matched = len(items)
        return Collected(
            items,
            self._truncated,
            self._truncated_reason,
            self._scanned,
            self._matched,
        )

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
