from collections.abc import AsyncGenerator, Sequence
from contextlib import aclosing
from itertools import pairwise
from typing import Any, ClassVar, final

import pytest
from pydantic import MISSING
from pyvelo.client import Collected, Paged, VcoScanBudgetError
from pyvelo.client.filters.report import FilterReport
from pyvelo.client.paged import ReadRecord
from pyvelo.core import (
    PaginatedResult,
    PaginatedVcoModel,
    PaginationMetadata,
    VcoModel,
)
from pyvelo.core.filters import F


class Item(VcoModel):
    n: int


class Req(PaginatedVcoModel):
    max_page_size: ClassVar[int] = 50
    limit: int | MISSING = MISSING  # ty: ignore[invalid-type-form]


class DefaultLimitReq(PaginatedVcoModel):
    max_page_size: ClassVar[int] = 50
    limit: int = 200


@final
class FakeFetch:
    def __init__(self, pages: Sequence[Sequence[Item]]) -> None:
        self.pages = pages
        self.requests: list[PaginatedVcoModel] = []
        self.served = 0
        self.closed = False

    def __call__(self, request: PaginatedVcoModel) -> AsyncGenerator[Any]:
        self.requests.append(request)
        link = request.next_page_link
        start = int(link[1:]) + 1 if isinstance(link, str) and link[1:].isdigit() else 0
        return self._run(start)

    async def _run(self, start: int) -> AsyncGenerator[PaginatedResult[Item]]:
        last = len(self.pages) - 1
        try:
            for index, page in list(enumerate(self.pages))[start:]:
                self.served += 1
                more = index < last
                meta = PaginationMetadata(
                    more=more, next_page_link=f"p{index}" if more else None
                )
                yield PaginatedResult.model_construct(metadata=meta, data=list(page))
        except GeneratorExit:
            self.closed = True
            raise


def items(count: int) -> list[Item]:
    return [Item(n=i) for i in range(count)]


def make(
    pages: Sequence[Sequence[Item]], request: PaginatedVcoModel | None = None
) -> tuple[Paged[Item], FakeFetch]:
    fetch = FakeFetch(pages)
    return Paged(fetch, request if request is not None else Req()), fetch


async def test_await_reads_every_page() -> None:
    i = items(3)
    paged, _ = make([i[:2], i[2:]])
    assert await paged == i
    assert not paged.has_more


async def test_rows_in_order() -> None:
    i = items(3)
    paged, _ = make([i[:2], i[2:]])
    assert [x async for x in paged] == i


async def test_pages_in_order() -> None:
    i = items(3)
    paged, _ = make([i[:2], i[2:]])
    assert [p async for p in paged.pages()] == [i[:2], i[2:]]


async def test_collect_stops_at_max_items() -> None:
    i = items(4)
    paged, fetch = make([i[:2], i[2:]])
    got = await paged.collect(1)
    assert got == Collected(
        [i[0]], truncated=True, reason="max_items", scanned=2, matched=1
    )
    assert fetch.served == 1
    assert fetch.closed
    assert paged.has_more
    assert paged.next_page_link == "p0"


async def test_collect_exact_fill_on_last_page_not_truncated() -> None:
    i = items(3)
    paged, _ = make([i[:2], i[2:]])
    assert await paged.collect(3) == Collected(
        i, truncated=False, reason=None, scanned=3, matched=3
    )


async def test_collect_exact_fill_with_more_pages_truncated() -> None:
    i = items(3)
    paged, _ = make([i[:2], i[2:]])
    assert await paged.collect(2) == Collected(
        i[:2], truncated=True, reason="max_items", scanned=2, matched=2
    )


async def test_collect_rejects_max_items_below_one() -> None:
    paged, _ = make([[]])
    with pytest.raises(ValueError, match="at least 1"):
        await paged.collect(0)


async def test_collect_sets_page_size_when_limit_unset() -> None:
    paged, fetch = make([items(1)])
    await paged.collect(5)
    assert fetch.requests[0].model_dump()["limit"] == 5


async def test_collect_page_size_capped_at_max_page_size() -> None:
    paged, fetch = make([items(1)])
    await paged.collect(10_000)
    assert fetch.requests[0].model_dump()["limit"] == Req.max_page_size


async def test_other_modes_use_max_page_size() -> None:
    paged, fetch = make([items(1)])
    await paged
    assert fetch.requests[0].model_dump()["limit"] == Req.max_page_size


async def test_default_limit_is_unset() -> None:
    paged, fetch = make([items(1)], DefaultLimitReq())
    await paged
    assert fetch.requests[0].model_dump()["limit"] == DefaultLimitReq.max_page_size


async def test_explicit_limit_above_the_largest_page_is_clamped() -> None:
    request = Req(limit=500)
    paged, fetch = make([items(1)], request)
    await paged
    assert fetch.requests[0].model_dump()["limit"] == Req.max_page_size
    assert request.limit == 500


async def test_budgeted_filter_collect_asks_for_the_largest_page() -> None:
    paged, fetch = make([items(1)])
    await paged.filter(bool).collect(5)
    assert fetch.requests[0].model_dump()["limit"] == Req.max_page_size
    paged, fetch = make([items(1)])
    await paged.collect(5)
    assert fetch.requests[0].model_dump()["limit"] == 5
    paged, fetch = make([items(1)])
    await paged.filter(bool, budgeted=False).collect(5)
    assert fetch.requests[0].model_dump()["limit"] == 5


async def test_explicit_limit_kept() -> None:
    paged, fetch = make([items(1)], Req(limit=7))
    await paged.collect(100)
    assert fetch.requests[0].model_dump()["limit"] == 7


async def test_request_never_mutated() -> None:
    request = Req()
    paged, _ = make([items(2), items(2)], request)
    before = request.model_dump()
    await paged.collect(1)
    await paged
    assert request.model_dump() == before
    assert "limit" not in request.model_fields_set


async def test_second_read_starts_at_request_cursor() -> None:
    i = items(3)
    paged, fetch = make([i[:2], i[2:]])
    await paged.collect(1)
    assert await paged == i
    assert not paged.has_more
    assert paged.next_page_link is None
    assert [r.next_page_link for r in fetch.requests] == [MISSING, MISSING]


async def test_starts_from_request_next_page_link() -> None:
    paged, fetch = make([items(1)], Req().model_copy(update={"next_page_link": "c9"}))
    await paged
    assert fetch.requests[0].next_page_link == "c9"


async def test_filter_counts_kept_items() -> None:
    i = items(6)
    paged, fetch = make([i[:2], i[2:4], i[4:]])
    got = await paged.filter(lambda x: x.n % 2 == 0).collect(2)
    assert [x.n for x in got.items] == [0, 2]
    assert got.truncated
    assert fetch.served == 2


async def test_derived_read_has_its_own_state() -> None:
    i = items(4)
    paged, _ = make([i[:2], i[2:]])
    derived = paged.filter(lambda x: x.n > 0)
    await derived.collect(1)
    assert derived.has_more
    assert not paged.has_more
    assert paged.next_page_link is None


async def test_map_applies_per_item() -> None:
    paged, _ = make([items(3)])
    assert await paged.map(lambda x: x.n) == [0, 1, 2]


async def test_filter_and_map_are_lazy() -> None:
    paged, fetch = make([items(3)])
    _ = paged.filter(lambda x: x.n > 0).map(lambda x: x.n)
    assert fetch.served == 0


async def test_break_in_rows_closes_pages() -> None:
    i = items(4)
    paged, fetch = make([i[:2], i[2:]])
    async with aclosing(aiter(paged)) as rows:
        async for _ in rows:
            break
    assert fetch.served == 1
    assert fetch.closed


async def test_break_in_pages_closes_pages() -> None:
    i = items(4)
    paged, fetch = make([i[:2], i[2:]])
    async with aclosing(paged.pages()) as pages:
        async for _ in pages:
            break
    assert fetch.served == 1
    assert fetch.closed


async def test_nothing_sent_until_consumed() -> None:
    _, fetch = make([items(1)])
    assert fetch.served == 0
    assert fetch.requests == []


async def test_from_pages_round_trip() -> None:
    a, b = items(2)
    assert await Paged.from_pages([[a], [b]]) == [a, b]
    assert (await Paged.from_pages([[a], [b]]).collect(1)).truncated


async def test_repr_names_request_and_state() -> None:
    paged, _ = make([items(2), items(2)])
    await paged.collect(1)
    assert repr(paged) == "Paged(Req, has_more=True, next_page_link='p0')"


def rows(pages: int, size: int) -> list[list[Item]]:
    return [items(size) for _ in range(pages)]


def keep_none(_x: Item) -> bool:
    return False


async def test_no_filter_is_unbounded() -> None:
    paged, _ = make(rows(3, 2))
    assert len(await paged) == 6
    assert paged.scanned == 6
    assert not paged.truncated


async def test_filter_collect_default_budget_is_ten_times_max_items() -> None:
    paged, _ = make(rows(50, 2))
    filtered = paged.filter(keep_none)
    got = await filtered.collect(1)
    assert got.items == []
    assert got.truncated
    assert got.reason == "scan_budget"
    assert got.matched == 0
    assert got.scanned in range(10, 12)
    assert filtered.truncated_reason == "scan_budget"


async def test_filter_other_modes_default_budget_20000() -> None:
    paged, fetch = make(rows(30, 2000))
    filtered = paged.filter(keep_none)
    with pytest.raises(VcoScanBudgetError):
        await filtered
    assert filtered.scanned == 20_000
    assert filtered.truncated_reason == "scan_budget"
    assert fetch.served == 10


async def test_within_sets_budget_without_filter() -> None:
    paged, _ = make(rows(5, 2))
    limited = paged.within(4)
    with pytest.raises(VcoScanBudgetError):
        await limited
    assert limited.truncated
    assert limited.truncated_reason == "scan_budget"
    assert not paged.truncated
    assert paged.scanned == 0


async def test_within_zero_is_unlimited_with_filter() -> None:
    paged, fetch = make(rows(30, 2000))
    filtered = paged.filter(keep_none).within(0)
    assert await filtered == []
    assert fetch.served == 30
    assert not filtered.truncated


def test_within_negative_raises() -> None:
    paged, _ = make([[]])
    with pytest.raises(ValueError, match="scan_budget"):
        paged.within(-1)


async def test_budget_not_truncated_when_vco_has_no_more() -> None:
    paged, _ = make(rows(2, 2))
    limited = paged.within(4)
    assert len(await limited) == 4
    assert not limited.truncated
    assert limited.truncated_reason is None


async def test_max_items_reason() -> None:
    i = items(4)
    paged, _ = make([i[:2], i[2:]])
    assert await paged.collect(1) == Collected(
        [i[0]], truncated=True, reason="max_items", scanned=2, matched=1
    )


async def test_budget_applies_in_pages_and_rows_modes() -> None:
    paged, fetch = make(rows(5, 2))
    in_pages = paged.within(3)
    assert len([p async for p in in_pages.pages()]) == 2
    assert fetch.served == 2
    assert in_pages.truncated_reason == "scan_budget"
    again, _ = make(rows(5, 2))
    limited = again.within(3)
    assert len([x async for x in limited]) == 4
    assert limited.truncated_reason == "scan_budget"


async def test_budget_stop_closes_fetch() -> None:
    paged, fetch = make(rows(5, 2))
    with pytest.raises(VcoScanBudgetError):
        await paged.within(3)
    assert fetch.closed


async def test_max_items_wins_when_both_reached_on_same_page() -> None:
    paged, _ = make(rows(5, 2))
    got = await paged.within(2).collect(2)
    assert got.truncated
    assert got.reason == "max_items"


async def test_matched_counts_yielded_rows_on_break() -> None:
    i = items(4)
    paged, _ = make([i[:3], i[3:]])
    async with aclosing(aiter(paged)) as rows:
        async for _ in rows:
            break
    assert paged.matched == 1


async def test_budget_survives_filter_and_map() -> None:
    paged, _ = make(rows(5, 2))
    derived = paged.within(2).filter(lambda x: x.n == 0).map(lambda x: x.n)
    assert (await derived.collect(10)).items == [0]
    assert derived.scanned == 2
    assert derived.matched == 1
    assert derived.truncated_reason == "scan_budget"


async def test_counts_reset_between_reads() -> None:
    paged, _ = make(rows(5, 2))
    limited = paged.within(2)
    _ = [x async for x in limited]
    assert limited.truncated
    _ = [x async for x in limited]
    assert limited.scanned == 2
    assert limited.matched == 2
    done, _ = make(rows(1, 2))
    _ = await done
    assert done.scanned == 2
    _ = await done
    assert done.scanned == 2
    assert not done.truncated


async def test_unbudgeted_filter_reads_every_page() -> None:
    pages = [[1, 2] * 15_000, [3] * 10]
    paged = Paged.from_pages(pages).filter(lambda x: x != 2, budgeted=False)
    assert len(await paged) == 15_010
    assert paged.truncated is False


async def test_unbudgeted_filter_keeps_earlier_budgeted_filter() -> None:
    paged, _ = make(rows(30, 2000))
    filtered = paged.filter(keep_none).filter(bool, budgeted=False)
    got = await filtered.collect(1)
    assert got.reason == "scan_budget"


async def test_await_raises_when_budget_stops_read() -> None:
    paged = Paged.from_pages([[1] * 10, [1] * 10, [1] * 10]).filter(bool).within(15)
    with pytest.raises(VcoScanBudgetError) as err:
        await paged
    assert (err.value.scanned, err.value.scan_budget) == (20, 15)
    assert err.value.matched == 20
    assert "collect()" in str(err.value)


async def test_collect_reports_budget_stop_without_raising() -> None:
    got = await Paged.from_pages([[1] * 10] * 3).filter(bool).within(15).collect(100)
    assert got.truncated
    assert got.reason == "scan_budget"


async def test_async_for_ends_and_flags_budget_stop() -> None:
    paged = Paged.from_pages([[1] * 10] * 3).filter(bool).within(15)
    got = [x async for x in paged]
    assert len(got) == 20
    assert paged.truncated_reason == "scan_budget"


def link_counts(*pages: Sequence[int]) -> tuple[Paged[int], FakeFetch]:
    paged, fetch = make([[Item(n=n) for n in page] for page in pages])
    return paged.flat_map(lambda x: range(x.n)), fetch


async def test_flat_map_counts_rows_and_items() -> None:
    paged, _ = link_counts([2, 0], [3])
    assert await paged == [0, 1, 0, 1, 2]
    assert paged.scanned == 3
    assert paged.matched == 5


async def test_flat_map_collect_cuts_mid_row_and_flags() -> None:
    paged, _ = link_counts([2, 0], [3])
    assert await paged.collect(3) == Collected(
        [0, 1, 0], truncated=True, reason="max_items", scanned=3, matched=3
    )


async def test_flat_map_collect_with_rows_left_flags() -> None:
    paged, fetch = link_counts([2, 0], [3])
    got = await paged.collect(2)
    assert got.truncated
    assert got.reason == "max_items"
    assert fetch.served == 1


async def test_flat_map_collect_ending_at_the_last_item_not_truncated() -> None:
    paged, _ = link_counts([2, 0], [3])
    got = await paged.collect(5)
    assert got.items == [0, 1, 0, 1, 2]
    assert not got.truncated
    assert got.reason is None


async def test_flat_map_is_not_budgeted() -> None:
    paged, fetch = link_counts([0] * 11, [1])
    assert await paged.collect(1) == Collected(
        [0], truncated=False, reason=None, scanned=12, matched=1
    )
    assert fetch.served == 2


async def test_collect_ending_at_the_last_page_reads_it_to_the_end() -> None:
    i = items(3)
    paged, fetch = make([i[:2], i[2:]])
    _ = await paged.collect(3)
    assert not fetch.closed


REPORT = FilterReport(sent=(), local=())


def scrambled(*pages: Sequence[int]) -> tuple[Paged[Item], FakeFetch]:
    return make([[Item(n=n) for n in page] for page in pages])


def by_n(item: Item) -> int:
    return item.n


async def test_report_survives_derivations() -> None:
    paged, _ = make(rows(2, 2))
    assert paged.filter_report is None
    reported = paged.reported(REPORT)
    assert reported.filter_report is REPORT
    assert paged.filter_report is None
    assert reported.within(3).filter_report is REPORT
    assert reported.filter(bool).filter_report is REPORT
    assert reported.map(by_n).filter_report is REPORT
    assert reported.flat_map(lambda x: [x]).filter_report is REPORT
    assert reported.sorted(by_n).filter_report is REPORT
    assert reported.sorted(by_n).within(3).filter_report is REPORT
    assert await reported.map(by_n) == [0, 1, 0, 1]


async def test_a_late_report_is_read_from_its_record_by_every_derived_read() -> None:
    paged, _ = make(rows(2, 2))
    record = ReadRecord()
    late = paged.recorded(record)
    derived = late.filter(bool).within(3).map(by_n)
    assert late.filter_report is None
    assert derived.filter_report is None
    record.filter_report = REPORT
    assert late.filter_report is REPORT
    assert derived.filter_report is REPORT
    assert paged.filter_report is None


async def test_a_late_report_with_local_parts_budgets_an_unbudgeted_filter() -> None:
    without, _ = make(rows(10, 2))
    plain = (
        await without.recorded(ReadRecord())
        .filter(keep_none, budgeted=False)
        .collect(1)
    )
    assert (plain.scanned, plain.truncated) == (20, False)
    record = ReadRecord(FilterReport(sent=(), local=(F.n == 1,)))
    paged, _ = make(rows(10, 2))
    late = await paged.recorded(record).filter(keep_none, budgeted=False).collect(1)
    assert (late.scanned, late.reason) == (10, "scan_budget")


async def test_a_late_report_of_parts_also_sent_spends_no_budget() -> None:
    record = ReadRecord(FilterReport(sent=(F.n == 1,), local=(F.n == 1,)))
    paged, _ = make(rows(10, 2))
    late = await paged.recorded(record).filter(keep_none, budgeted=False).collect(1)
    assert (late.scanned, late.truncated) == (20, False)


async def test_a_read_missing_rows_is_truncated_at_its_end() -> None:
    paged, _ = make(rows(2, 2))
    late = paged.recorded(ReadRecord(missing=3))

    assert len(await late) == 4
    assert (late.truncated, late.truncated_reason, late.missing) == (
        True,
        "short_of_count",
        3,
    )
    got = await late.collect(1)
    assert (got.truncated, got.reason) == (True, "max_items")


def test_derived_reads_share_the_read_record() -> None:
    paged, _ = make(rows(2, 2))
    record = ReadRecord()
    recorded = paged.recorded(record)
    filtered = recorded.filter(bool)
    ordered = recorded.sorted(by_n)
    reported = recorded.reported(REPORT)
    record.missing = 3
    assert (filtered.missing, ordered.missing) == (3, 3)
    assert (reported.missing, reported.filter_report) == (0, REPORT)
    record.filter_report = FilterReport(sent=(), local=(F.n == 1,))
    assert reported.filter_report is REPORT


def test_a_report_set_after_a_late_one_replaces_it() -> None:
    paged, _ = make(rows(2, 2))
    assert paged.recorded(ReadRecord()).reported(REPORT).filter_report is REPORT


async def test_reported_keeps_transform_and_budget() -> None:
    paged, _ = make(rows(5, 2))
    reported = paged.filter(lambda x: x.n > 1).within(4).reported(REPORT)
    with pytest.raises(VcoScanBudgetError):
        await reported


async def test_sorted_serves_all_modes_in_order() -> None:
    paged, _ = scrambled([5, 1], [4, 2], [3, 0])
    ordered = paged.sorted(by_n)
    assert [x.n for x in await ordered] == [0, 1, 2, 3, 4, 5]
    assert [x.n async for x in ordered] == [0, 1, 2, 3, 4, 5]
    assert ordered.matched == 6
    pages = [[x.n for x in page] async for page in ordered.pages()]
    assert pages == [[0, 1, 2, 3, 4, 5]]
    got = await ordered.collect(10)
    assert [x.n for x in got.items] == [0, 1, 2, 3, 4, 5]
    assert not got.truncated


async def test_sorted_reverse_and_stable() -> None:
    pages = [[(1, "a"), (0, "b")], [(1, "c"), (0, "d")]]

    def first(pair: tuple[int, str]) -> int:
        return pair[0]

    ascending = await Paged.from_pages(pages).sorted(first)
    assert [tag for _, tag in ascending] == ["b", "d", "a", "c"]
    descending = await Paged.from_pages(pages).sorted(first, reverse=True)
    assert [tag for _, tag in descending] == ["a", "c", "b", "d"]


async def test_sorted_after_filter_reads_filtered_items() -> None:
    paged, _ = scrambled([5, 1], [4, 2])
    ordered = paged.filter(lambda x: x.n > 1).sorted(by_n)
    assert [x.n for x in await ordered] == [2, 4, 5]
    assert ordered.scanned == 4


async def test_sorted_without_budget_reads_every_page() -> None:
    paged, fetch = scrambled(*([i] for i in range(30, 0, -1)))
    assert [x.n for x in await paged.sorted(by_n)][:2] == [1, 2]
    assert fetch.served == 30
    assert not paged.truncated


async def test_sorted_raises_when_budget_stops() -> None:
    def fresh() -> Paged[Item]:
        paged, _ = scrambled([5, 1], [4, 2], [3, 0])
        return paged.sorted(by_n).within(3)

    with pytest.raises(VcoScanBudgetError) as err:
        await fresh()
    assert (err.value.scanned, err.value.scan_budget) == (4, 3)
    with pytest.raises(VcoScanBudgetError):
        _ = [x async for x in fresh()]
    with pytest.raises(VcoScanBudgetError):
        await fresh().collect(2)
    with pytest.raises(VcoScanBudgetError):
        _ = [page async for page in fresh().pages()]
    stopped = fresh()
    with pytest.raises(VcoScanBudgetError):
        await stopped
    assert stopped.truncated_reason == "scan_budget"


async def test_sorted_within_cap_on_last_page_does_not_raise() -> None:
    paged, _ = scrambled([5, 1], [4, 2])
    assert [x.n for x in await paged.sorted(by_n).within(4)] == [1, 2, 4, 5]


async def test_within_before_sorted_caps_the_scan_too() -> None:
    paged, _ = scrambled([5, 1], [4, 2], [3, 0])
    with pytest.raises(VcoScanBudgetError):
        await paged.within(3).sorted(by_n)


async def test_sorted_collect_reads_to_end_then_cuts() -> None:
    paged, fetch = scrambled([5, 1], [4, 2], [3, 0])
    got = await paged.sorted(by_n).collect(2)
    assert [x.n for x in got.items] == [0, 1]
    assert got.truncated
    assert got.reason == "max_items"
    assert (got.scanned, got.matched) == (6, 2)
    assert fetch.served == 3


async def test_sorted_collect_exact_count_is_not_truncated() -> None:
    paged, _ = scrambled([2, 1], [0])
    got = await paged.sorted(by_n).collect(3)
    assert [x.n for x in got.items] == [0, 1, 2]
    assert not got.truncated


async def test_sorted_collect_uses_the_full_read_budget() -> None:
    paged, fetch = make(rows(50, 2))
    got = await paged.filter(bool).sorted(by_n).collect(1)
    assert len(got.items) == 1
    assert got.reason == "max_items"
    assert fetch.served == 50
    paged, _ = make(rows(30, 2000))
    with pytest.raises(VcoScanBudgetError) as err:
        await paged.filter(bool).sorted(by_n).collect(1)
    assert err.value.scan_budget == 20_000


async def test_sorted_budget_stop_says_there_is_no_partial_result() -> None:
    paged, _ = scrambled([5, 1], [4, 2], [3, 0])
    with pytest.raises(VcoScanBudgetError) as err:
        await paged.sorted(by_n).within(3)
    text = str(err.value)
    assert err.value.sorted_read
    assert (err.value.scanned, err.value.matched, err.value.scan_budget) == (4, 4, 3)
    assert "no partial result" in text
    assert "within(n) with n above 4" in text
    assert "within(0) for no limit" in text
    assert "collect()" not in text


async def test_unsorted_budget_stop_still_offers_collect() -> None:
    with pytest.raises(VcoScanBudgetError) as err:
        await Paged.from_pages([[1] * 10] * 3).within(15)
    assert not err.value.sorted_read
    assert "collect()" in str(err.value)


async def test_map_and_second_sort_after_sorted_are_refused() -> None:
    paged, _ = make(rows(2, 2))
    ordered = paged.sorted(by_n)
    with pytest.raises(ValueError, match="apply them before sorted"):
        ordered.map(by_n)
    with pytest.raises(ValueError, match="apply them before sorted"):
        ordered.flat_map(lambda x: [x])
    with pytest.raises(ValueError, match="call sorted\\(\\) once"):
        ordered.sorted(by_n)


async def test_filter_after_sorted_filters_before_the_cut() -> None:
    got = (
        await Paged.from_pages([[3, 1, 2, 5, 4]])
        .sorted(lambda x: x)
        .filter(lambda x: x != 2)
        .collect(3)
    )
    assert got.items == [1, 3, 4]
    assert got.reason == "max_items"


async def test_sorted_leaves_the_original_unsorted() -> None:
    paged, _ = scrambled([2, 1])
    _ = paged.sorted(by_n)
    assert [x.n for x in await paged] == [2, 1]


LAYOUTS = [[3, 3, 2], [1, 1, 1, 1], [5], [2, 0, 3]]


def pages_of(sizes: Sequence[int]) -> list[list[Item]]:
    flat = items(sum(sizes))
    cuts = [sum(sizes[:k]) for k in range(len(sizes) + 1)]
    return [flat[a:b] for a, b in pairwise(cuts)]


def shaped(paged: Paged[Item], shape: str) -> Paged[Any]:
    if shape == "filter":
        return paged.filter(lambda x: x.n % 2 == 0)
    if shape == "flat_map":
        return paged.flat_map(lambda x: [x.n, -x.n])
    if shape == "sorted":
        return paged.sorted(lambda x: -x.n)
    return paged


@pytest.mark.parametrize("shape", ["plain", "filter", "flat_map", "sorted"])
@pytest.mark.parametrize("sizes", LAYOUTS)
@pytest.mark.parametrize("batch", [1, 2, 3, 4, 7])
async def test_batches_lose_and_repeat_nothing(
    shape: str, sizes: list[int], batch: int
) -> None:
    whole, _ = make(pages_of(sizes))
    read, _ = make(pages_of(sizes))
    got = [b async for b in shaped(read, shape).batches(batch)]
    assert [x for b in got for x in b] == await shaped(whole, shape)
    assert all(0 < len(b) <= batch for b in got)


async def test_rest_after_mid_page_cut_serves_the_cut_page_then_reads_on() -> None:
    i = items(8)
    paged, fetch = make([i[:3], i[3:6], i[6:]])
    first = await paged.collect(4)
    assert first.items == i[:4]
    assert first.rest is not None
    second = await first.rest.collect(10)
    assert second.items == i[4:]
    assert second.rest is None
    assert not second.truncated
    assert second.scanned == 2
    assert [r.next_page_link for r in fetch.requests] == [MISSING, "p1"]
    assert (
        fetch.requests[1].model_dump()["limit"]
        == fetch.requests[0].model_dump()["limit"]
    )


async def test_rest_at_page_boundary_reads_the_next_page() -> None:
    i = items(6)
    paged, fetch = make([i[:3], i[3:]])
    first = await paged.collect(3)
    assert first.rest is not None
    assert await first.rest == i[3:]
    assert fetch.requests[-1].next_page_link == "p0"


async def test_rest_is_none_when_nothing_is_left() -> None:
    i = items(3)
    paged, _ = make([i[:2], i[2:]])
    assert (await paged.collect(3)).rest is None


async def test_rest_of_last_page_reads_nothing_more() -> None:
    i = items(3)
    paged, fetch = make([i])
    first = await paged.collect(1)
    assert first.rest is not None
    assert await first.rest == i[1:]
    assert len(fetch.requests) == 1


async def test_rest_of_sorted_read_serves_the_sorted_remainder_without_fetching() -> (
    None
):
    i = items(5)
    paged, fetch = make([i[:2], i[2:]])
    first = await paged.sorted(lambda x: -x.n).collect(2)
    assert first.rest is not None
    assert [x.n for x in await first.rest] == [2, 1, 0]
    assert len(fetch.requests) == 1


async def test_rest_can_be_read_again_and_filtered() -> None:
    i = items(8)
    paged, _ = make([i[:3], i[3:6], i[6:]])
    rest = (await paged.collect(4)).rest
    assert rest is not None
    assert await rest == await rest
    assert [x.n async for x in rest.filter(lambda x: x.n % 2 == 1)] == [5, 7]


async def test_rest_gets_a_fresh_scan_budget() -> None:
    i = items(6)
    paged, _ = make([[x] for x in i])
    first = await paged.filter(lambda x: x.n >= 4).within(2).collect(5)
    assert (first.items, first.reason) == ([], "scan_budget")
    assert first.rest is not None
    second = await first.rest.collect(5)
    assert (second.items, second.reason, second.scanned) == ([], "scan_budget", 2)
    assert second.rest is not None
    assert await second.rest.collect(5) == Collected(
        i[4:], truncated=False, scanned=2, matched=2
    )


async def test_batches_raise_when_a_budget_stop_finds_nothing() -> None:
    i = items(6)
    paged, _ = make([[x] for x in i])
    with pytest.raises(VcoScanBudgetError):
        _ = [b async for b in paged.filter(lambda x: x.n > 9).within(2).batches(3)]


async def test_rest_of_a_read_without_page_links_refuses_to_read_on() -> None:
    async def fetch(_request: PaginatedVcoModel) -> AsyncGenerator[Any]:
        for page in (items(2), items(2)):
            meta = PaginationMetadata(more=True)
            yield PaginatedResult.model_construct(metadata=meta, data=page)

    rest = (await Paged(fetch, Req()).collect(1)).rest
    assert rest is not None
    with pytest.raises(ValueError, match="no page link"):
        await rest


async def test_batches_reject_size_below_one() -> None:
    paged, _ = make([[]])
    with pytest.raises(ValueError, match="at least 1"):
        _ = [b async for b in paged.batches(0)]


async def test_fixed_pages_continue_after_the_saved_link() -> None:
    async with aclosing(Paged.from_pages([[1], [2]]).batches(1)) as batches:
        assert await anext(batches) == [1]
        assert await anext(batches) == [2]
        assert await anext(batches, None) is None


async def test_buffered_rows_fill_a_batch_without_reading_ahead() -> None:
    rows = items(3)
    paged, fetch = make([rows[:2], rows[2:]])
    rest = (await paged.collect(1)).rest
    assert rest is not None
    second = await rest.collect(1)
    assert second.items == rows[1:2]
    assert len(fetch.requests) == 1
    assert second.rest is not None
    assert await second.rest == rows[2:]
