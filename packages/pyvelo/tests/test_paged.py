from collections.abc import AsyncGenerator, Sequence
from contextlib import aclosing
from typing import Any, ClassVar, final

import pytest
from pydantic import MISSING
from pyvelo.client import Collected, Paged
from pyvelo.core import (
    PaginatedResult,
    PaginatedVcoModel,
    PaginationMetadata,
    VcoModel,
)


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
        return self._run()

    async def _run(self) -> AsyncGenerator[PaginatedResult[Item]]:
        last = len(self.pages) - 1
        try:
            for index, page in enumerate(self.pages):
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
    assert got == Collected([i[0]], truncated=True)
    assert fetch.served == 1
    assert fetch.closed
    assert paged.has_more
    assert paged.next_page_link == "p0"


async def test_collect_exact_fill_on_last_page_not_truncated() -> None:
    i = items(3)
    paged, _ = make([i[:2], i[2:]])
    assert await paged.collect(3) == Collected(i, truncated=False)


async def test_collect_exact_fill_with_more_pages_truncated() -> None:
    i = items(3)
    paged, _ = make([i[:2], i[2:]])
    assert await paged.collect(2) == Collected(i[:2], truncated=True)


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
    paged, fetch = make([items(1)], Req(next_page_link="c9"))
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
