from __future__ import annotations

import logging
from collections.abc import AsyncGenerator, Callable
from contextlib import aclosing
from typing import TYPE_CHECKING, Any, NamedTuple

from pydantic import BaseModel

from pyvelo.analytics._helpers import get_field
from pyvelo.analytics.frame import MetricFrame

if TYPE_CHECKING:
    from pyvelo.core import PaginatedVcoModel

log = logging.getLogger(__name__)

type FieldExtractor[T] = Callable[[T], dict[str, Any]]


def default_extractor(columns: list[str]) -> FieldExtractor[Any]:
    def _extract(item: Any) -> dict[str, Any]:
        return {col: get_field(item, col) for col in columns}

    return _extract


def truncated_warning(max_items: int) -> str:
    """The warning a read carries when *max_items* cut it short."""
    return f"truncated at max_items={max_items}"


async def collect_pages[T: BaseModel](
    pages: AsyncGenerator[list[T]],
    *,
    columns: list[str],
    extractor: FieldExtractor[T] | None = None,
    max_items: int = 10_000,
    request: PaginatedVcoModel | None = None,
) -> MetricFrame:
    extract = extractor or default_extractor(columns)
    collected = await collect_items(pages, max_items=max_items, request=request)
    if collected.truncated:
        log.warning(truncated_warning(max_items))
    rows = [extract(item) for item in collected.items]
    return MetricFrame(columns=columns, rows=rows)


class Collected[T](NamedTuple):
    """The items read, and whether *max_items* left some unread."""

    items: list[T]
    truncated: bool


async def collect_items[T](
    pages: AsyncGenerator[list[T]],
    *,
    max_items: int = 10_000,
    request: PaginatedVcoModel | None = None,
    keep: Callable[[T], bool] | None = None,
) -> Collected[T]:
    """The first *max_items* items *keep* accepts, reading no page past them."""
    items: list[T] = []
    async with aclosing(pages):
        async for page in pages:
            if keep is not None:
                page = [item for item in page if keep(item)]  # noqa: PLW2901
            room = max(max_items - len(items), 0)
            items.extend(page[:room])
            if len(items) >= max_items:
                log.debug(
                    "collect_items: reached max_items=%d, stopping pagination",
                    max_items,
                )
                more = request is not None and request.page_has_more
                return Collected(items, len(page) > room or more)
    return Collected(items, truncated=False)
