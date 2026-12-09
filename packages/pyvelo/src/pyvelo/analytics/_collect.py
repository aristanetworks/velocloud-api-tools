from __future__ import annotations

import logging
from collections.abc import AsyncGenerator, Callable
from typing import Any

from pydantic import BaseModel

from pyvelo.analytics._helpers import get_field
from pyvelo.analytics.frame import MetricFrame

log = logging.getLogger(__name__)

type FieldExtractor[T] = Callable[[T], dict[str, Any]]


def default_extractor(columns: list[str]) -> FieldExtractor[Any]:
    def _extract(item: Any) -> dict[str, Any]:
        return {col: get_field(item, col) for col in columns}

    return _extract


async def collect_pages[T: BaseModel](
    pages: AsyncGenerator[list[T]],
    *,
    columns: list[str],
    extractor: FieldExtractor[T] | None = None,
    max_items: int = 10_000,
) -> MetricFrame:
    extract = extractor or default_extractor(columns)
    rows = [extract(item) for item in await collect_items(pages, max_items=max_items)]
    return MetricFrame(columns=columns, rows=rows)


async def collect_items[T](
    pages: AsyncGenerator[list[T]], *, max_items: int = 10_000
) -> list[T]:
    """The first *max_items* items of *pages*, reading no page past them."""
    items: list[T] = []
    async for page in pages:
        items.extend(page[: max(max_items - len(items), 0)])
        if len(items) >= max_items:
            log.debug(
                "collect_items: reached max_items=%d, stopping pagination", max_items
            )
            break
    return items
