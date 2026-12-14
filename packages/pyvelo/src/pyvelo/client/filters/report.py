"""Where a read's filter parts and sort keys were applied."""

from dataclasses import dataclass
from typing import NamedTuple

from pyvelo.core.filters import Filter, SortKey


class FilterReport(NamedTuple):
    """Filter, sort and quick search as applied by the VCO and pyvelo; widenings too."""

    sent: tuple[Filter, ...]
    local: tuple[Filter, ...]
    sort_sent: tuple[SortKey, ...] = ()
    sort_local: tuple[SortKey, ...] = ()
    widened: tuple[Filter, ...] = ()
    quick_search: tuple[str, tuple[str, ...]] | None = None
    notes: tuple[str, ...] = ()


def report_or_none(report: FilterReport) -> FilterReport | None:
    """*report*, or None when the read applied no filter, sort or quick search."""
    return report if any(report) else None


@dataclass(frozen=True, slots=True)
class Reported[T]:
    """The whole result of a read that is not paged, and where its filter went."""

    result: T
    filter_report: FilterReport | None
