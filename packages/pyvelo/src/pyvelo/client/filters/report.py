"""Where a read's filter parts and sort keys were applied."""

from dataclasses import dataclass
from typing import NamedTuple

from pyvelo.core.filters import Filter, SortKey


class FilterReport(NamedTuple):
    """Filter parts and sort keys applied by the VCO and pyvelo; widenings sent too."""

    sent: tuple[Filter, ...]
    local: tuple[Filter, ...]
    sort_sent: tuple[SortKey, ...] = ()
    sort_local: tuple[SortKey, ...] = ()
    widened: tuple[Filter, ...] = ()


def report_or_none(report: FilterReport) -> FilterReport | None:
    """*report*, or None when the read applied no filter and no sort."""
    return report if any(report) else None


@dataclass(frozen=True, slots=True)
class Reported[T]:
    """The whole result of a read that is not paged, and where its filter went."""

    result: T
    filter_report: FilterReport | None
