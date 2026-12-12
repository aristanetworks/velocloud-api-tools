"""Where a read's filter parts and sort keys were applied."""

from collections.abc import Iterable
from typing import NamedTuple

from pyvelo.core.filters import Filter, SortKey


class FilterReport(NamedTuple):
    """Top-level filter parts and sort keys applied by the VCO, and by pyvelo."""

    sent: tuple[Filter, ...]
    local: tuple[Filter, ...]
    sort_sent: tuple[SortKey, ...] = ()
    sort_local: tuple[SortKey, ...] = ()


def report_or_none(report: FilterReport) -> FilterReport | None:
    """*report*, or None when the read applied no filter and no sort."""
    return report if any(report) else None


class ReportedList[T](list[T]):
    """The rows of a read that is not paged, with where its filter and sort went."""

    def __init__(
        self, rows: Iterable[T] = (), report: FilterReport | None = None
    ) -> None:
        """Hold *rows* and the report, None when the read applied neither."""
        super().__init__(rows)
        self.filter_report: FilterReport | None = (
            None if report is None else report_or_none(report)
        )
