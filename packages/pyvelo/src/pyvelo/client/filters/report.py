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


class ReportedRows[T](list[T]):
    """Rows from a ranked read, with the filters and ranking applied by the VCO."""

    def __init__(self, rows: Iterable[T], report: FilterReport | None = None) -> None:
        """Keep the VCO rows and report any applied conditions or sort keys."""
        super().__init__(rows)
        self.filter_report: FilterReport | None = (
            report if report is not None and any(report) else None
        )
