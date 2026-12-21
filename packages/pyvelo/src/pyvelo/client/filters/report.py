"""Where a read's filter parts and sort keys were applied."""

from dataclasses import dataclass
from typing import NamedTuple

from pyvelo.client.filters.spec import FilterError, listed
from pyvelo.core.filters import Filter, SortKey, iter_conditions


class QuickSearchReport(NamedTuple):
    """The quick search text as given, and the request fields it covers."""

    text: str
    fields: tuple[str, ...]


class FilterReport(NamedTuple):
    """Filter, sort and quick search as applied by the VCO and pyvelo; widenings too."""

    sent: tuple[Filter, ...]
    local: tuple[Filter, ...]
    sort_sent: tuple[SortKey, ...] = ()
    sort_local: tuple[SortKey, ...] = ()
    widened: tuple[Filter, ...] = ()
    quick_search: QuickSearchReport | None = None
    notes: tuple[str, ...] = ()

    @property
    def local_only(self) -> tuple[Filter, ...]:
        """The local parts that were not also sent to the VCO."""
        return tuple(part for part in self.local if part not in self.sent)


def refuse_local_count(report: FilterReport) -> None:
    """Refuse a count whose filter has parts pyvelo would apply to the rows."""
    if not report.local:
        return
    fields = dict.fromkeys(c.field for n in report.local for c in iter_conditions(n))
    raise FilterError(
        f"a count is the VCO's own total, which pyvelo cannot narrow: conditions on "
        f"{listed(fields)} would be ignored and the count would be too high. Filter "
        f"on fields the VCO filters, or read the rows and count them"
    )


def report_or_none(report: FilterReport) -> FilterReport | None:
    """*report*, or None when the read applied no filter, sort or quick search."""
    return report if any(report) else None


@dataclass(frozen=True, slots=True)
class Reported[T]:
    """The whole result of a read that is not paged, and where its filter went."""

    result: T
    filter_report: FilterReport | None
