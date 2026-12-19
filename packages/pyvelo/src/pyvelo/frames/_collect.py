from __future__ import annotations

from typing import TYPE_CHECKING, overload

from pyvelo.frames.meta import AppliedFilter, AppliedSearch

if TYPE_CHECKING:
    from pyvelo.client.filters.report import FilterReport
    from pyvelo.client.paged import Collected, TruncationReason


def truncated_warning(max_items: int) -> str:
    """The warning a read carries when *max_items* cut it short."""
    return f"truncated at max_items={max_items}"


def scan_budget_warning(scanned: int) -> str:
    """The warning a filtered read carries when its scan budget stopped it."""
    return (
        f"truncated at the scan budget after {scanned} rows read; filter more on "
        f"the VCO or raise max_items"
    )


def short_of_count_warning(missing: int) -> str:
    """The warning a read carries when rows the VCO counted could not be read."""
    return f"{missing} rows the VCO counted could not be read"


def cut_warnings[T](collected: Collected[T], max_items: int) -> list[str]:
    """The warning for whichever limit cut *collected* short, if any."""
    if collected.reason == "max_items":
        return [truncated_warning(max_items)]
    if collected.reason == "scan_budget":
        return [scan_budget_warning(collected.scanned)]
    if collected.reason == "short_of_count":
        return [short_of_count_warning(collected.missing)]
    return []


@overload
def applied_filter(
    report: FilterReport,
    *,
    scanned: int | None = None,
    matched: int | None = None,
    reason: TruncationReason | None = None,
) -> AppliedFilter: ...


@overload
def applied_filter(
    report: FilterReport | None,
    *,
    scanned: int | None = None,
    matched: int | None = None,
    reason: TruncationReason | None = None,
) -> AppliedFilter | None: ...


def applied_filter(
    report: FilterReport | None,
    *,
    scanned: int | None = None,
    matched: int | None = None,
    reason: TruncationReason | None = None,
) -> AppliedFilter | None:
    """The frame's record of *report*, with how far the read got when it was paged."""
    if report is None:
        return None
    return AppliedFilter(
        sent=list(report.sent),
        local=list(report.local),
        sort_sent=list(report.sort_sent),
        sort_local=list(report.sort_local),
        widened=list(report.widened),
        quick_search=None
        if report.quick_search is None
        else AppliedSearch(
            text=report.quick_search.text, fields=list(report.quick_search.fields)
        ),
        scanned=scanned,
        matched=matched,
        truncated_reason=reason,
    )


def collected_filter[T](
    report: FilterReport | None, collected: Collected[T]
) -> AppliedFilter | None:
    """The frame's record of *report*, with how far *collected* read."""
    return applied_filter(
        report,
        scanned=collected.scanned,
        matched=collected.matched,
        reason=collected.reason,
    )
