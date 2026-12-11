from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from pyvelo.client.paged import Collected


def truncated_warning(max_items: int) -> str:
    """The warning a read carries when *max_items* cut it short."""
    return f"truncated at max_items={max_items}"


def scan_budget_warning(scanned: int) -> str:
    """The warning a filtered read carries when its scan budget stopped it."""
    return (
        f"truncated at the scan budget after {scanned} rows read; filter more on "
        f"the VCO or raise max_items"
    )


def cut_warnings[T](collected: Collected[T], max_items: int) -> list[str]:
    """The warning for whichever limit cut *collected* short, if any."""
    if collected.reason == "max_items":
        return [truncated_warning(max_items)]
    if collected.reason == "scan_budget":
        return [scan_budget_warning(collected.scanned)]
    return []
