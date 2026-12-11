from __future__ import annotations


def truncated_warning(max_items: int) -> str:
    """The warning a read carries when *max_items* cut it short."""
    return f"truncated at max_items={max_items}"


def scan_budget_warning(scanned: int) -> str:
    """The warning a filtered read carries when its scan budget stopped it."""
    return (
        f"truncated at the scan budget after {scanned} rows read; filter more on "
        f"the VCO or raise max_items"
    )
