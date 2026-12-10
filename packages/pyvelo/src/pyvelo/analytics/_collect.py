from __future__ import annotations


def truncated_warning(max_items: int) -> str:
    """The warning a read carries when *max_items* cut it short."""
    return f"truncated at max_items={max_items}"
