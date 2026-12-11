"""Where a read's filter parts and sort keys were applied."""

from typing import NamedTuple

from pyvelo.core.filters import Filter, SortKey


class FilterReport(NamedTuple):
    """Top-level filter parts and sort keys applied by the VCO, and by pyvelo."""

    sent: tuple[Filter, ...]
    local: tuple[Filter, ...]
    sort_sent: tuple[SortKey, ...] = ()
    sort_local: tuple[SortKey, ...] = ()
