from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from pyvelo.client.filters.spec import FilterSpec


@dataclass(frozen=True)
class VcoCall[W, S]:
    """One VCO method a read sends, the spec of its filters, and how pyvelo sends it."""

    method: str
    """The VCO method, as ``group/method``."""
    filters: FilterSpec[W]
    """The spec of the read's ``filters`` when it sends this method."""
    send: S
    """What pyvelo calls to send the method."""
