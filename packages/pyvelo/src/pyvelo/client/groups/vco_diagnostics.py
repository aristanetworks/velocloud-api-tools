"""Operations for vco_diagnostics."""

from __future__ import annotations

from typing import final

from pyvelo.client.attributes import SYSTEM_STATUS_READ
from pyvelo.client.endpoints import Group, ListCall
from pyvelo.client.schemas.vco_diagnostics import (
    GetVcoDbDiagnostics,
    VcoDbDiagnosticsResultItem,
)
from pyvelo.client.tags import SYSTEM


@final
class VcoDiagnosticsGroup(Group):
    """The vco_diagnostics operations."""

    get_vco_db_diagnostics = ListCall(
        method="vcoDiagnostics/getVcoDbDiagnostics",
        request=GetVcoDbDiagnostics,
        attributes=SYSTEM_STATUS_READ,
        tags=frozenset({SYSTEM}),
        item=VcoDbDiagnosticsResultItem,
    )
    """Inspect VCO database diagnostics and health metrics."""
