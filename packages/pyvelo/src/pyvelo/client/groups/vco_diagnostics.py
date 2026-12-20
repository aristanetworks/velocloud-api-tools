"""Operations for vco_diagnostics."""

from __future__ import annotations

from typing import final

from pyvelo.client.attributes import SYSTEM_STATUS_READ
from pyvelo.client.endpoints import Group, ListCall
from pyvelo.client.schemas.vco_diagnostics import (
    GetVcoDbDiagnostics,
    VcoDbDiagnosticsResultItem,
)


@final
class VcoDiagnosticsGroup(Group):
    """The vco_diagnostics operations."""

    get_vco_db_diagnostics = ListCall(
        method="vcoDiagnostics/getVcoDbDiagnostics",
        request=GetVcoDbDiagnostics,
        attributes=SYSTEM_STATUS_READ,
        item=VcoDbDiagnosticsResultItem,
    )
    """Inspect VCO database diagnostics and health metrics."""
