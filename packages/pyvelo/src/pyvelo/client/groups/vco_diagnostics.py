"""Operations for vco_diagnostics."""

from __future__ import annotations

from typing import final

from pyvelo.client.attributes import OperationAttributes
from pyvelo.client.endpoints import Group, ListCall
from pyvelo.client.operations._tagging import SYSTEM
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
        attributes=OperationAttributes(
            entity="system",
            kind="status",
            effect="read",
            topics=frozenset({"platform"}),
        ),
        tags=frozenset({SYSTEM}),
        item=VcoDbDiagnosticsResultItem,
    )
    """Get diagnostic information about the VCO database.

    Returns diagnostic data about the VeloCloud Orchestrator's database, including
    database health metrics, table sizes, replication status, query performance
    statistics, and storage utilization. This is an operator-level diagnostic tool
    for monitoring the VCO's backend database infrastructure. Useful for
    troubleshooting VCO performance issues, monitoring database growth, and
    assessing database health during operational reviews.

    Returns:
        Array of database diagnostic results with health metrics, table statistics,
        replication status, and storage utilization data"""
