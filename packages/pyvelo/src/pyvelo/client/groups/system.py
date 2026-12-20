"""Operations for system."""

from __future__ import annotations

from typing import final

from pyvelo.client.attributes import SYSTEM_STATUS_READ
from pyvelo.client.endpoints import Call, Group
from pyvelo.client.schemas.system import (
    GetVersionInfo,
    VersionInfoResult,
)
from pyvelo.client.tags import SYSTEM


@final
class SystemGroup(Group):
    """The system operations."""

    get_version_info = Call(
        method="system/getVersionInfo",
        request=GetVersionInfo,
        attributes=SYSTEM_STATUS_READ,
        tags=frozenset({SYSTEM}),
        result=VersionInfoResult,
    )
    """Get the VeloCloud Orchestrator software version information.

    Returns the system version information for the VCO, including the software
    version number, build number, and release details. Useful for verifying which
    version of the orchestrator software is running, checking compatibility with
    edge software versions, and documenting the deployment for support purposes.

    Returns:
        Version information object with software version, build number, and release
        details"""
