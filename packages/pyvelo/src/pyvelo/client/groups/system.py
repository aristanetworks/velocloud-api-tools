"""Operations for system."""

from __future__ import annotations

from typing import final

from pyvelo.client.attributes import SYSTEM_STATUS_READ
from pyvelo.client.endpoints import Call, Group
from pyvelo.client.schemas.system import (
    GetVersionInfo,
    VersionInfoResult,
)


@final
class SystemGroup(Group):
    """The system operations."""

    get_version_info = Call(
        method="system/getVersionInfo",
        request=GetVersionInfo,
        attributes=SYSTEM_STATUS_READ,
        result=VersionInfoResult,
    )
    """Identify the VCO software version and build."""
