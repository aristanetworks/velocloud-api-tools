"""Operations for system."""

from __future__ import annotations

from typing import final

from pyvelo.client.attributes import read
from pyvelo.client.endpoints import Call, Group
from pyvelo.client.schemas.system import (
    GetVersionInfo,
    VersionInfoResult,
)


@final
class SystemGroup(Group):
    """The system operations."""

    get_version_info = Call(
        about_the_vco=True,
        method="system/getVersionInfo",
        request=GetVersionInfo,
        attributes=read("status"),
        result=VersionInfoResult,
    )
    """Identify the VCO software version and build."""
