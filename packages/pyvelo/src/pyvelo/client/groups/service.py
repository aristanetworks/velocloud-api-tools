"""Operations for service."""

from __future__ import annotations

from typing import final

from pyvelo.client.attributes import read
from pyvelo.client.endpoints import Call, Group
from pyvelo.client.schemas.enterprise import (
    EnterpriseServiceLicenseResult,
    GetEnterpriseServiceLicense,
)
from pyvelo.client.tags import CONFIG


@final
class ServiceGroup(Group):
    """The service operations."""

    get_enterprise_service_license = Call(
        method="service/getEnterpriseServiceLicense",
        request=GetEnterpriseServiceLicense,
        attributes=read("license", "inventory", "services"),
        tags=frozenset({CONFIG}),
        result=EnterpriseServiceLicenseResult,
    )
    """Read the enterprise service license, including license type, edition and
    expiration.
    """
