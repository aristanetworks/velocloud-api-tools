"""Operations for service."""

from __future__ import annotations

from typing import final

from pyvelo.client.attributes import OperationAttributes
from pyvelo.client.endpoints import Call, Group
from pyvelo.client.operations._tagging import CONFIG
from pyvelo.client.schemas.enterprise import (
    EnterpriseServiceLicenseResult,
    GetEnterpriseServiceLicense,
)


@final
class ServiceGroup(Group):
    """The service operations."""

    get_enterprise_service_license = Call(
        method="service/getEnterpriseServiceLicense",
        request=GetEnterpriseServiceLicense,
        attributes=OperationAttributes(
            entity="license",
            kind="inventory",
            effect="read",
            topics=frozenset({"services"}),
        ),
        tags=frozenset({CONFIG}),
        result=EnterpriseServiceLicenseResult,
    )
    """Get the service license information for an enterprise.

    Returns the service license details for the specified enterprise, including the
    license type (e.g., Standard, Advanced, Premium), license expiration date,
    licensed edge count, active edge count, and feature entitlements. The service
    license determines which SD-WAN features are available to the enterprise, such
    as enhanced firewall, URL filtering, IDS/IPS, and advanced analytics. Useful for
    license compliance auditing, capacity planning, and verifying feature
    entitlements.

    Returns:
        Service license object with license type, edition, expiration date,
        licensed/active edge counts, bandwidth tier, and feature entitlement details"""
