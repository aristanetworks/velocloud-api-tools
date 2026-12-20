"""Operations for license."""

from __future__ import annotations

from typing import final

from pyvelo.client.attributes import read
from pyvelo.client.endpoints import Group, ListCall
from pyvelo.client.schemas.license import (
    GetEnterpriseEdgeLicenses,
    GetEnterpriseEdgeLicensesResultItem,
)
from pyvelo.client.tags import ADMIN, EDGE


@final
class LicenseGroup(Group):
    """The license operations."""

    get_enterprise_edge_licenses = ListCall(
        method="license/getEnterpriseEdgeLicenses",
        request=GetEnterpriseEdgeLicenses,
        attributes=read("license", "inventory", "platform"),
        tags=frozenset({ADMIN, EDGE}),
        item=GetEnterpriseEdgeLicensesResultItem,
    )
    """List Edge licenses with tier, bandwidth and validity. The default counts option
    includes usage fields such as edge_count and activated_edge_count when
    supported.
    """
