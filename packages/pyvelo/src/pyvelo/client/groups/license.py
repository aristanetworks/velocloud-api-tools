"""Operations for license."""

from __future__ import annotations

from typing import final

from pyvelo.client.attributes import OperationAttributes
from pyvelo.client.endpoints import Group, ListCall
from pyvelo.client.operations._tagging import ADMIN, EDGE
from pyvelo.client.schemas.license import (
    GetEnterpriseEdgeLicenses,
    GetEnterpriseEdgeLicensesResultItem,
)


@final
class LicenseGroup(Group):
    """The license operations."""

    get_enterprise_edge_licenses = ListCall(
        method="license/getEnterpriseEdgeLicenses",
        request=GetEnterpriseEdgeLicenses,
        attributes=OperationAttributes(
            entity="license",
            kind="inventory",
            effect="read",
            topics=frozenset({"platform"}),
        ),
        tags=frozenset({ADMIN, EDGE}),
        item=GetEnterpriseEdgeLicensesResultItem,
    )
    """List edge license assignments and usage for an enterprise.

    Retrieves the license inventory for all Edges in the enterprise, showing each
    Edge's assigned license tier (e.g. Standard, Enterprise, Premium), bandwidth
    allocation, activation date, and expiration. VeloCloud licenses are per-Edge
    and determine the available feature set and maximum throughput. Useful for
    license compliance auditing, identifying Edges approaching license expiry,
    and planning license renewals or tier upgrades.

    Requests include ``with=["counts"]`` by default to return license usage count
    fields, such as ``edge_count`` and ``activated_edge_count``, when supported by
    VCO.

    Returns:
        Array of Edge license records with tier, bandwidth, and validity info"""
