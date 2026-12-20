"""The client's ``enterprise/`` and ``enterpriseUser/`` methods.

An enterprise's Edges, configurations, services, object groups, segments,
properties, alerts, routes and users, the hub roles of a cluster, and
``determine_user_type``.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Protocol

from pydantic import MISSING

from pyvelo.client.enums import UserType
from pyvelo.client.enums.edge import EdgeField
from pyvelo.client.exceptions import (
    VcoError,
    VcoUserTypeUnknownError,
)
from pyvelo.client.filters.translate import item_keys, local_names
from pyvelo.client.schemas.enterprise import (
    EnterpriseResult,
    GetEnterprise,
    GetEnterpriseEdges,
    GetEnterpriseEdgesItem,
)
from pyvelo.client.schemas.enterprise_proxy import (
    EnterpriseProxyResult,
    GetEnterpriseProxy,
)
from pyvelo.client.schemas.network import (
    GetNetworkEnterprises,
    GetNetworkEnterprisesResultItem,
)

if TYPE_CHECKING:
    from pyvelo.client._client_protocol import VcoClientBaseProtocol
    from pyvelo.client.filters.spec import FilterSpec
    from pyvelo.client.filters.translate import Split
    from pyvelo.core.base import ApiFilterTree


def edge_request(
    request: GetEnterpriseEdges,
    plan: Split[ApiFilterTree],
    spec: FilterSpec[ApiFilterTree],
) -> GetEnterpriseEdges:
    """*request* carrying the VCO's part of *plan* and the keys pyvelo's part reads."""
    request = plan.request(request)
    if request.fields_needed is MISSING:
        return request
    keys = item_keys(local_names(plan.report), spec, GetEnterpriseEdgesItem)
    needed = [f for f in map(EdgeField, keys) if f not in request.fields_needed]
    if not needed:
        return request
    return request.model_copy(
        update={"fields_needed": [*request.fields_needed, *needed]}
    )


class EnterpriseMixin(Protocol):
    """Operations for enterprise/ and enterpriseUser/ API endpoints."""

    # --- enterprise/ endpoints ---

    async def determine_user_type(self: VcoClientBaseProtocol) -> UserType:
        """Determine which kind of user the authenticated token belongs to.

        The user is an enterprise, MSP, or operator user.

        Probes three endpoints in order with empty requests (the VCO infers identity
        from the token context). Short-circuits on the first successful response.

        Returns:
            UserType.ENTERPRISE, UserType.MSP, or UserType.OPERATOR

        Raises:
            VcoError: If all three probes fail (token may be invalid or expired).
        """
        try:
            await self.portal_list(
                "network/getNetworkEnterprises",
                GetNetworkEnterprises(),
                GetNetworkEnterprisesResultItem,
            )
        except VcoError:
            pass
        else:
            return UserType.OPERATOR

        try:
            await self.portal(
                "enterpriseProxy/getEnterpriseProxy",
                GetEnterpriseProxy(),
                EnterpriseProxyResult,
            )
        except VcoError:
            pass
        else:
            return UserType.MSP

        try:
            await self.portal(
                "enterprise/getEnterprise",
                GetEnterprise(),
                EnterpriseResult,
            )
        except VcoError:
            pass
        else:
            return UserType.ENTERPRISE

        raise VcoUserTypeUnknownError
