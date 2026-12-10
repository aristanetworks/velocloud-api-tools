"""The client's ``event/`` methods.

The events of an enterprise, a partner or the operator, and an enterprise's
alerts.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Protocol

from pyvelo.client.operations._tagging import EDGE, EVENTS, PM_QOE, domain_tag
from pyvelo.client.schemas.event import (
    AlertTypeFilter,
    EnterpriseAlertItem,
    GetAlertsByType,
    GetEnterpriseAlertsList,
    GetEnterpriseEvents,
    GetEnterpriseEventsItem,
    GetOperatorEvents,
    GetProxyEvents,
    OperatorEventItem,
    ProxyEventItem,
    alerts_list_request,
)

if TYPE_CHECKING:
    from pyvelo.client._client_protocol import VcoClientBaseProtocol
    from pyvelo.client.paged import Paged


class EventMixin(Protocol):
    """Operations for event/ API endpoints."""

    @domain_tag(EVENTS, PM_QOE, EDGE)
    def get_enterprise_events(
        self: VcoClientBaseProtocol,
        request: GetEnterpriseEvents,
    ) -> Paged[GetEnterpriseEventsItem]:
        """Retrieve enterprise events.

        These include alerts, edge state changes, and link events.
        """
        return self.paged(
            "event/getEnterpriseEventsList", request, GetEnterpriseEventsItem
        )

    @domain_tag(EVENTS)
    def get_alerts_by_type(
        self: VcoClientBaseProtocol,
        request: GetAlertsByType,
    ) -> Paged[EnterpriseAlertItem]:
        """Read an enterprise's alerts of one type (e.g. EDGE_DOWN), newest first."""
        list_request = GetEnterpriseAlertsList(
            enterprise_id=request.enterprise_id,
            interval=request.interval,
            filters=AlertTypeFilter(operator="is", value=request.alert_type),
        )
        return self.paged(
            "enterprise/getEnterpriseAlertsList",
            alerts_list_request(list_request),
            EnterpriseAlertItem,
        )

    @domain_tag(EVENTS)
    def get_operator_events(
        self: VcoClientBaseProtocol,
        request: GetOperatorEvents,
    ) -> Paged[OperatorEventItem]:
        """Get operator-level events for a VeloCloud network.

        Retrieves events scoped to the operator (network) context in the VeloCloud
        Orchestrator (VCO). Operator events include infrastructure-level occurrences
        such as gateway state changes, network configuration modifications, operator
        user login activity, and system-level alerts. These events are distinct from
        enterprise-level events and are typically used by network operators or service
        providers managing the SD-WAN infrastructure. Optionally filter by event type or
        specify a gateway ID to narrow results. If no end date is specified in the
        interval, the current date is used.
        """
        return self.paged("event/getOperatorEvents", request, OperatorEventItem)

    @domain_tag(EVENTS)
    def get_proxy_events(
        self: VcoClientBaseProtocol,
        request: GetProxyEvents,
    ) -> Paged[ProxyEventItem]:
        """Fetch partner (MSP/proxy) events from the VeloCloud Orchestrator.

        Retrieves events scoped to a partner or Managed Service Provider (MSP) context.
        In the VeloCloud SD-WAN architecture, partners/MSPs manage multiple customer
        enterprises. Partner events include actions such as enterprise provisioning,
        partner user login activity, configuration changes made at the partner level,
        and delegated enterprise management operations. Optionally filter by event type
        or by a specific enterprise ID to narrow results to events affecting a
        particular customer. If no end date is given in the interval, it defaults to the
        current date.
        """
        return self.paged("event/getProxyEvents", request, ProxyEventItem)
