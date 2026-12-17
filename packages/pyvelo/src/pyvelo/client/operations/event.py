"""The client's ``event/`` methods.

The events of an enterprise, a partner or the operator.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Protocol

from pyvelo.client._client_protocol import VcoClientBaseProtocol
from pyvelo.client.filters.translate import split
from pyvelo.client.operations._tagging import (
    EDGE,
    EVENTS,
    PM_QOE,
    domain_tag,
    vco_method,
    vco_method_of,
)
from pyvelo.client.schemas.event import (
    GetEnterpriseEvents,
    GetEnterpriseEventsItem,
    GetOperatorEventsList,
    GetProxyEventsList,
    OperatorEventItem,
    ProxyEventItem,
)

if TYPE_CHECKING:
    from pyvelo.client.paged import Paged
    from pyvelo.core.filters import Filter, Sort


class EventMixin(Protocol):
    """Operations for event/ API endpoints."""

    @domain_tag(EVENTS, PM_QOE, EDGE)
    @vco_method("event/getEnterpriseEventsList")
    def get_enterprise_events(
        self: VcoClientBaseProtocol,
        request: GetEnterpriseEvents,
        *,
        filters: Filter | None = None,
        sort: Sort | None = None,
        quick_search: str | None = None,
    ) -> Paged[GetEnterpriseEventsItem]:
        """Retrieve enterprise events (alerts, edge state changes, link events).

        Newest first unless *sort* says otherwise. The VCO applies what it can of
        *filters* and *sort*; pyvelo applies the rest and records the split as the
        read's ``filter_report``, with *quick_search*, which is matched literally.
        """
        plan = split(
            filters,
            GetEnterpriseEvents.filterable,
            None,
            sort=sort,
            quick_search=quick_search,
        )
        return plan.apply(
            self.paged(
                vco_method_of(_EventClient.get_enterprise_events),
                plan.request(request),
                GetEnterpriseEventsItem,
            )
        )

    @domain_tag(EVENTS)
    def get_operator_events(
        self: VcoClientBaseProtocol,
        request: GetOperatorEventsList,
        *,
        filters: Filter | None = None,
        sort: Sort | None = None,
        quick_search: str | None = None,
    ) -> Paged[OperatorEventItem]:
        """Read the operator's gateway, user and system events, newest first.

        The VCO applies *filters* and *sort*; one it cannot apply is refused.
        *quick_search* is matched literally and recorded in the ``filter_report``.
        """
        plan = split(
            filters,
            GetOperatorEventsList.filterable,
            None,
            sort=sort,
            quick_search=quick_search,
        )
        return plan.apply(
            self.paged(
                "event/getOperatorEventsList", plan.request(request), OperatorEventItem
            )
        )

    @domain_tag(EVENTS)
    def get_proxy_events(
        self: VcoClientBaseProtocol,
        request: GetProxyEventsList,
        *,
        filters: Filter | None = None,
        sort: Sort | None = None,
        quick_search: str | None = None,
    ) -> Paged[ProxyEventItem]:
        """Read a partner's events across its enterprises, newest first.

        The VCO applies *filters* and *sort*; one it cannot apply is refused.
        *quick_search* is matched literally and recorded in the ``filter_report``.
        """
        plan = split(
            filters,
            GetProxyEventsList.filterable,
            None,
            sort=sort,
            quick_search=quick_search,
        )
        return plan.apply(
            self.paged(
                "event/getProxyEventsList", plan.request(request), ProxyEventItem
            )
        )


class _EventClient(VcoClientBaseProtocol, EventMixin, Protocol):
    """The transport and the event operations, together."""
