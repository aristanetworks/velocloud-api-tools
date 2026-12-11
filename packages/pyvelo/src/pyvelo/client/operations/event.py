"""The client's ``event/`` methods.

The events of an enterprise, a partner or the operator, and an enterprise's
alerts.
"""

from __future__ import annotations

from contextlib import aclosing
from typing import TYPE_CHECKING, Any, Protocol

from pyvelo.client.exceptions import VcoOperationError
from pyvelo.client.filters.translate import Split, split
from pyvelo.client.operations._tagging import EDGE, EVENTS, PM_QOE, domain_tag
from pyvelo.client.paged import Fetch, Paged
from pyvelo.client.schemas.event import (
    AlertConfigurationFilter,
    AlertTypeFilter,
    EnterpriseAlertItem,
    GetAlertsByType,
    GetEnterpriseAlertsList,
    GetEnterpriseEvents,
    GetEnterpriseEventsItem,
    GetOperatorEventsList,
    GetProxyEventsList,
    OperatorEventItem,
    ProxyEventItem,
    alerts_list_request,
)
from pyvelo.client.schemas.event_filter_spec import NEWEST_FIRST

if TYPE_CHECKING:
    from collections.abc import AsyncGenerator

    from pyvelo.client._client_protocol import VcoClientBaseProtocol
    from pyvelo.client.filters.spec import FilterSpec
    from pyvelo.core import PaginatedResult, PaginatedVcoModel
    from pyvelo.core.filters import Filter, Sort

_TYPE_REFUSED = "wrong value type for field 'type'"


def _configured_when_type_refused(fetch: Fetch) -> Fetch:
    """*fetch*, rereading configured alerts unfiltered when the VCO refuses the type."""

    async def read(request: PaginatedVcoModel) -> AsyncGenerator[PaginatedResult[Any]]:
        async with aclosing(fetch(request)) as pages:
            try:
                first = await anext(pages, None)
            except VcoOperationError as error:
                if _TYPE_REFUSED not in error.error:
                    raise
            else:
                if first is not None:
                    yield first
                    async for page in pages:
                        yield page
                return
        configured = AlertConfigurationFilter(operator="isNotNull")
        async with aclosing(
            fetch(request.model_copy(update={"filters": configured}))
        ) as pages:
            async for page in pages:
                yield page

    return read


def _event_plan[W](
    filters: Filter | None, spec: FilterSpec[W], sort: Sort | None
) -> Split[W]:
    """The split of *filters* and *sort*; newest first is sent but never reported."""
    plan = split(filters, spec, None, sort=sort or NEWEST_FIRST)
    if sort and plan.sort_by:
        return plan
    # The VCO's own default order has no tie key, so its pages can skip or repeat rows.
    sort_by = plan.sort_by or [
        spec.sort_item("eventTime", "DESC")  # pyright: ignore[reportOptionalCall]
    ]
    return plan._replace(sort_by=sort_by, report=plan.report._replace(sort_sent=()))


class EventMixin(Protocol):
    """Operations for event/ API endpoints."""

    @domain_tag(EVENTS, PM_QOE, EDGE)
    def get_enterprise_events(
        self: VcoClientBaseProtocol,
        request: GetEnterpriseEvents,
        *,
        filters: Filter | None = None,
        sort: Sort | None = None,
    ) -> Paged[GetEnterpriseEventsItem]:
        """Retrieve enterprise events (alerts, edge state changes, link events).

        Newest first unless *sort* says otherwise. The VCO applies what it can of
        *filters* and *sort*; pyvelo applies the rest and records the split as the
        read's ``filter_report``.
        """
        plan = _event_plan(filters, GetEnterpriseEvents.filterable, sort)
        return plan.apply(
            self.paged(
                "event/getEnterpriseEventsList",
                plan.request(request),
                GetEnterpriseEventsItem,
            )
        )

    @domain_tag(EVENTS)
    def get_alerts_by_type(
        self: VcoClientBaseProtocol,
        request: GetAlertsByType,
    ) -> Paged[EnterpriseAlertItem]:
        """Read an enterprise's alerts of one type (e.g. EDGE_DOWN), newest first.

        The VCO filters built-in types; custom event types are read as configured
        alerts and matched in pyvelo, so they spend the scan budget.
        """
        list_request = GetEnterpriseAlertsList(
            enterprise_id=request.enterprise_id,
            interval=request.interval,
            filters=AlertTypeFilter(operator="is", value=request.alert_type),
        )
        fetch = _configured_when_type_refused(
            lambda r: self.portal_paginated(
                "enterprise/getEnterpriseAlertsList", r, EnterpriseAlertItem
            )
        )
        alert_type = request.alert_type
        return Paged(fetch, alerts_list_request(list_request)).filter(
            lambda alert: alert.alert_type == alert_type
        )

    @domain_tag(EVENTS)
    def get_operator_events(
        self: VcoClientBaseProtocol,
        request: GetOperatorEventsList,
        *,
        filters: Filter | None = None,
        sort: Sort | None = None,
    ) -> Paged[OperatorEventItem]:
        """Read the operator's gateway, user and system events, newest first.

        The VCO applies *filters* and *sort*; one it cannot apply is refused.
        """
        plan = _event_plan(filters, GetOperatorEventsList.filterable, sort)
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
    ) -> Paged[ProxyEventItem]:
        """Read a partner's events across its enterprises, newest first.

        The VCO applies *filters* and *sort*; one it cannot apply is refused.
        """
        plan = _event_plan(filters, GetProxyEventsList.filterable, sort)
        return plan.apply(
            self.paged(
                "event/getProxyEventsList", plan.request(request), ProxyEventItem
            )
        )
