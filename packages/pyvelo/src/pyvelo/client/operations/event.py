"""The client's ``event/`` methods.

The events of an enterprise, a partner or the operator.
"""

from __future__ import annotations

from functools import partial
from typing import TYPE_CHECKING, Final, Protocol

from pyvelo.client._client_protocol import VcoClientBaseProtocol
from pyvelo.client._event_age import AgeBracket, AgeEstimate, estimate_age_bracket
from pyvelo.client._event_poll import (
    EventBatch,
    RecoveredEvents,
    poll_from_cursor,
    recovery_interval,
)
from pyvelo.client._event_slices import (
    EnterpriseEvents,
    EventReads,
    read_sliced_events,
)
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
    EVENT_PAGE_LIMIT,
    EnterpriseEventCount,
    EventCount,
    EventPageFilter,
    EventTypeInput,
    GetEnterpriseEventPage,
    GetEnterpriseEvents,
    GetEnterpriseEventsItem,
    GetOperatorEventsList,
    GetProxyEventsList,
    OperatorEventItem,
    ProxyEventItem,
)
from pyvelo.core import (
    ApiInterval,
    PaginatedResult,
    missing_if_none,
    missing_or,
    utc_now,
)

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable
    from datetime import datetime

    from pydantic import MISSING

    from pyvelo.client._event_age import EventAgeCache
    from pyvelo.client.paged import Paged
    from pyvelo.client.stream_cursor import StreamCursor
    from pyvelo.core.filters import Filter, Sort


class EventMixin(Protocol):
    """Operations for event/ API endpoints."""

    _event_age: EventAgeCache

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

    @domain_tag(EVENTS, PM_QOE, EDGE)
    async def read_enterprise_events(
        self: _EventClient,
        enterprise_id: int | MISSING,
        interval: ApiInterval,
        *,
        event_types: EventTypeInput | None = None,
        filters: Filter | None = None,
        max_items: int | None = 10_000,
    ) -> EnterpriseEvents:
        """Every event of the enterprise in *interval* once, oldest first by event time.

        *enterprise_id* is MISSING with a token scoped to one enterprise. The end is
        clamped to the moment the read starts; with no end, the read runs to then.
        *event_types* accepts one name or an iterable. *filters* is ANDed in:
        pyvelo applies what the VCO cannot. An ``edge_id`` ``==`` or ``in`` condition
        ANDed in, with positive edge IDs, scopes the read to those edges; any other
        test of ``edge_id`` is refused. With *max_items*, the result is the
        earliest *max_items* events and ``stopped_at`` is where it stopped; None reads
        the whole interval. Parts of the interval whose events could not be checked
        complete are in ``unresolved``, with the reason; the events read there are
        kept. Two gaps: an event the VCO records after its part of the interval was
        read is missed, and an event the VCO received in a later calendar month than
        it happened may have no ``edge_id`` unless the filter names exactly one edge.
        """
        return await read_sliced_events(
            EventReads(
                page=self._read_enterprise_event_list_page,
                count=self._count_enterprise_events,
                sweep_page=self._read_enterprise_event_page,
            ),
            enterprise_id,
            start=interval.start,
            end=missing_or(interval.end, None),
            types=event_types,
            filters=filters,
            bracket=partial(self._event_age_bracket, enterprise_id),
            clock=utc_now,
            max_items=max_items,
        )

    @domain_tag(EVENTS, PM_QOE, EDGE)
    async def recover_events(
        self: _EventClient, cursor: StreamCursor, *, start: datetime, end: datetime
    ) -> RecoveredEvents:
        """Backfill a polling gap in received time, keeping the cursor's scope.

        Pass the gap's start and end, or the stale cursor's repair_through and a
        cutoff at least 15 seconds ago. Reads history with a day on either side
        for clock skew and delayed delivery, up to the current time, then selects
        by receipt in [start, end). Events outside that allowance or unavailable
        in history cannot be recovered.
        Inspect unresolved event-time ranges and deduplicate by logical_id
        before resuming at end. The cursor is unchanged.
        """
        cursor.check_vco(self)
        interval = recovery_interval(start, end, now=utc_now())
        history = await self.read_enterprise_events(
            missing_if_none(cursor.enterprise_id),
            interval,
            event_types=cursor.event_types,
            filters=cursor.filters,
            max_items=None,
        )
        return RecoveredEvents(
            events=tuple(
                sorted(
                    (row for row in history.rows if start <= row.created < end),
                    key=lambda row: (row.created, row.logical_id),
                )
            ),
            unresolved=history.unresolved,
        )

    @domain_tag(EVENTS, PM_QOE, EDGE)
    async def poll_events(self: _EventClient, cursor: StreamCursor) -> EventBatch:
        """The events the VCO recorded since *cursor*'s last poll, each once.

        The cursor, from ``StreamCursor.events``, alone sets what is polled; save the
        next one with ``to_json`` or ``to_compact``, and deduplicate on ``logical_id``.
        Each gap is a range of time whose events could not be checked. Poll again at
        ``poll_after``. When ``at_risk``, poll more often, or backfill with
        ``recover_events`` and start a new cursor where it ends; do the same when
        StreamCursorError refuses a stale cursor or a VCO whose events can't be
        checked. A cursor of another VCO is refused too.
        """
        cursor.check_vco(self)
        return await poll_from_cursor(
            self._read_enterprise_event_page,
            cursor,
            ages=self._event_age,
            run_estimate=self._event_age_estimate(
                missing_if_none(cursor.enterprise_id)
            ),
            clock=utc_now,
        )

    @vco_method("event/getEnterpriseEvents")
    async def _read_enterprise_event_page(
        self: VcoClientBaseProtocol, request: GetEnterpriseEventPage
    ) -> PaginatedResult[GetEnterpriseEventsItem]:
        """One page of the enterprise's events, newest first, with its cursor."""
        return await self.portal(
            vco_method_of(_EventClient._read_enterprise_event_page),
            request,
            PaginatedResult[GetEnterpriseEventsItem],
        )

    @vco_method("event/getEnterpriseEventsList")
    async def _read_enterprise_event_list_page(
        self: VcoClientBaseProtocol, request: GetEnterpriseEvents
    ) -> PaginatedResult[GetEnterpriseEventsItem]:
        """One page of the enterprise's events in *request*'s order, with its cursor."""
        return await self.portal(
            vco_method_of(_EventClient._read_enterprise_event_list_page),
            request,
            PaginatedResult[GetEnterpriseEventsItem],
        )

    @vco_method("event/getEnterpriseEventsList")
    async def _count_enterprise_events(
        self: VcoClientBaseProtocol, request: EnterpriseEventCount
    ) -> int:
        """The VCO's count of the events *request* selects."""
        reply = await self.portal(
            vco_method_of(_EventClient._count_enterprise_events),
            request,
            EventCount,
        )
        return reply.count

    async def _event_age_bracket(
        self: _EventClient, enterprise_id: int | MISSING
    ) -> AgeBracket | None:
        """The VCO's event age bracket, or None when unknown; read on first use."""
        return await self._event_age.bracket(
            self._event_age_estimate(enterprise_id), now=utc_now()
        )

    def _event_age_estimate(
        self: _EventClient, enterprise_id: int | MISSING
    ) -> Callable[[], Awaitable[AgeEstimate]]:
        """An age bracket estimate from the enterprise's events, to run when needed."""

        async def read_probe(
            start: datetime, end: datetime
        ) -> list[GetEnterpriseEventsItem]:
            page = await self._read_enterprise_event_page(
                GetEnterpriseEventPage(
                    enterprise_id=enterprise_id,
                    interval=ApiInterval(start=start, end=end),
                    filter=EventPageFilter(rules=[], limit=EVENT_PAGE_LIMIT),
                )
            )
            return page.data

        return partial(estimate_age_bracket, read_probe, clock=utc_now)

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


ENTERPRISE_EVENT_READS: Final = (
    vco_method_of(_EventClient._read_enterprise_event_list_page),  # pyright: ignore[reportPrivateUsage] (declared in this module)
    vco_method_of(_EventClient._read_enterprise_event_page),  # pyright: ignore[reportPrivateUsage] (declared in this module)
)
"""The VCO methods ``read_enterprise_events`` sends."""
