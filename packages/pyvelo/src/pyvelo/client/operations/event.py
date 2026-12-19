"""The client's ``event/`` methods.

The events of an enterprise, a partner or the operator.
"""

from __future__ import annotations

import asyncio
from asyncio import sleep
from functools import partial
from typing import TYPE_CHECKING, Final, Protocol, overload

from pyvelo.client._client_protocol import VcoClientBaseProtocol
from pyvelo.client._event_age import AgeBracket, AgeEstimate, estimate_age_bracket
from pyvelo.client._event_poll import (
    EventBatch,
    poll_from_cursor,
    reliable_poll,
)
from pyvelo.client._event_slices import (
    EnterpriseEvents,
    EventReads,
    read_sliced_events,
)
from pyvelo.client._stream_cursor import StreamCursor
from pyvelo.client.exceptions import StreamCursorError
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
    from collections.abc import AsyncGenerator, Awaitable, Callable, Coroutine
    from datetime import datetime

    from pydantic import MISSING

    from pyvelo.client._event_age import EventAgeCache
    from pyvelo.client.paged import Paged
    from pyvelo.core.filters import Filter, Sort


async def _poll_with_stop(
    work: Coroutine[None, None, EventBatch], stop: asyncio.Event
) -> EventBatch | None:
    """Interrupt the entire read, including probes, retries and history tasks."""
    poll = asyncio.create_task(work)
    signal = asyncio.create_task(stop.wait())
    try:
        done, _ = await asyncio.wait(
            (poll, signal), return_when=asyncio.FIRST_COMPLETED
        )
    finally:
        # Drain both tasks even when the caller cancels this coroutine.
        _ = signal.cancel()
        _ = poll.cancel()
        await asyncio.gather(signal, poll, return_exceptions=True)
    if signal in done or stop.is_set():
        return None
    return poll.result()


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

    @overload
    async def poll_events(
        self: _EventClient,
        cursor: str | None = None,
        *,
        enterprise_id: int | None = None,
        event_types: EventTypeInput | None = None,
        filters: Filter | None = None,
        start: datetime | None = None,
        stop: None = None,
    ) -> EventBatch: ...
    @overload
    async def poll_events(
        self: _EventClient,
        cursor: str | None = None,
        *,
        enterprise_id: int | None = None,
        event_types: EventTypeInput | None = None,
        filters: Filter | None = None,
        start: datetime | None = None,
        stop: asyncio.Event,
    ) -> EventBatch | None: ...
    @domain_tag(EVENTS, PM_QOE, EDGE)
    async def poll_events(  # noqa: PLR0913 (selection, checkpoint and stop signal)
        self: _EventClient,
        cursor: str | None = None,
        *,
        enterprise_id: int | None = None,
        event_types: EventTypeInput | None = None,
        filters: Filter | None = None,
        start: datetime | None = None,
        stop: asyncio.Event | None = None,
    ) -> EventBatch | None:
        """Read one batch, automatically repairing gaps before returning a checkpoint.

        Start with a selection and a receipt time (default now), or pass a saved
        batch.cursor on its own. An optional enterprise_id must match the checkpoint.
        Save the returned string with the events, including on empty batches.
        Deduplicate by logical_id on replay. Use poll_after to schedule another poll.

        Setting stop interrupts pending reads and returns None without advancing
        the checkpoint. Retry with the previous cursor or the same initial start.
        An empty completed poll still returns an EventBatch.

        Recovery searches history up to the present with a day on either side
        for clock skew and delayed receipt. Events outside that allowance or lost
        to retention cannot be recovered. EventRecoveryError carries unchecked
        historical ranges and the original checkpoint. StreamCursorError means
        the checkpoint is invalid or belongs to a different scope.
        """
        if stop is not None and stop.is_set():
            return None
        if cursor is None:
            position = StreamCursor.events(
                self,
                enterprise_id,
                event_types=event_types,
                filters=filters,
                start=utc_now() if start is None else start,
            )
        else:
            if event_types is not None or filters is not None or start is not None:
                raise StreamCursorError(
                    "a saved checkpoint already sets the selection and start"
                )
            position = StreamCursor.resume(self, cursor, enterprise_id)
        enterprise = missing_if_none(position.enterprise_id)
        work = reliable_poll(
            position,
            poll=partial(
                poll_from_cursor,
                self._read_enterprise_event_page,
                ages=self._event_age,
                run_estimate=self._event_age_estimate(enterprise),
                clock=utc_now,
            ),
            read=partial(
                self.read_enterprise_events,
                enterprise,
                event_types=position.event_types,
                filters=position.filters,
                max_items=None,
            ),
            clock=utc_now,
        )

        if stop is None:
            return await work
        return await _poll_with_stop(work, stop)

    @domain_tag(EVENTS, PM_QOE, EDGE)
    async def stream_events(  # noqa: PLR0913 (selection, checkpoint and stop signal)
        self: _EventClient,
        enterprise_id: int | None = None,
        *,
        event_types: EventTypeInput | None = None,
        filters: Filter | None = None,
        start: datetime | None = None,
        cursor: str | None = None,
        stop: asyncio.Event | None = None,
    ) -> AsyncGenerator[EventBatch]:
        """Yield batches on demand, waiting between polls and catching up immediately.

        Supply a selection on first use, then resume with cursor=batch.cursor.
        Empty batches carry checkpoints too. No background task or open request
        remains while the consumer processes a batch. Setting stop ends iteration
        normally, interrupting a wait or a poll without cancelling the consumer.
        """
        batch = await self.poll_events(
            cursor,
            enterprise_id=enterprise_id,
            event_types=event_types,
            filters=filters,
            start=start,
            stop=stop,
        )
        while batch is not None:
            yield batch
            if stop is not None and stop.is_set():
                return
            delay = (batch.poll_after - utc_now()).total_seconds()
            if delay > 0 and stop is not None:
                try:
                    await asyncio.wait_for(stop.wait(), timeout=delay)
                except TimeoutError:
                    pass
                else:
                    return
            elif delay > 0:
                await sleep(delay)
            batch = await self.poll_events(batch.cursor, stop=stop)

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
