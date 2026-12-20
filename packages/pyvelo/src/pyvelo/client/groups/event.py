"""The client's ``event/`` methods.

The events of an enterprise, a partner or the operator.
"""

from __future__ import annotations

# ruff: noqa: TC001, TC002, TC003  # The catalog resolves helper annotations at runtime.
from collections.abc import AsyncGenerator, Awaitable, Callable
from datetime import datetime
from functools import cached_property, partial
from typing import Final, final

from anyio import sleep
from pydantic import MISSING

from pyvelo.client._event_age import (
    AgeBracket,
    AgeEstimate,
    EventAgeCache,
    estimate_age_bracket,
)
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
from pyvelo.client.attributes import OperationAttributes, helper
from pyvelo.client.endpoints import Call, Group, PagedRead
from pyvelo.client.exceptions import StreamCursorError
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
from pyvelo.client.tags import (
    EDGE,
    EVENTS,
    PM_QOE,
    DomainTag,
)
from pyvelo.core import (
    ApiInterval,
    PaginatedResult,
    missing_if_none,
    missing_or,
    utc_now,
)
from pyvelo.core.filters import Filter

_ENTERPRISE: Final = OperationAttributes(
    entity="event",
    anchor="enterprise",
    kind="events",
    effect="read",
    topics=frozenset({"alerts"}),
    time="interval",
)
_TAGS: Final[frozenset[DomainTag]] = frozenset({EVENTS, PM_QOE, EDGE})
_EVENT_LIST: Final = "event/getEnterpriseEventsList"
_EVENT_PAGE: Final = "event/getEnterpriseEvents"
ENTERPRISE_EVENT_READS: Final = (_EVENT_LIST, _EVENT_PAGE)


@final
class EventGroup(Group):
    """Events and recovery of interrupted streams."""

    _read_enterprise_event_page = Call(
        method=_EVENT_PAGE,
        request=GetEnterpriseEventPage,
        result=PaginatedResult[GetEnterpriseEventsItem],
        attributes=_ENTERPRISE,
    )
    _read_enterprise_event_list_page = Call(
        method=_EVENT_LIST,
        request=GetEnterpriseEvents,
        result=PaginatedResult[GetEnterpriseEventsItem],
        attributes=_ENTERPRISE,
    )

    @cached_property
    def _event_age(self) -> EventAgeCache:
        return EventAgeCache()

    _event_count = Call(
        method=_EVENT_LIST,
        request=EnterpriseEventCount,
        result=EventCount,
        attributes=_ENTERPRISE,
    )

    async def _count_enterprise_events(self, request: EnterpriseEventCount) -> int:
        return (await self._event_count.send(request)).count

    get_enterprise_events = PagedRead(
        method=_EVENT_LIST,
        request=GetEnterpriseEvents,
        item=GetEnterpriseEventsItem,
        tags=_TAGS,
        attributes=_ENTERPRISE,
    )
    """Retrieve enterprise events (alerts, edge state changes, link events).

    Newest first unless *sort* says otherwise. The VCO applies what it can of
    *filters* and *sort*; pyvelo applies the rest and records the split as the
    read's ``filter_report``, with *quick_search*, which is matched literally."""

    @helper(_ENTERPRISE, tags=_TAGS)
    async def read_enterprise_events(
        self,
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
                page=self._read_enterprise_event_list_page.send,
                count=self._count_enterprise_events,
                sweep_page=self._read_enterprise_event_page.send,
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

    @helper(_ENTERPRISE, tags=_TAGS)
    async def poll_events(
        self,
        cursor: str | None = None,
        *,
        enterprise_id: int | None = None,
        event_types: EventTypeInput | None = None,
        filters: Filter | None = None,
        start: datetime | None = None,
    ) -> EventBatch:
        """Read one batch, automatically repairing gaps before returning a checkpoint.

        Start with a selection and a receipt time (default now), or pass a saved
        batch.cursor on its own. An optional enterprise_id must match the checkpoint.
        Save the returned string with the events, including on empty batches.
        Deduplicate by logical_id on replay. Use poll_after to schedule another poll.

        Recovery searches history up to the present with a day on either side
        for clock skew and delayed receipt. Events outside that allowance or lost
        to retention cannot be recovered. EventRecoveryError carries unchecked
        historical ranges and the original checkpoint. StreamCursorError means
        the checkpoint is invalid or belongs to a different scope.
        """
        if enterprise_id is None:
            enterprise_id = self.enterprise_id
        if cursor is None:
            position = StreamCursor.events(
                self.client,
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
            position = StreamCursor.resume(self.client, cursor, enterprise_id)
        enterprise = missing_if_none(position.enterprise_id)
        return await reliable_poll(
            position,
            poll=partial(
                poll_from_cursor,
                self._read_enterprise_event_page.send,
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

    @helper(_ENTERPRISE, tags=_TAGS)
    async def stream_events(
        self,
        enterprise_id: int | None = None,
        *,
        event_types: EventTypeInput | None = None,
        filters: Filter | None = None,
        start: datetime | None = None,
        cursor: str | None = None,
    ) -> AsyncGenerator[EventBatch]:
        """Yield batches on demand, waiting between polls and catching up immediately.

        Supply a selection on first use, then resume with cursor=batch.cursor.
        Empty batches carry checkpoints too. No background task or open request
        remains while the consumer processes a batch.
        """
        batch = await self.poll_events(
            cursor,
            enterprise_id=enterprise_id,
            event_types=event_types,
            filters=filters,
            start=start,
        )
        while True:
            yield batch
            delay = (batch.poll_after - utc_now()).total_seconds()
            if delay > 0:
                await sleep(delay)
            batch = await self.poll_events(batch.cursor, enterprise_id=enterprise_id)

    async def _event_age_bracket(
        self, enterprise_id: int | MISSING
    ) -> AgeBracket | None:
        """The VCO's event age bracket, or None when unknown; read on first use."""
        return await self._event_age.bracket(
            self._event_age_estimate(enterprise_id), now=utc_now()
        )

    def _event_age_estimate(
        self, enterprise_id: int | MISSING
    ) -> Callable[[], Awaitable[AgeEstimate]]:
        """An age bracket estimate from the enterprise's events, to run when needed."""

        async def read_probe(
            start: datetime, end: datetime
        ) -> list[GetEnterpriseEventsItem]:
            page = await self._read_enterprise_event_page.send(
                GetEnterpriseEventPage(
                    enterprise_id=enterprise_id,
                    interval=ApiInterval(start=start, end=end),
                    filter=EventPageFilter(rules=[], limit=EVENT_PAGE_LIMIT),
                )
            )
            return page.data

        return partial(estimate_age_bracket, read_probe, clock=utc_now)

    get_operator_events = PagedRead(
        method="event/getOperatorEventsList",
        request=GetOperatorEventsList,
        item=OperatorEventItem,
        tags=frozenset({EVENTS}),
        attributes=OperationAttributes(
            entity="event",
            anchor="operator",
            kind="events",
            effect="read",
            topics=frozenset({"alerts"}),
        ),
    )
    """Read the operator's gateway, user and system events, newest first.

    The VCO applies *filters* and *sort*; one it cannot apply is refused.
    *quick_search* is matched literally and recorded in the ``filter_report``."""

    get_proxy_events = PagedRead(
        method="event/getProxyEventsList",
        request=GetProxyEventsList,
        item=ProxyEventItem,
        tags=frozenset({EVENTS}),
        attributes=OperationAttributes(
            entity="event",
            anchor="partner",
            kind="events",
            effect="read",
            topics=frozenset({"alerts"}),
        ),
    )
    """Read a partner's events across its enterprises, newest first.

    The VCO applies *filters* and *sort*; one it cannot apply is refused.
    *quick_search* is matched literally and recorded in the ``filter_report``."""
