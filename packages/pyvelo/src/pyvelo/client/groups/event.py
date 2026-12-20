"""Operations for event."""

from typing import final

from pyvelo.client.endpoints import (
    Group,
    PagedRead,
)
from pyvelo.client.operations._tagging import (
    EDGE,
    EVENTS,
    PM_QOE,
)
from pyvelo.client.schemas.event import GetEnterpriseEvents, GetEnterpriseEventsItem


@final
class EventGroup(Group):
    """The event operations."""

    get_enterprise_events = PagedRead(
        method="event/getEnterpriseEventsList",
        request=GetEnterpriseEvents,
        item=GetEnterpriseEventsItem,
        tags=frozenset({EVENTS, PM_QOE, EDGE}),
    )
