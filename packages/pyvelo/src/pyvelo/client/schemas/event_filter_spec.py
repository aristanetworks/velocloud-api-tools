"""What ``event/getEnterpriseEventsList`` filters and sorts on.

| rule | meaning |
| --- | --- |
| root | the VCO reads only an ``and`` root; a tree is always sent under one |
| default sort | ``NEWEST_FIRST`` unless the caller sorts; not in ``sort_sent`` |
| sort keys | at most two |
| ``category`` | applied by pyvelo: not a VCO filter field |
| ``edge_id`` | request field for ``==`` and ``in``; other tests by pyvelo |
| ``event_time`` | applied by pyvelo; ``interval`` bounds it at the VCO |
| text ``==``, ``in``, ``contains`` | the VCO ignores case; pyvelo does too |
| text matches with LIKE wildcards | applied by pyvelo, never sent |
| ``edge_name``, ``segment_name``, ``enterprise_username`` | no null tests |
| operator, proxy reads | user field is ``operatorUsername``, ``proxyUsername`` |

The VCO stores null in the three text fields above and returns ``""``, which the
item reads as missing, so a null test applied by pyvelo would disagree with the VCO.
Percent, underscore and backslash are the LIKE wildcards.
"""

from typing import Final, Literal

from pyvelo.client.enums.event import EventCategory, EventSeverity, EventType
from pyvelo.client.filters.spec import (
    Date,
    EnumOf,
    Field,
    Number,
    Text,
    client,
    default_ops,
    param,
    server,
)
from pyvelo.client.filters.wire import SortItem
from pyvelo.core.filters import EQUALITY_OPS, NULL_OPS, S, Sort

_TEXT_WITHOUT_NULL: Final = frozenset(default_ops(Text)) - NULL_OPS

ENTERPRISE_EVENT_FILTER_FIELDS: Final[tuple[Field, ...]] = (
    Field(
        "event",
        EnumOf(EventType),
        server("event"),
        ops=EQUALITY_OPS,
        sort="server",
        item="event",
    ),
    Field(
        "severity",
        EnumOf(EventSeverity),
        server("severity"),
        ops=EQUALITY_OPS,
        sort="server",
        item="severity",
    ),
    Field(
        "category",
        EnumOf(EventCategory),
        client("category"),
        ops=EQUALITY_OPS,
        sort="client",
    ),
    Field(
        "edge_id",
        Number,
        param("edge_id"),
        ops=EQUALITY_OPS,
        sort="client",
        item="edge_id",
    ),
    Field(
        "edge_name",
        Text,
        server("edgeName"),
        ops=_TEXT_WITHOUT_NULL,
        sort="server",
        item="edge_name",
    ),
    Field(
        "segment_name",
        Text,
        server("segmentName"),
        ops=_TEXT_WITHOUT_NULL,
        sort="server",
        item="segment_name",
    ),
    Field(
        "enterprise_username",
        Text,
        server("enterpriseUsername"),
        ops=_TEXT_WITHOUT_NULL,
        sort="server",
        item="enterprise_username",
    ),
    Field("message", Text, server("message"), sort="server", item="message"),
    Field("detail", Text, server("detail"), item="detail"),
    Field(
        "event_time",
        Date,
        client("event_time"),
        ops=frozenset({">=", "<=", "between"}),
        sort="server",
        sort_name="eventTime",
    ),
)

NEWEST_FIRST: Final[Sort] = [S.event_time.desc()]


class EventSortItem(SortItem):
    """One ``sortBy`` key of ``event/getEnterpriseEventsList``."""

    attribute: Literal[
        "eventTime",
        "event",
        "segmentName",
        "edgeName",
        "enterpriseUsername",
        "severity",
        "message",
    ]
