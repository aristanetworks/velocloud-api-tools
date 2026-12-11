"""What the ``event/`` list methods filter and sort on.

| rule | meaning |
| --- | --- |
| root | the VCO reads only an ``and`` root; a tree is always sent under one |
| tie key | ``NEWEST_FIRST``, sent and reported after keys not naming ``event_time`` |
| sort keys | at most two |
| ``category`` | applied by pyvelo: not a VCO filter field |
| ``edge_id`` | request field for ``==`` and ``in``; other tests by pyvelo |
| ``event_time`` | applied by pyvelo; ``interval`` bounds it at the VCO |
| text ``==``, ``in``, ``contains`` | the VCO ignores case; pyvelo does too |
| text matches with LIKE wildcards | applied by pyvelo, never sent |
| ``edge_name`` | blank is null; negations drop it |
| ``segment_name``, ``enterprise_username`` | blank is null; negations keep it |
| operator, proxy reads | ``username`` is ``operatorUsername``, ``proxyUsername`` |
| operator, proxy reads | no local tests or sorts: pyvelo cannot read their items |

The VCO stores null in the three text fields above and returns ``""``, which the
item reads as missing; pyvelo tests that as null. The VCO keeps nulls under negation
for ``segmentName`` and ``enterpriseUsername`` but not for ``edgeName``.
Percent, underscore and backslash are the LIKE wildcards.
"""

from typing import Final, Literal

from pyvelo.client.enums.event import EventCategory, EventSeverity, EventType
from pyvelo.client.filters.spec import (
    Date,
    EnumOf,
    Field,
    Integer,
    Text,
    client,
    param,
    server,
)
from pyvelo.client.filters.wire import SortItem
from pyvelo.core.filters import EQUALITY_OPS, Op, S, Sort

_ID_OPS: Final[frozenset[Op]] = frozenset({"==", "in"})

_EVENT: Final = Field(
    "event",
    EnumOf(EventType),
    server("event"),
    ops=EQUALITY_OPS,
    sort="server",
    item="event",
)
_SEVERITY: Final = Field(
    "severity",
    EnumOf(EventSeverity),
    server("severity"),
    ops=EQUALITY_OPS,
    sort="server",
    item="severity",
)
_EVENT_TIME: Final = Field(
    "event_time",
    Date,
    client("event_time"),
    ops=frozenset({">=", "<=", "between"}),
    sort="server",
    sort_name="eventTime",
)

ENTERPRISE_EVENT_FILTER_FIELDS: Final[tuple[Field, ...]] = (
    _EVENT,
    _SEVERITY,
    Field(
        "category",
        EnumOf(EventCategory),
        client("category"),
        ops=EQUALITY_OPS,
        sort="client",
    ),
    Field(
        "edge_id",
        Integer,
        param("edge_id"),
        ops=EQUALITY_OPS,
        sort="client",
        item="edge_id",
    ),
    Field(
        "edge_name",
        Text,
        server("edgeName"),
        missing_is_null=True,
        negation_keeps_null=False,
        sort="server",
        item="edge_name",
    ),
    Field(
        "segment_name",
        Text,
        server("segmentName"),
        missing_is_null=True,
        negation_keeps_null=True,
        sort="server",
        item="segment_name",
    ),
    Field(
        "enterprise_username",
        Text,
        server("enterpriseUsername"),
        missing_is_null=True,
        negation_keeps_null=True,
        sort="server",
        item="enterprise_username",
    ),
    Field("message", Text, server("message"), sort="server", item="message"),
    Field("detail", Text, server("detail"), item="detail"),
    _EVENT_TIME,
)


def _event_text(name: str, vco_name: str) -> Field:
    return Field(name, Text, server(vco_name), sort="server")


OPERATOR_EVENT_FILTER_FIELDS: Final[tuple[Field, ...]] = (
    _EVENT,
    _SEVERITY,
    _event_text("username", "operatorUsername"),
    _event_text("gateway_name", "gatewayName"),
    _event_text("message", "message"),
    Field("gateway_id", Integer, param("gateway_id"), ops=_ID_OPS),
    _EVENT_TIME,
)

PROXY_EVENT_FILTER_FIELDS: Final[tuple[Field, ...]] = (
    _EVENT,
    _SEVERITY,
    _event_text("username", "proxyUsername"),
    _event_text("gateway_name", "gatewayName"),
    _event_text("enterprise_name", "enterpriseName"),
    _event_text("message", "message"),
    Field("enterprise_id", Integer, param("enterprise_id"), ops=_ID_OPS),
    _EVENT_TIME,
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


class OperatorEventSortItem(SortItem):
    """One ``sortBy`` key of ``event/getOperatorEventsList``."""

    attribute: Literal[
        "eventTime", "event", "gatewayName", "operatorUsername", "severity", "message"
    ]


class ProxyEventSortItem(SortItem):
    """One ``sortBy`` key of ``event/getProxyEventsList``."""

    attribute: Literal[
        "eventTime",
        "event",
        "enterpriseName",
        "proxyUsername",
        "gatewayName",
        "severity",
        "message",
    ]
