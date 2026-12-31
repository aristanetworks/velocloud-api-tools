"""The requests and results of the ``event/`` methods and of enterprise alerts.

The event reads (enterprise, operator, partner) and the enterprise alert read take
filters and sorts in the common form, declared by each request's ``filterable``.
"""

import uuid
from collections.abc import Iterable
from dataclasses import replace
from datetime import datetime
from typing import Annotated, Any, ClassVar, Final, Literal, Self

from pydantic import (
    MISSING,
    AfterValidator,
    ConfigDict,
    Field,
    field_validator,
)
from pydantic.functional_validators import PlainValidator
from pydantic.json_schema import SkipJsonSchema

from pyvelo.client.enums.event import EventCategory, EventSeverity, EventType
from pyvelo.client.filters.request import FilterableRequest
from pyvelo.client.filters.spec import Field as FilterField
from pyvelo.client.filters.spec import FilterSpec, ItemType, QuickSearch
from pyvelo.client.filters.wire import ALERTS_WIRE, EVENTS_WIRE, CheckedSortItem
from pyvelo.client.schemas.alert_filter_spec import (
    ALERT_FILTER_FIELDS,
    EVERY_ALERT,
)
from pyvelo.client.schemas.alert_filter_spec import (
    NEWEST_FIRST as ALERTS_NEWEST_FIRST,
)
from pyvelo.client.schemas.event_filter_spec import (
    ENTERPRISE_EVENT_FILTER_FIELDS,
    NEWEST_FIRST,
    OPERATOR_EVENT_FILTER_FIELDS,
    PROXY_EVENT_FILTER_FIELDS,
)
from pyvelo.core import (
    Alias,
    ApiFilterTree,
    ApiInterval,
    OptionalEnterpriseId,
    PaginatedVcoModel,
    VcoModel,
    VcoRequest,
    VcoTimestamp,
    as_utc,
)
from pyvelo.core.fields import Resolvable
from pyvelo.core.filters import Op
from pyvelo.core.identity import EdgeIdentity


def _event_spec(
    fields: tuple[FilterField, ...],
    searched: tuple[str, ...],
    *,
    item_type: ItemType | None = None,
) -> FilterSpec[ApiFilterTree]:
    return FilterSpec(
        fields,
        EVENTS_WIRE,
        default_sort=(NEWEST_FIRST,),
        text_equality_ignores_case=True,
        item_type=item_type,
        sort_item=CheckedSortItem.of,
        quick_search=QuickSearch(searched, "escape"),
    )


def lenient_enum(enum_cls: type) -> Any:
    """A validator reading a value as a member of *enum_cls*, else as given."""

    def _validate(v: Any) -> Any:
        if isinstance(v, enum_cls):
            return v
        try:
            return enum_cls(v)
        except ValueError:
            return v

    return _validate


def check_int_zero(v: int | MISSING) -> int | MISSING:
    if v == 0:
        return MISSING

    return v


def check_string_empty(s: str | MISSING) -> str | MISSING:
    if isinstance(s, str) and len(s) == 0:
        return MISSING

    return s


class GetEnterpriseEventsItem(VcoModel):
    """A single event from the VCO event log."""

    id_: Annotated[int | MISSING, Alias("id")] = MISSING
    logical_id: uuid.UUID
    enterprise_name: str
    enterprise_username: Annotated[
        str | MISSING, AfterValidator(check_string_empty)
    ] = MISSING
    edge_id: Annotated[
        int | MISSING,
        AfterValidator(check_int_zero),
        Resolvable(EdgeIdentity, lambda i: i.id),
    ] = MISSING
    edge_name: Annotated[str | MISSING, AfterValidator(check_string_empty)] = MISSING
    segment_name: Annotated[str | MISSING, AfterValidator(check_string_empty)] = MISSING
    created: VcoTimestamp
    event_time: VcoTimestamp = Field(description="When the event occurred on the Edge")
    event: Annotated[EventType | str, PlainValidator(lenient_enum(EventType))] = Field(
        description="Event type identifier (e.g. LINK_ALIVE, EDGE_DOWN)"
    )
    category: Annotated[
        EventCategory | str, PlainValidator(lenient_enum(EventCategory))
    ] = Field(description="Event category (SYSTEM, NETWORK, SECURITY, etc.)")
    severity: Annotated[
        EventSeverity | str, PlainValidator(lenient_enum(EventSeverity))
    ] = Field(
        description="Severity level (EMERGENCY, ALERT, CRITICAL, WARNING, NOTICE, INFO)"
    )
    message: str = Field(description="Human-readable event summary")
    detail: str = Field(
        description="Extended event details (JSON-encoded for some event types)"
    )


class GetEnterpriseEvents(FilterableRequest, PaginatedVcoModel):
    enterprise_id: OptionalEnterpriseId = MISSING
    edge_id: list[int] | int | MISSING = MISSING
    filters: SkipJsonSchema[ApiFilterTree | MISSING] = Field(
        default=MISSING, init=False
    )
    interval: ApiInterval | MISSING = MISSING
    sort_by: SkipJsonSchema[list[CheckedSortItem] | MISSING] = Field(
        default=MISSING, init=False
    )
    limit: int | MISSING = MISSING
    quick_search: SkipJsonSchema[str | MISSING] = Field(default=MISSING, init=False)

    filterable: ClassVar[FilterSpec[ApiFilterTree]] = _event_spec(
        ENTERPRISE_EVENT_FILTER_FIELDS,
        (
            "event",
            "severity",
            "username",
            "detail",
            "segment_name",
            "message",
            "edge_name",
        ),
        item_type=GetEnterpriseEventsItem,
    )


_SCOPE_OPS: Final = frozenset[Op]({"==", "in"})

EVENT_READ_FILTERS: Final = replace(
    GetEnterpriseEvents.filterable,
    fields=tuple(
        replace(f, ops=_SCOPE_OPS) if f.name == "edge_id" else f
        for f in GetEnterpriseEvents.filterable.fields
    ),
)
"""What a complete enterprise event read filters; ``edge_id`` by ``==`` or ``in``."""

EVENT_PAGE_LIMIT: Final = 2048
"""The most rows asked for in one page of an enterprise event read."""


class EnterpriseEventCount(GetEnterpriseEvents):
    count: Annotated[Literal[True], Alias("_count")] = True


class EventCount(VcoModel):
    count: int


type CreatedOperator = Literal["greaterOrEquals", "lesserThan"]
type IdOperator = Literal["greaterThan", "lesserOrEquals"]

_CREATED_TIME_FORMAT: Final = "%Y-%m-%d %H:%M:%S"


type EventTypeInput = str | Iterable[EventType | str]

type EventTypes = tuple[EventType | str, ...] | None
"""The event types a read or poll selects; None for every type."""

EMPTY_EVENT_TYPES: Final = (
    "an event type set needs at least one type: pass None to read every type"
)
"""The refusal of an empty set of event types."""


def event_type_set(types: EventTypeInput) -> tuple[EventType | str, ...]:
    """One name or a nonempty iterable of names, preserving first occurrence."""
    values = (types,) if isinstance(types, str) else tuple(dict.fromkeys(types))
    if not values:
        raise ValueError(EMPTY_EVENT_TYPES)
    return values


class EventTypeRule(VcoRequest):
    field: Literal["event"] = "event"
    op: Literal["is"] = "is"
    values: list[str]

    @classmethod
    def of(cls, types: EventTypeInput) -> Self:
        """The rule keeping the events of *types*, which must not be empty."""
        return cls(values=list(event_type_set(types)))


class CreatedRule(VcoRequest):
    field: Literal["created"] = "created"
    op: CreatedOperator
    values: tuple[str]

    @classmethod
    def at(cls, op: CreatedOperator, when: datetime) -> Self:
        """The rule comparing the time the VCO received an event with *when*."""
        return cls(op=op, values=(as_utc(when).strftime(_CREATED_TIME_FORMAT),))


class IdRule(VcoRequest):
    field: Literal["id"] = "id"
    op: IdOperator
    values: tuple[int]

    @classmethod
    def of(cls, op: IdOperator, event_id: int) -> Self:
        """The rule comparing an event's ID with *event_id*."""
        return cls(op=op, values=(event_id,))


type EventRule = Annotated[
    EventTypeRule | CreatedRule | IdRule, Field(discriminator="field")
]


class EventPageFilter(VcoRequest):
    rules: list[EventRule]
    limit: int = Field(ge=1)

    @field_validator("rules")
    @classmethod
    def _one_rule_per_field(cls, rules: list[EventRule]) -> list[EventRule]:
        fields = [rule.field for rule in rules]
        if len(set(fields)) != len(fields):
            raise ValueError("a filter takes one rule per field")
        return rules


class GetEnterpriseEventPage(PaginatedVcoModel):
    enterprise_id: OptionalEnterpriseId = MISSING
    interval: ApiInterval
    edge_id: list[int] | int | MISSING = MISSING
    filter: EventPageFilter


# ---------------------------------------------------------------------------
# Enterprise alerts (enterprise/getEnterpriseAlertsList)
# ---------------------------------------------------------------------------


class EnterpriseAlertItem(VcoModel):
    """An alert triggered by VCO event processing rules."""

    id_: Annotated[int | MISSING, Alias("id")] = MISSING
    alert_type: Annotated[str | MISSING, Alias("type")] = Field(
        MISSING, description="Alert type (e.g. EDGE_DOWN, LINK_DOWN, EDGE_HA_FAILOVER)"
    )
    trigger_time: VcoTimestamp | MISSING = Field(
        MISSING, description="When the alert was triggered"
    )
    severity: EventSeverity | MISSING = Field(
        MISSING, description="Alert severity level"
    )
    edge_name: str | None | MISSING = Field(
        MISSING, description="Name of the Edge that triggered the alert"
    )
    edge_id: Annotated[int | MISSING, Resolvable(EdgeIdentity, lambda i: i.id)] = (
        MISSING
    )
    link_name: str | None | MISSING = Field(
        MISSING, description="Name of the link the alert is about, null if none"
    )
    enterprise_alert_configuration_id: int | None | MISSING = Field(
        MISSING, description="Alert configuration that raised it, null if none"
    )
    enterprise_id: int | MISSING = MISSING
    state: str | MISSING = Field(
        MISSING, description="Alert notification state (e.g. NO_RECIPIENTS, PENDING)"
    )
    comment: str | MISSING = MISSING
    name: str | MISSING = MISSING
    description: str | MISSING = MISSING


class GetEnterpriseAlertsList(FilterableRequest, PaginatedVcoModel):
    enterprise_id: OptionalEnterpriseId = MISSING
    interval: ApiInterval
    filters: SkipJsonSchema[ApiFilterTree | MISSING] = Field(
        default=MISSING, init=False
    )
    sort_by: SkipJsonSchema[list[CheckedSortItem] | MISSING] = Field(
        default=MISSING, init=False
    )
    limit: int | MISSING = MISSING

    filterable: ClassVar[FilterSpec[ApiFilterTree]] = FilterSpec(
        ALERT_FILTER_FIELDS,
        ALERTS_WIRE,
        max_sort_keys=4,
        widen=(EVERY_ALERT,),
        default_sort=(ALERTS_NEWEST_FIRST,),
        item_type=EnterpriseAlertItem,
        sort_item=CheckedSortItem.of,
        text_equality_ignores_case=True,
        negation_keeps_null=True,
    )


# ---------------------------------------------------------------------------
# Operator and proxy events (event/getOperatorEventsList, event/getProxyEventsList)
# ---------------------------------------------------------------------------


class _EventListRequest(FilterableRequest, PaginatedVcoModel):
    filters: SkipJsonSchema[ApiFilterTree | MISSING] = Field(
        default=MISSING, init=False
    )
    interval: ApiInterval | MISSING = MISSING
    limit: int | MISSING = MISSING
    quick_search: SkipJsonSchema[str | MISSING] = Field(default=MISSING, init=False)


class GetOperatorEventsList(_EventListRequest):
    network_id: int | MISSING = MISSING
    gateway_id: list[int] | MISSING = MISSING
    sort_by: SkipJsonSchema[list[CheckedSortItem] | MISSING] = Field(
        default=MISSING, init=False
    )

    filterable: ClassVar[FilterSpec[ApiFilterTree]] = _event_spec(
        OPERATOR_EVENT_FILTER_FIELDS,
        ("event", "gateway_name", "username", "severity", "message"),
    )


class OperatorEventItem(VcoModel):
    model_config: ClassVar[ConfigDict] = ConfigDict(extra="allow")


class GetProxyEventsList(_EventListRequest):
    enterprise_proxy_id: int  # The VCO refuses a proxy event read without it.
    enterprise_id: OptionalEnterpriseId = MISSING
    sort_by: SkipJsonSchema[list[CheckedSortItem] | MISSING] = Field(
        default=MISSING, init=False
    )

    filterable: ClassVar[FilterSpec[ApiFilterTree]] = _event_spec(
        PROXY_EVENT_FILTER_FIELDS,
        (
            "event",
            "severity",
            "enterprise_name",
            "username",
            "gateway_name",
            "message",
        ),
    )


class ProxyEventItem(VcoModel):
    model_config: ClassVar[ConfigDict] = ConfigDict(extra="allow")
