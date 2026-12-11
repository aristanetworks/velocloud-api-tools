"""The requests and results of the ``event/`` methods and of enterprise alerts.

An enterprise event read takes filters and sorts in the common form, declared by
``GetEnterpriseEvents.filterable``.
"""

import uuid
from collections.abc import Sequence
from typing import Annotated, Any, ClassVar, Literal, Self

import annotated_types
from pydantic import (
    MISSING,
    AfterValidator,
    AliasChoices,
    ConfigDict,
    Discriminator,
    Field,
    SerializeAsAny,
    Tag,
    field_validator,
    model_validator,
)
from pydantic.functional_validators import PlainValidator
from pydantic.json_schema import SkipJsonSchema

from pyvelo.client.enums.event import (
    EventCategory,
    EventSeverity,
    EventType,
    SortingDirection,
)
from pyvelo.client.filters.spec import FilterSpec
from pyvelo.client.filters.wire import EVENTS_WIRE
from pyvelo.client.schemas.event_filter_spec import (
    ENTERPRISE_EVENT_FILTER_FIELDS,
    EventSortItem,
)
from pyvelo.core import (
    Alias,
    ApiFiltersAnd,
    ApiFiltersOr,
    ApiGroupFilters,
    ApiInterval,
    PaginatedVcoModel,
    VcoModel,
    VcoTimestamp,
)
from pyvelo.core.base import ApiFilterTree
from pyvelo.core.fields import Resolvable
from pyvelo.core.identity import EdgeIdentity


def _lenient_enum(enum_cls: type) -> Any:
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


_EnterpriseEventSortAttribute = Literal[
    "eventTime",
    "event",
    "segmentName",
    "edgeName",
    "enterpriseUsername",
    "severity",
    "message",
]

_EnterpriseEventStringField = Literal[
    "enterpriseUsername", "detail", "segmentName", "message", "edgeName"
]

# Operators valid for enum fields (event, severity): always require a value.
_EnterpriseEventEnumOperator = Literal["is", "isNot", "in", "notIn"]

# Operators valid for string fields that carry a value.
_EnterpriseEventStringOperator = Literal[
    "is",
    "isNot",
    "contains",
    "notContains",
    "startsWith",
    "notStartsWith",
    "endsWith",
    "notEndsWith",
    "in",
    "notIn",
]

# Null-check operators: no value field is sent.
_EnterpriseEventNullOperator = Literal["isNull", "isNotNull"]

_STRING_NULL_OPS: frozenset[str] = frozenset({"isNull", "isNotNull"})
_STRING_FIELDS: frozenset[str] = frozenset(
    {"enterpriseUsername", "detail", "segmentName", "message", "edgeName"}
)
_LIST_OPERATORS: frozenset[str] = frozenset({"in", "notIn"})


def _filter_cardinality_json_schema(
    scalar_operators: tuple[str, ...],
) -> dict[str, Any]:
    """Expose operator/value cardinality to JSON Schema consumers."""
    return {
        "oneOf": [
            {
                "properties": {
                    "operator": {"enum": list(scalar_operators)},
                    "value": {"not": {"type": "array"}},
                },
                "required": ["operator", "value"],
            },
            {
                "properties": {
                    "operator": {"enum": sorted(_LIST_OPERATORS)},
                    "value": {"type": "array", "minItems": 1},
                },
                "required": ["operator", "value"],
            },
        ]
    }


def _validate_filter_value_cardinality(operator: str, value: Any) -> None:
    """Match VCO's scalar versus list requirements for API filters."""
    if operator in _LIST_OPERATORS:
        if not isinstance(value, list) or not value:
            raise ValueError(f"{operator} requires one or more values")
    elif isinstance(value, list):
        raise ValueError(f"{operator} requires one scalar value")


class EventSorting(VcoModel):
    attribute: _EnterpriseEventSortAttribute
    type_: Annotated[SortingDirection, Alias("type")]


class EnterpriseEventTypeFilter(VcoModel):
    """Filter by event type. Scalar value for is/isNot; list for in/notIn."""

    model_config: ClassVar[ConfigDict] = ConfigDict(
        json_schema_extra=_filter_cardinality_json_schema(("is", "isNot"))
    )

    field: Literal["event"] = Field(validation_alias=AliasChoices("field", "fieldName"))
    operator: _EnterpriseEventEnumOperator = Field(
        validation_alias=AliasChoices("operator", "op")
    )
    value: EventType | list[EventType]

    @model_validator(mode="after")
    def _validate_value_cardinality(self) -> Self:
        _validate_filter_value_cardinality(self.operator, self.value)
        return self


class EnterpriseEventSeverityFilter(VcoModel):
    """Filter by severity. Scalar value for is/isNot; list for in/notIn."""

    model_config: ClassVar[ConfigDict] = ConfigDict(
        json_schema_extra=_filter_cardinality_json_schema(("is", "isNot"))
    )

    field: Literal["severity"] = Field(
        validation_alias=AliasChoices("field", "fieldName")
    )
    operator: _EnterpriseEventEnumOperator = Field(
        validation_alias=AliasChoices("operator", "op")
    )
    value: EventSeverity | list[EventSeverity]

    @model_validator(mode="after")
    def _validate_value_cardinality(self) -> Self:
        _validate_filter_value_cardinality(self.operator, self.value)
        return self


class EnterpriseEventStringValueFilter(VcoModel):
    """Filter a string field using a scalar or list-valued operator."""

    model_config: ClassVar[ConfigDict] = ConfigDict(
        json_schema_extra=_filter_cardinality_json_schema(
            (
                "is",
                "isNot",
                "contains",
                "notContains",
                "startsWith",
                "notStartsWith",
                "endsWith",
                "notEndsWith",
            )
        )
    )

    field: _EnterpriseEventStringField = Field(
        validation_alias=AliasChoices("field", "fieldName")
    )
    operator: _EnterpriseEventStringOperator = Field(
        validation_alias=AliasChoices("operator", "op")
    )
    value: str | list[str]

    @model_validator(mode="after")
    def _validate_value_cardinality(self) -> Self:
        _validate_filter_value_cardinality(self.operator, self.value)
        return self


class EnterpriseEventStringNullFilter(VcoModel):
    """Filter a string field using isNull or isNotNull (no value sent)."""

    field: _EnterpriseEventStringField = Field(
        validation_alias=AliasChoices("field", "fieldName")
    )
    operator: _EnterpriseEventNullOperator = Field(
        validation_alias=AliasChoices("operator", "op")
    )


def _enterprise_event_string_filter_discriminator(v: Any) -> str | None:
    if isinstance(v, dict):
        op = v.get("operator") or v.get("op")
        return "null" if op in _STRING_NULL_OPS else "value"
    if isinstance(v, EnterpriseEventStringNullFilter):
        return "null"
    return "value"


type EnterpriseEventStringFilter = Annotated[
    (
        Annotated[EnterpriseEventStringValueFilter, Tag("value")]
        | Annotated[EnterpriseEventStringNullFilter, Tag("null")]
    ),
    Discriminator(_enterprise_event_string_filter_discriminator),
]


def _enterprise_event_filter_discriminator(v: Any) -> str | None:  # noqa: PLR0911 (existing: split it when it next changes)
    if isinstance(v, dict):
        f = v.get("field") or v.get("fieldName")
        if f == "event":
            return "event"
        if f == "severity":
            return "severity"
        if f in _STRING_FIELDS:
            return "string"
    if isinstance(v, EnterpriseEventTypeFilter):
        return "event"
    if isinstance(v, EnterpriseEventSeverityFilter):
        return "severity"
    if isinstance(
        v, (EnterpriseEventStringValueFilter, EnterpriseEventStringNullFilter)
    ):
        return "string"
    return None


type EnterpriseEventFilter = Annotated[
    (
        Annotated[EnterpriseEventTypeFilter, Tag("event")]
        | Annotated[EnterpriseEventSeverityFilter, Tag("severity")]
        | Annotated[EnterpriseEventStringFilter, Tag("string")]
    ),
    Discriminator(_enterprise_event_filter_discriminator),
]


class EnterpriseEventFiltersAnd(VcoModel):
    and_: Annotated[
        Sequence[SerializeAsAny["EnterpriseEventFilters"]],
        annotated_types.Len(min_length=1),
        Alias("and"),
    ]


class EnterpriseEventFiltersOr(VcoModel):
    or_: Annotated[
        Sequence[SerializeAsAny["EnterpriseEventFilters"]],
        annotated_types.Len(min_length=1),
        Alias("or"),
    ]


def _enterprise_event_filters_discriminator(v: Any) -> str | None:
    if isinstance(v, dict):
        if "and" in v or "and_" in v:
            return "and"
        if "or" in v or "or_" in v:
            return "or"
        return _enterprise_event_filter_discriminator(v)
    if isinstance(v, EnterpriseEventFiltersAnd):
        return "and"
    if isinstance(v, EnterpriseEventFiltersOr):
        return "or"
    return _enterprise_event_filter_discriminator(v)


type EnterpriseEventFilters = Annotated[
    (
        Annotated[EnterpriseEventTypeFilter, Tag("event")]
        | Annotated[EnterpriseEventSeverityFilter, Tag("severity")]
        | Annotated[EnterpriseEventStringFilter, Tag("string")]
        | Annotated[EnterpriseEventFiltersAnd, Tag("and")]
        | Annotated[EnterpriseEventFiltersOr, Tag("or")]
    ),
    Discriminator(_enterprise_event_filters_discriminator),
]

EnterpriseEventFiltersAnd.model_rebuild(_types_namespace=globals())
EnterpriseEventFiltersOr.model_rebuild(_types_namespace=globals())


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
    event: Annotated[EventType | str, PlainValidator(_lenient_enum(EventType))] = Field(
        description="Event type identifier (e.g. LINK_ALIVE, EDGE_DOWN)"
    )
    category: Annotated[
        EventCategory | str, PlainValidator(_lenient_enum(EventCategory))
    ] = Field(description="Event category (SYSTEM, NETWORK, SECURITY, etc.)")
    severity: Annotated[
        EventSeverity | str, PlainValidator(_lenient_enum(EventSeverity))
    ] = Field(
        description="Severity level (EMERGENCY, ALERT, CRITICAL, WARNING, NOTICE, INFO)"
    )
    message: str = Field(description="Human-readable event summary")
    detail: str = Field(
        description="Extended event details (JSON-encoded for some event types)"
    )


class GetEnterpriseEvents(PaginatedVcoModel):
    enterprise_id: int | MISSING = MISSING
    edge_id: list[int] | int | MISSING = MISSING
    filters: SkipJsonSchema[ApiFilterTree | MISSING] = MISSING
    interval: ApiInterval | MISSING = MISSING
    sort_by: SkipJsonSchema[list[EventSortItem] | MISSING] = MISSING
    limit: int | MISSING = MISSING
    next_page_link: str | MISSING = MISSING

    filterable: ClassVar[FilterSpec[ApiFilterTree]] = FilterSpec(
        ENTERPRISE_EVENT_FILTER_FIELDS,
        EVENTS_WIRE,
        max_sort_keys=2,
        text_equality_ignores_case=True,
        item_type=GetEnterpriseEventsItem,
        sort_item=EventSortItem.of,
    )

    @field_validator("filters", mode="before")
    @classmethod
    def _refuse_raw_filters(cls, value: object) -> object:
        if value is not MISSING:
            raise ValueError(
                "a filter set on the request skips pyvelo's field and operator "
                "checks and its AND root, so a misnamed field or a bare condition "
                "reaches the VCO unchecked and the read fails or comes back wrong. "
                "Pass the filter to the operation as filters="
            )
        return value

    @field_validator("sort_by", mode="before")
    @classmethod
    def _refuse_raw_sort_by(cls, value: object) -> object:
        if value is not MISSING:
            raise ValueError(
                "a sort set on the request skips pyvelo's sort checks and its "
                "newest-first default, so the rows come back silently in another "
                "order. Pass the sort to the operation as sort="
            )
        return value


# ---------------------------------------------------------------------------
# Enterprise alerts (enterprise/getEnterpriseAlertsList)
# ---------------------------------------------------------------------------


class EnterpriseAlertItem(VcoModel):
    """An alert triggered by VCO event processing rules."""

    id_: Annotated[int | MISSING, Alias("id")] = MISSING
    alert_type: Annotated[str | MISSING, Alias("type")] = Field(
        MISSING, description="Alert type (e.g. EDGE_DOWN, LINK_DOWN, HA_FAILOVER)"
    )
    trigger_time: VcoTimestamp | MISSING = Field(
        MISSING, description="When the alert was triggered"
    )
    severity: EventSeverity | MISSING = Field(
        MISSING, description="Alert severity level"
    )
    edge_name: str | MISSING = Field(
        MISSING, description="Name of the Edge that triggered the alert"
    )
    edge_id: Annotated[int | MISSING, Resolvable(EdgeIdentity, lambda i: i.id)] = (
        MISSING
    )
    enterprise_id: int | MISSING = MISSING
    state: str | MISSING = Field(
        MISSING, description="Alert lifecycle state (TRIGGERED, CLEARED)"
    )
    comment: str | MISSING = MISSING
    name: str | MISSING = MISSING
    description: str | MISSING = MISSING


class AlertTypeFilter(VcoModel):
    """Filter by alert type. Scalar value for is/isNot; list for in/notIn."""

    field: Literal["type"] = "type"
    operator: Literal["is", "isNot", "in", "notIn"]
    value: str | list[str]

    @model_validator(mode="after")
    def _validate_value_cardinality(self) -> Self:
        _validate_filter_value_cardinality(self.operator, self.value)
        return self


class AlertConfigurationFilter(VcoModel):
    """Filter on whether an alert came from an alert configuration."""

    field: Literal["enterpriseAlertConfigurationId"] = "enterpriseAlertConfigurationId"
    operator: Literal["isNull", "isNotNull"]


class AlertFiltersAnd(VcoModel):
    and_: Annotated[
        Sequence[SerializeAsAny["AlertFilters"]],
        annotated_types.Len(min_length=1),
        Alias("and"),
    ]


class AlertFiltersOr(VcoModel):
    or_: Annotated[
        Sequence[SerializeAsAny["AlertFilters"]],
        annotated_types.Len(min_length=1),
        Alias("or"),
    ]


type AlertFilters = (
    AlertTypeFilter | AlertConfigurationFilter | AlertFiltersAnd | AlertFiltersOr
)

AlertFiltersAnd.model_rebuild(_types_namespace=globals())
AlertFiltersOr.model_rebuild(_types_namespace=globals())


class AlertSorting(VcoModel):
    attribute: Literal["id", "type", "state", "triggerTime"]
    type_: Annotated[SortingDirection, Alias("type")]


class GetEnterpriseAlertsList(PaginatedVcoModel):
    enterprise_id: int | MISSING = MISSING
    interval: ApiInterval
    filters: AlertFilters | MISSING = MISSING
    sort_by: list[AlertSorting] | MISSING = MISSING
    limit: int | MISSING = MISSING


_EVERY_ALERT = AlertFiltersOr(
    or_=[
        AlertConfigurationFilter(operator="isNull"),
        AlertConfigurationFilter(operator="isNotNull"),
    ]
)


def _names_configuration(filters: AlertFilters) -> bool:
    """Whether *filters* has an ``enterpriseAlertConfigurationId`` rule anywhere."""
    match filters:
        case AlertConfigurationFilter():
            return True
        case AlertFiltersAnd(and_=children) | AlertFiltersOr(or_=children):
            return any(_names_configuration(child) for child in children)
        case _:
            return False


def alerts_list_request(request: GetEnterpriseAlertsList) -> GetEnterpriseAlertsList:
    """*request* as sent: newest first unless sorted, its filters over every alert."""
    update: dict[str, Any] = {}
    if request.sort_by is MISSING:
        update["sort_by"] = [
            AlertSorting(attribute="triggerTime", type_=SortingDirection.DESC)
        ]
    filters = request.filters
    if filters is not MISSING and not _names_configuration(filters):
        # The VCO reads only configured alerts for a tree with no configuration rule.
        update["filters"] = AlertFiltersAnd(and_=[filters, _EVERY_ALERT])
    return request.model_copy(update=update)


class GetAlertsByType(VcoModel):
    """Alerts of one type in *interval*, newest first."""

    enterprise_id: int | MISSING = MISSING
    alert_type: str
    interval: ApiInterval


# ---------------------------------------------------------------------------
# Operator and proxy events (event/getOperatorEventsList, event/getProxyEventsList)
# ---------------------------------------------------------------------------


class EventListSorting[AttributeT: str](VcoModel):
    attribute: AttributeT
    type_: Annotated[SortingDirection, Alias("type")]


class _EventListRequest[SortAttributeT: str](PaginatedVcoModel):
    filters: ApiGroupFilters | MISSING = MISSING
    interval: ApiInterval | MISSING = MISSING
    sort_by: list[EventListSorting[SortAttributeT]] | MISSING = MISSING
    limit: int | MISSING = MISSING
    quick_search: str | MISSING = MISSING

    _filter_fields: ClassVar[frozenset[str]]
    _username_field: ClassVar[str]

    @field_validator("filters")
    @classmethod
    def _require_known_filter_fields(
        cls, value: ApiGroupFilters | MISSING
    ) -> ApiGroupFilters | MISSING:
        match value:
            case ApiFiltersOr():
                # The VCO reads only an AND filter root.
                raise ValueError("filters must be one 'and' group")
            case ApiFiltersAnd(and_=leaves):
                fields = {leaf.field for leaf in leaves}
            case _:
                return value
        if "user" in fields:
            raise ValueError(f"filter field 'user' is now {cls._username_field!r}")
        if unknown := fields - cls._filter_fields:
            known = ", ".join(sorted(cls._filter_fields))
            raise ValueError(
                f"unknown filter fields {', '.join(sorted(unknown))}; known: {known}"
            )
        return value


type _OperatorEventSortAttribute = Literal[
    "eventTime", "event", "gatewayName", "operatorUsername", "severity", "message"
]


OperatorEventSorting = EventListSorting[_OperatorEventSortAttribute]


class GetOperatorEventsList(_EventListRequest[_OperatorEventSortAttribute]):
    network_id: int | MISSING = MISSING
    gateway_id: list[int] | MISSING = MISSING

    _filter_fields: ClassVar[frozenset[str]] = frozenset(
        {"event", "severity", "operatorUsername", "gatewayName", "message"}
    )
    _username_field: ClassVar[str] = "operatorUsername"


class OperatorEventItem(VcoModel):
    model_config: ClassVar[ConfigDict] = ConfigDict(extra="allow")


type _ProxyEventSortAttribute = Literal[
    "eventTime",
    "event",
    "enterpriseName",
    "proxyUsername",
    "gatewayName",
    "severity",
    "message",
]


ProxyEventSorting = EventListSorting[_ProxyEventSortAttribute]


class GetProxyEventsList(_EventListRequest[_ProxyEventSortAttribute]):
    enterprise_proxy_id: int  # The VCO refuses a proxy event read without it.
    enterprise_id: list[int] | MISSING = MISSING

    _filter_fields: ClassVar[frozenset[str]] = frozenset(
        {
            "event",
            "severity",
            "enterpriseName",
            "proxyUsername",
            "gatewayName",
            "message",
        }
    )
    _username_field: ClassVar[str] = "proxyUsername"


class ProxyEventItem(VcoModel):
    model_config: ClassVar[ConfigDict] = ConfigDict(extra="allow")
