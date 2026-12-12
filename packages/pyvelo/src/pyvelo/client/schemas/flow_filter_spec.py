"""Flow filters sent before aggregation, and the flat AND for visibility rows."""

from collections.abc import Iterator
from dataclasses import dataclass, replace
from enum import StrEnum
from typing import Annotated, Final

from pydantic import MISSING

from pyvelo.client.enums.metrics import (
    FilterFieldOperator,
    FlowFilterField,
    FlowVisibilityFilterField,
    FlowVisibilitySortMetric,
)
from pyvelo.client.filters.identities import EDGE_LOGICAL_ID, LINK_INTERNAL_ID
from pyvelo.client.filters.spec import (
    Field,
    FilterError,
    FilterSpec,
    Integer,
    SortDir,
    Text,
    client,
    param,
    server,
)
from pyvelo.client.filters.wire import SortItem, has_like_wildcard
from pyvelo.core import Alias, VcoModel
from pyvelo.core.base import is_int
from pyvelo.core.filters import EQUALITY_OPS, All, Any_, Condition, Filter, Op

type MetricValue = str | int | float


class EnterpriseFlowMetricsFilter(VcoModel):
    field: FlowFilterField
    op: FilterFieldOperator
    value: MetricValue | MISSING = MISSING


class EdgeFlowMetricsFilter(EnterpriseFlowMetricsFilter):
    values: list[MetricValue] | MISSING = MISSING


class FlowVisibilityFilter(VcoModel):
    field: FlowVisibilityFilterField
    operator: FilterFieldOperator
    value: MetricValue | list[MetricValue]


class FlowVisibilityFilters(VcoModel):
    conditions: Annotated[list[FlowVisibilityFilter], Alias("and")]


class FlowVisibilitySortSpec(SortItem):
    attribute: FlowVisibilitySortMetric


_OPS: Final[dict[Op, FilterFieldOperator]] = {
    "==": FilterFieldOperator.IS,
    "!=": FilterFieldOperator.IS_NOT,
    "in": FilterFieldOperator.IS,
    "not_in": FilterFieldOperator.IS_NOT,
    "starts_with": FilterFieldOperator.STARTS_WITH,
    "not_starts_with": FilterFieldOperator.NOT_STARTS_WITH,
    "contains": FilterFieldOperator.CONTAINS,
    "not_contains": FilterFieldOperator.NOT_CONTAINS,
    ">=": FilterFieldOperator.GREATER_OR_EQUALS,
    "<=": FilterFieldOperator.LESSER_OR_EQUALS,
}
_TEXT: Final = EQUALITY_OPS | frozenset[Op](
    {"starts_with", "not_starts_with", "contains", "not_contains"}
)
_ORDERED: Final = EQUALITY_OPS | frozenset[Op]({">=", "<=", "between"})
_NEGATIVE: Final = frozenset(
    {
        FilterFieldOperator.IS_NOT,
        FilterFieldOperator.NOT_CONTAINS,
        FilterFieldOperator.NOT_STARTS_WITH,
    }
)


def _disjuncts(node: Filter) -> Iterator[Filter]:
    if isinstance(node, Any_):
        for child in node.any:
            yield from _disjuncts(child)
    else:
        yield node


def _conjuncts(node: Filter) -> Iterator[Condition]:
    match node:
        case All():
            for child in node.all:
                yield from _conjuncts(child)
        case Any_():
            if len(node.any) == 1:
                yield from _conjuncts(node.any[0])
                return
            children = list(_disjuncts(node))
            first = children[0]
            if isinstance(first, Condition) and all(
                isinstance(child, Condition)
                and child.field == first.field
                and child.op in {"==", "in"}
                for child in children
            ):
                values = [
                    value
                    for child in children
                    if isinstance(child, Condition)
                    for value in (
                        child.value if isinstance(child.value, list) else [child.value]
                    )
                    if value is not None
                ]
                yield Condition(field=first.field, op="in", value=values)
                return
            raise FilterError("the VCO only combines these flow conditions with AND")
        case Condition(op="between", value=list() as bounds):
            yield Condition(field=node.field, op=">=", value=bounds[0])
            yield Condition(field=node.field, op="<=", value=bounds[1])
        case Condition():
            yield node


def _parts(condition: Condition) -> tuple[FilterFieldOperator, list[MetricValue]]:
    op = _OPS.get(condition.op)
    values = condition.value if isinstance(condition.value, list) else [condition.value]
    if op is None or any(v is None or isinstance(v, bool) for v in values):
        raise FilterError(
            f"the VCO cannot apply {condition.op!r} to {condition.field!r}"
        )
    if has_like_wildcard(condition):
        raise FilterError("the VCO treats %, _ and backslash as pattern wildcards")
    return op, [v for v in values if v is not None]


type WireCondition = tuple[str, FilterFieldOperator, list[MetricValue]]


def _entries(node: Filter, *, scalar_only: bool = False) -> Iterator[WireCondition]:
    seen = set()
    for condition in _conjuncts(node):
        op, values = _parts(condition)
        key = (condition.field, op)
        if key in seen and op not in _NEGATIVE:
            raise FilterError("the VCO would OR these repeated conditions together")
        seen.add(key)
        if scalar_only and "" in values:
            raise FilterError("the VCO can discard an empty scalar flow filter")
        yield condition.field, op, values


@dataclass(frozen=True)
class FlatFlowWire[W: EnterpriseFlowMetricsFilter]:
    """Same positive field/operator pairs merge as OR in the VCO."""

    leaf: type[W]

    @property
    def scalar_only(self) -> bool:
        """The enterprise schema accepts only the singular value key."""
        return not issubclass(self.leaf, EdgeFlowMetricsFilter)

    def carries(self, filter: Filter) -> bool:  # noqa: A002
        """Whether these conditions retain their meaning in the flat list."""
        try:
            _ = tuple(_entries(filter, scalar_only=self.scalar_only))
        except FilterError:
            return False
        return True

    def encode(self, server: Filter) -> list[W]:
        """Encode flat conditions using the request's scalar or list value shape."""
        result: list[W] = []
        for field, op, values in _entries(server, scalar_only=self.scalar_only):
            kind = FlowFilterField(field)
            if self.scalar_only:
                result.extend(
                    self.leaf(field=kind, op=op, value="0" if value == 0 else value)
                    for value in values
                )
            elif len(values) == 1 and values[0] not in (0, ""):
                result.append(self.leaf(field=kind, op=op, value=values[0]))
            else:
                result.append(
                    self.leaf.model_validate(
                        {"field": kind, "op": op, "values": values}
                    )
                )
        return result


EDGE_FLOW_WIRE: Final = FlatFlowWire(EdgeFlowMetricsFilter)
ENTERPRISE_FLOW_WIRE: Final = FlatFlowWire(EnterpriseFlowMetricsFilter)


class FlowVisibilityWire:
    """Only direct leaves in the required AND group reach flow visibility."""

    def carries(self, filter: Filter) -> bool:  # noqa: A002
        """Whether every condition can be sent as a direct AND member."""
        try:
            _ = tuple(_entries(filter, scalar_only=True))
        except FilterError:
            return False
        return True

    def encode(self, server: Filter) -> FlowVisibilityFilters:
        """Encode direct AND members, including membership as is/isNot with a list."""
        conditions = []
        for field, op, values in _entries(server, scalar_only=True):
            value = values if len(values) > 1 or values[0] == 0 else values[0]
            conditions.append(
                FlowVisibilityFilter(
                    field=FlowVisibilityFilterField(field),
                    operator=op,
                    value=value,
                )
            )
        return FlowVisibilityFilters(conditions=conditions)


_COUNTER_NAMES: Final = (
    ("bytes_rx", "bytesRx"),
    ("bytes_tx", "bytesTx"),
    ("packets_rx", "packetsRx"),
    ("packets_tx", "packetsTx"),
)

_FIELDS: Final = (
    Field("app_id", Integer, server("application"), ops=_ORDERED),
    Field("app_category_id", Integer, server("category"), ops=_ORDERED),
    Field("segment_id", Integer, server("segmentId"), ops=_ORDERED),
    Field("dest_port", Integer, server("destPort"), ops=_ORDERED),
    Field("transport", Integer, server("transport"), ops=_ORDERED),
    Field("flow_path", Integer, server("flowPath"), ops=_ORDERED),
    Field("source_mac", Text, server("device"), ops=EQUALITY_OPS),
    Field("source_ip", Text, server("sourceIp"), ops=_TEXT),
    Field("dest_ip", Text, server("destIp"), ops=_TEXT),
    Field("dest_fqdn", Text, server("destFQDN"), ops=_TEXT),
    Field("dest_domain", Text, server("destDomain"), ops=_TEXT),
    Field("gateway_ip", Text, server("gatewayIp"), ops=_TEXT),
    Field("host_name", Text, server("hostName"), ops=_TEXT),
    Field("edge_logical_id", Text, server("edgeLogicalId"), ops=EQUALITY_OPS),
    Field("link_internal_id", Text, server("linkLogicalId"), ops=EQUALITY_OPS),
    Field("edge_id", EDGE_LOGICAL_ID, server("edgeLogicalId")),
    Field("link_id", LINK_INTERNAL_ID, server("linkLogicalId")),
    Field("biz_rule_id", Text, server("bizRuleId"), ops=EQUALITY_OPS),
    Field("fw_rule_id", Text, server("fwRuleId"), ops=EQUALITY_OPS),
    *(
        Field(name, Integer, server(wire), ops=_ORDERED)
        for name, wire in _COUNTER_NAMES
    ),
)


def ranked_flow_spec[W: EnterpriseFlowMetricsFilter](
    wire: FlatFlowWire[W],
    metric: type[StrEnum] | None = None,
    *,
    selector: Field | None = None,
) -> FilterSpec[list[W]]:
    """The pre-aggregation predicates, selector and ranking a flow read supports."""
    ranks = {
        **dict(_COUNTER_NAMES),
        "total_bytes": "totalBytes",
        "total_packets": "totalPackets",
        "flow_count": "flowCount",
    }
    if metric is None:
        ranks.clear()
    fields = tuple(
        replace(field, sort="server") if field.name in ranks else field
        for field in _FIELDS
        if selector is None or field.name != selector.name
    )
    fields += tuple(
        Field(name, Integer, server(wire), ops=frozenset(), sort="server")
        for name, wire in ranks.items()
        if name not in dict(_COUNTER_NAMES)
    )
    if selector is not None:
        fields += (selector,)
    return FilterSpec(fields, wire, ranked=True, scalar_sort=metric)


def flow_selector(
    name: str, request_field: str, *, numeric: bool = False, stringify: bool = False
) -> Field:
    """A selector for grouping values, using the request parameter's value type."""
    return Field(
        name,
        Integer if numeric else Text,
        param(request_field, stringify=stringify),
        ops=EQUALITY_OPS,
    )


def _visibility_sort(attribute: str, direction: SortDir) -> VcoModel:
    return FlowVisibilitySortSpec.of(attribute, direction)


def _visibility_id(value: object) -> int | None:
    if isinstance(value, str):
        value = value.strip()
        if not value.lstrip("+-").isdecimal():
            return None
        try:
            return int(value)
        except ValueError:
            return None
    return value if is_int(value) else None


def visibility_spec(item_type: type[VcoModel]) -> FilterSpec[FlowVisibilityFilters]:
    """Visibility takes one sort key and can filter or sort complete reads locally."""
    return FilterSpec(
        (
            Field(
                "app_id",
                Integer,
                server("application"),
                item="application",
                item_value=_visibility_id,
                sort="server",
            ),
            Field(
                "app_category_id",
                Integer,
                server("appCategory"),
                item="category",
                item_value=_visibility_id,
                sort="server",
            ),
            Field(
                "source_ip", Text, server("sourceIp"), sort="server", server_ops=_TEXT
            ),
            Field("dest_ip", Text, server("destIp"), sort="server", server_ops=_TEXT),
            Field(
                "dest_fqdn", Text, server("destFqdn"), sort="server", server_ops=_TEXT
            ),
            Field(
                "dest_domain",
                Text,
                server("destDomain"),
                sort="server",
                server_ops=_TEXT,
            ),
            Field(
                "dest_port",
                Integer,
                server("destPort"),
                sort="server",
                server_ops=EQUALITY_OPS,
            ),
            Field(
                "segment_id",
                Integer,
                server("segmentId"),
                sort="server",
                server_ops=EQUALITY_OPS,
            ),
            Field("host_name", Text, server("hostName"), server_ops=_TEXT),
            Field("link_id", LINK_INTERNAL_ID, server("linkLogicalId"), local_id=True),
            Field(
                "link_internal_id",
                Text,
                server("linkLogicalId"),
                ops=EQUALITY_OPS,
                server_only=True,
            ),
            Field("isp", Text, server("isp"), server_ops=EQUALITY_OPS),
            Field("transport", Integer, client("transport")),
            Field("next_hop", Text, client("next_hop")),
            Field("business_rule_name", Text, client("business_rule_name")),
            Field("firewall_rule_name", Text, client("firewall_rule_name")),
            Field("total_bytes", Integer, client("total_bytes"), sort="client"),
            Field("total_packets", Integer, client("total_packets"), sort="client"),
            *(
                Field(name, Integer, server(wire), server_ops=_ORDERED)
                for name, wire in _COUNTER_NAMES
            ),
        ),
        FlowVisibilityWire(),
        item_type=item_type,
        sort_item=_visibility_sort,
    )
