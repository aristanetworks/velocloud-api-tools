"""What ``enterprise/getEnterpriseRouteTable`` filters on, in one ANDed ``rules`` list.

| rule | meaning |
| --- | --- |
| ``EVERY_IP_VERSION`` | any filter object hides IPv6 rows; this lifts that |
| values | a list of text; ``in`` goes as one ``is`` with every value |
| rules | one per field: a second test of a field is pyvelo's, or refused if VCO only |
| ``subnet`` | one non-empty value per VCO test |
| ``subnet`` negations | by pyvelo, except ``not_contains``: the VCO applies it |
| ``segment_id`` | VCO: ``==``, ``in``; negations tested by pyvelo |
| ``ip_version`` | VCO: ``==``, ``in``, sent in place of ``EVERY_IP_VERSION`` |
| ``ip_version`` negations | tested by pyvelo |
| ``route_*`` | VCO only: type, protocol or state of any exit, preferred or eligible |
| ``preferred_exit_name`` | VCO only: the edge name of any exit, preferred or eligible |
| exit values | case-sensitive; negations refused |
"""

from typing import Final

from pyvelo.client.enums.enterprise import IpVersion, RouteTableFilterField
from pyvelo.client.enums.metrics import FilterFieldOperator
from pyvelo.client.filters.spec import EnumOf, Field, Integer, Text, Widen, server
from pyvelo.client.filters.wire import FlatWire
from pyvelo.core.base import VcoRequest
from pyvelo.core.filters import EQUALITY_OPS, PATTERN_OPS, F, Op, Scalar

_UNION: Final[frozenset[Op]] = frozenset({"==", "in"})


class RouteTableRule(VcoRequest):
    field: RouteTableFilterField
    op: FilterFieldOperator
    values: list[str]


class RouteTableFilter(VcoRequest):
    rules: list[RouteTableRule]


ROUTE_TABLE_OPS: Final[dict[Op, str]] = {
    "==": "is",
    "in": "is",
    "contains": "contains",
    "not_contains": "notContains",
    "starts_with": "startsWith",
    "ends_with": "endsWith",
}


def _rule(field: str, op: str, values: Scalar | list[Scalar]) -> RouteTableRule:
    texts = values if isinstance(values, list) else [values]
    return RouteTableRule.model_validate(
        {"field": field, "op": op, "values": [str(value) for value in texts]}
    )


def _rules(rules: list[RouteTableRule]) -> RouteTableFilter:
    return RouteTableFilter(rules=rules)


ROUTE_TABLE_WIRE: Final[FlatWire[RouteTableRule, RouteTableFilter]] = FlatWire(
    ROUTE_TABLE_OPS,
    _rule,
    _rules,
    values="list",
    first_value_only=frozenset({"subnet"}),
    ignores_empty=frozenset({"subnet"}),
    one_rule_per_field=True,
)

ROUTE_TABLE_FIELDS: Final[tuple[Field, ...]] = (
    Field(
        "subnet",
        Text,
        server("subnet"),
        ops=EQUALITY_OPS | PATTERN_OPS,
        server_ops=frozenset(
            {"==", "contains", "not_contains", "starts_with", "ends_with"}
        ),
        item="subnet.subnet",
    ),
    Field(
        "segment_id",
        Integer,
        server("segmentId"),
        ops=EQUALITY_OPS,
        server_ops=_UNION,
        item="subnet.segment_id",
    ),
    Field(
        "ip_version",
        EnumOf(IpVersion),
        server("ipVersion"),
        server_ops=_UNION,
    ),
    Field("route_type", Text, server("routeType"), ops=_UNION, vco_only=True),
    Field("route_protocol", Text, server("routeProtocol"), ops=_UNION, vco_only=True),
    Field("route_state", Text, server("routeState"), ops=_UNION, vco_only=True),
    Field(
        "preferred_exit_name",
        Text,
        server("preferredExitName"),
        ops=_UNION | frozenset[Op]({"contains", "starts_with"}),
        vco_only=True,
    ),
)

EVERY_IP_VERSION: Final[Widen] = Widen(
    "ip_version", F.ip_version.in_([IpVersion.IPV4, IpVersion.IPV6])
)
