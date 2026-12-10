"""The wire forms of VCO filters, one encoder per shape.

``TreeWire`` encodes the nested and/or filter of the link insights methods: a leaf is
``{"field", "operator", "value"}``, a group is ``{"and": [...]}`` or ``{"or": [...]}``.
``All`` becomes ``and``, ``Any_`` becomes ``or``, a group of one child is its child, and
``between`` becomes ``>=`` and ``<=`` bounds, merged into a parent ``All``.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Final

from pyvelo.client.filters.spec import FilterError, Json
from pyvelo.core.base import TREE_MAX_DEPTH
from pyvelo.core.filters import All, Any_, Condition, Filter, Op, iter_conditions


def _depth(node: Json) -> int:
    children = node.get("and") or node.get("or")
    if children is None:
        return 1
    return 1 + max(_depth(child) for child in children)


def _has_bool(value: object) -> bool:
    if isinstance(value, list):
        return any(isinstance(item, bool) for item in value)
    return isinstance(value, bool)


@dataclass(frozen=True)
class TreeWire:
    """The nested and/or filter, with the VCO's name for each operator it takes."""

    ops: Mapping[Op, str]
    max_depth: int = TREE_MAX_DEPTH

    def __post_init__(self) -> None:
        """Refuse a depth limit above the VCO's."""
        if self.max_depth > TREE_MAX_DEPTH:
            raise FilterError(
                f"max_depth {self.max_depth} is above the VCO's limit of "
                f"{TREE_MAX_DEPTH}: a filter that deep would be encoded and then "
                f"refused by the VCO. Use at most {TREE_MAX_DEPTH}"
            )

    def _refusal(self, filter: Filter) -> str | None:  # noqa: A002
        for condition in iter_conditions(filter):
            if _has_bool(condition.value):
                return (
                    f"field {condition.field!r} has a bool value: the VCO takes "
                    f"strings and numbers, so a bool would be misread"
                )
            names = (">=", "<=") if condition.op == "between" else (condition.op,)
            missing = [name for name in names if name not in self.ops]
            if missing:
                hint = " (between needs >= and <=)" if condition.op == "between" else ""
                return (
                    f"the VCO has no operator for {condition.op!r}: it would be "
                    f"dropped or misread. Allowed: {', '.join(map(repr, self.ops))}"
                    f"{hint}"
                )
        return None

    def encode(self, server: Filter) -> Json:
        """The filter as a tree, refusing an operator or depth the VCO cannot take."""
        refusal = self._refusal(server)
        if refusal is not None:
            raise FilterError(refusal)
        tree = self._node(server)
        if _depth(tree) > self.max_depth:
            raise FilterError(self._too_deep(_depth(tree)))
        return tree

    def carries(self, filter: Filter) -> bool:  # noqa: A002
        """Whether every operator has a wire name and the tree fits ``max_depth``."""
        return (
            self._refusal(filter) is None
            and _depth(self._node(filter)) <= self.max_depth
        )

    def _too_deep(self, depth: int) -> str:
        return (
            f"the filter nests {depth} levels but the VCO takes at most "
            f"{self.max_depth}: it would refuse the call, so use fewer nested groups"
        )

    def _leaf(self, field: str, op: Op, value: object) -> Json:
        return {"field": field, "operator": self.ops[op], "value": value}

    def _parts(self, node: Filter) -> list[Json]:
        if isinstance(node, Condition) and node.op == "between":
            return self._bounds(node)
        return [self._node(node)]

    def _bounds(self, node: Condition) -> list[Json]:
        low, high = node.value  # pyright: ignore[reportGeneralTypeIssues]
        return [self._leaf(node.field, ">=", low), self._leaf(node.field, "<=", high)]

    def _node(self, node: Filter) -> Json:
        match node:
            case Condition():
                if node.op == "between":
                    return {"and": self._bounds(node)}
                return self._leaf(node.field, node.op, node.value)
            case All():
                return _group("and", [p for c in node.all for p in self._parts(c)])
            case Any_():
                return _group("or", [self._node(child) for child in node.any])


def _group(key: str, items: list[Json]) -> Json:
    return items[0] if len(items) == 1 else {key: items}


LINK_INSIGHTS_WIRE: Final = TreeWire(
    {
        "==": "is",
        "!=": "isNot",
        "in": "in",
        "not_in": "notIn",
        "contains": "contains",
        "not_contains": "notContains",
        ">": "greaterThan",
        ">=": "greaterOrEquals",
        "<": "lesserThan",
        "<=": "lesserOrEquals",
    }
)
