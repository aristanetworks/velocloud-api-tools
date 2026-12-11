"""The wire forms of VCO filters, one encoder per shape.

``TreeWire`` encodes the nested and/or filter of the link insights methods as the
VCO's tree models: a leaf is an ``ApiTreeFilter``, a group an ``ApiTreeAnd`` or
``ApiTreeOr``.
``All`` becomes ``and``, ``Any_`` becomes ``or``, a group of one child is its child, and
``between`` becomes ``>=`` and ``<=`` bounds, merged into a parent ``All``.
A null test is a leaf with no value. With ``like_wildcards``, a text match holding a
LIKE wildcard (percent, underscore or backslash) is not carried.
With ``and_root``, the tree always has an ``and`` root, a leaf or ``or`` wrapped in one.
"""

from collections.abc import Mapping
from dataclasses import KW_ONLY, dataclass
from typing import Annotated, Final, Self

from pyvelo.client.enums.edge import SortDirection
from pyvelo.client.filters.spec import FilterError, SortDir
from pyvelo.core import Alias, VcoModel
from pyvelo.core.base import (
    NULL_TREE_OPERATORS,
    TREE_MAX_DEPTH,
    ApiFilterTree,
    ApiTreeAnd,
    ApiTreeFilter,
    ApiTreeOr,
    TreeOperator,
)
from pyvelo.core.filters import (
    NULL_OPS,
    PATTERN_OPS,
    All,
    Any_,
    Condition,
    Filter,
    Op,
    Scalar,
    iter_conditions,
)

_LIKE_CHARS: Final = frozenset("%_\\")


class SortItem(VcoModel):
    """One ``sortBy`` key; a read's subclass declares the ``attribute`` it takes."""

    type_: Annotated[SortDirection, Alias("type")]

    @classmethod
    def of(cls, attribute: str, direction: SortDir) -> Self:
        """The key sorting by *attribute*, validated against the read's names."""
        return cls.model_validate({"attribute": attribute, "type": direction})


class CheckedSortItem(SortItem):
    """One ``sortBy`` key whose attribute comes from the read's ``FilterSpec``."""

    attribute: str


def _has_like_wildcard(condition: Condition) -> bool:
    return (
        condition.op in PATTERN_OPS
        and isinstance(condition.value, str)
        and not _LIKE_CHARS.isdisjoint(condition.value)
    )


def _like_refusal(condition: Condition) -> str:
    return (
        f"field {condition.field!r} matches text containing %, _ or \\: the VCO reads "
        f"those as LIKE patterns, so the condition would match other rows"
    )


def _has_bool(value: object) -> bool:
    if isinstance(value, list):
        return any(isinstance(item, bool) for item in value)
    return isinstance(value, bool)


def _no_value(field: str) -> str:
    return (
        f"field {field!r} has no value: a tree filter leaf always compares one, so "
        f"a null test would be misread. Test a value instead"
    )


def _is_between(node: Filter) -> bool:
    return isinstance(node, Condition) and node.op == "between"


def _group_depth(depths: list[int]) -> int:
    return depths[0] if len(depths) == 1 else 1 + max(depths)


def filter_depth(node: Filter) -> int:
    """The levels of the tree ``TreeWire`` encodes *node* as, without building it."""
    match node:
        case Condition():
            return 2 if node.op == "between" else 1
        case All():
            return _group_depth(
                [
                    depth
                    for child in node.all
                    for depth in (
                        [1, 1] if _is_between(child) else [filter_depth(child)]
                    )
                ]
            )
        case Any_():
            return _group_depth([filter_depth(child) for child in node.any])


def _is_and(node: Filter) -> bool:
    match node:
        case Condition():
            return node.op == "between"
        case All():
            parts = sum(2 if _is_between(child) else 1 for child in node.all)
            return parts > 1 or _is_and(node.all[0])
        case Any_():
            return len(node.any) == 1 and _is_and(node.any[0])


@dataclass(frozen=True)
class TreeWire:
    """The nested and/or filter, with the VCO's name for each operator it takes."""

    ops: Mapping[Op, TreeOperator]
    max_depth: int = TREE_MAX_DEPTH
    _: KW_ONLY
    like_wildcards: bool = False
    and_root: bool = False

    def __post_init__(self) -> None:
        """Refuse a depth limit above the VCO's and a null operator that misroutes."""
        if self.max_depth > TREE_MAX_DEPTH:
            raise FilterError(
                f"max_depth {self.max_depth} is above the VCO's limit of "
                f"{TREE_MAX_DEPTH}: a filter that deep would be encoded and then "
                f"refused by the VCO. Use at most {TREE_MAX_DEPTH}"
            )
        for op, operator in self.ops.items():
            if (op in NULL_OPS) != (operator in NULL_TREE_OPERATORS):
                raise FilterError(
                    f"{op!r} is mapped to {operator!r}: a null test needs "
                    f"{', '.join(sorted(NULL_TREE_OPERATORS))} and a value test must "
                    f"not use them, or the VCO would read the leaf as another test"
                )

    def _refusal(self, filter: Filter) -> str | None:  # noqa: A002
        for condition in iter_conditions(filter):
            names = (">=", "<=") if condition.op == "between" else (condition.op,)
            missing = [name for name in names if name not in self.ops]
            if missing:
                hint = " (between needs >= and <=)" if condition.op == "between" else ""
                return (
                    f"the VCO has no operator for {condition.op!r}: it would be "
                    f"dropped or misread. Allowed: {', '.join(map(repr, self.ops))}"
                    f"{hint}"
                )
            if condition.op in NULL_OPS:
                continue
            if condition.value is None:
                return _no_value(condition.field)
            if self.like_wildcards and _has_like_wildcard(condition):
                return _like_refusal(condition)
            if _has_bool(condition.value):
                return (
                    f"field {condition.field!r} has a bool value: the VCO takes "
                    f"strings and numbers, so a bool would be misread"
                )
        return None

    def encode(self, server: Filter) -> ApiFilterTree:
        """The filter as a tree, refusing an operator or depth the VCO cannot take."""
        refusal = self._refusal(server)
        if refusal is not None:
            raise FilterError(refusal)
        depth = self._depth(server)
        if depth > self.max_depth:
            raise FilterError(self._too_deep(depth))
        tree = self._node(server)
        if self.and_root and not isinstance(tree, ApiTreeAnd):
            return ApiTreeAnd(and_=[tree])
        return tree

    def carries(self, filter: Filter) -> bool:  # noqa: A002
        """Whether every operator has a wire name and the tree fits ``max_depth``."""
        return self._refusal(filter) is None and self._depth(filter) <= self.max_depth

    def _depth(self, node: Filter) -> int:
        wrapped = self.and_root and not _is_and(node)
        return filter_depth(node) + int(wrapped)

    def _too_deep(self, depth: int) -> str:
        return (
            f"the filter nests {depth} levels but the VCO takes at most "
            f"{self.max_depth}: it would refuse the call, so use fewer nested groups"
        )

    def _leaf(
        self, field: str, op: Op, value: Scalar | list[Scalar] | None
    ) -> ApiTreeFilter:
        if op in NULL_OPS:
            return ApiTreeFilter(field=field, operator=self.ops[op])
        if value is None:
            raise FilterError(_no_value(field))
        return ApiTreeFilter(field=field, operator=self.ops[op], value=value)

    def _parts(self, node: Filter) -> list[ApiFilterTree]:
        if isinstance(node, Condition) and node.op == "between":
            return [*self._bounds(node)]
        return [self._node(node)]

    def _bounds(self, node: Condition) -> list[ApiTreeFilter]:
        low, high = node.value  # pyright: ignore[reportGeneralTypeIssues]
        return [self._leaf(node.field, ">=", low), self._leaf(node.field, "<=", high)]

    def _node(self, node: Filter) -> ApiFilterTree:
        match node:
            case Condition():
                if node.op == "between":
                    return ApiTreeAnd(and_=[*self._bounds(node)])
                return self._leaf(node.field, node.op, node.value)
            case All():
                items = [p for c in node.all for p in self._parts(c)]
                return items[0] if len(items) == 1 else ApiTreeAnd(and_=items)
            case Any_():
                items = [self._node(child) for child in node.any]
                return items[0] if len(items) == 1 else ApiTreeOr(or_=items)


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


EDGES_WIRE: Final = TreeWire(
    {
        "==": "is",
        "!=": "isNot",
        "in": "in",
        "not_in": "notIn",
        "contains": "contains",
        "not_contains": "notContains",
        "starts_with": "startsWith",
        "not_starts_with": "notStartsWith",
        "ends_with": "endsWith",
        "not_ends_with": "notEndsWith",
        ">=": "greaterOrEquals",
        "<=": "lesserOrEquals",
        "is_null": "isNull",
        "is_not_null": "isNotNull",
    },
    like_wildcards=True,
)


EVENTS_WIRE: Final = TreeWire(
    {
        "==": "is",
        "!=": "isNot",
        "in": "in",
        "not_in": "notIn",
        "contains": "contains",
        "not_contains": "notContains",
        "starts_with": "startsWith",
        "not_starts_with": "notStartsWith",
        "ends_with": "endsWith",
        "not_ends_with": "notEndsWith",
        "is_null": "isNull",
        "is_not_null": "isNotNull",
    },
    like_wildcards=True,
    and_root=True,
)


ALERTS_WIRE: Final = TreeWire(
    {
        "==": "is",
        "!=": "isNot",
        "in": "in",
        "not_in": "notIn",
        "contains": "contains",
        "not_contains": "notContains",
        "starts_with": "startsWith",
        "not_starts_with": "notStartsWith",
        "ends_with": "endsWith",
        "not_ends_with": "notEndsWith",
        "is_null": "isNull",
        "is_not_null": "isNotNull",
    },
    like_wildcards=True,
)
