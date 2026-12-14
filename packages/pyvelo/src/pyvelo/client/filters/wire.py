"""The wire forms of VCO filters, one encoder per shape.

``TreeWire`` encodes the nested and/or filter of the link insights methods as the
VCO's tree models: a leaf is an ``ApiTreeFilter``, a group an ``ApiTreeAnd`` or
``ApiTreeOr``.
``All`` becomes ``and``, ``Any_`` becomes ``or``, a group of one child is its child, and
``between`` becomes ``>=`` and ``<=`` bounds, merged into a parent ``All``.
A null test is a leaf with no value. With ``like_wildcards``, a text match holding a
LIKE wildcard (percent, underscore or backslash) is not carried.
With ``and_root``, the tree always has an ``and`` root, a leaf or ``or`` wrapped in one.

``FlatWire`` encodes the flat condition list of the flow, firewall and route table
methods, which the VCO ANDs:

| rule | why |
| --- | --- |
| ``All`` flattens; ``between`` is ``>=`` and ``<=`` | the list has no groups |
| ``Any_`` only as one field's ``==``/``in``, merged | the VCO has no OR |
| one non-negated leaf per field and VCO operator | the VCO ORs repeats |
| no LIKE wildcard, bool or null test | they match other rows |
| ``list``: every value list under ``values`` | a scalar zero matches none |
| ``each``: one scalar leaf per value, numbers as text | as ``list``, no ``values`` |
| ``one_or_list``: one value, else the list | the visibility form |
| one value for a ``first_value_only`` field | the VCO reads the first value only |
| no empty text on an ``ignores_empty`` field | the VCO returns every row |
| ``one_rule_per_field``: one leaf per field | the VCO errs if the first matches none |

``SearchWire`` encodes the query parameters of the search API, which ANDs them:

| rule | why |
| --- | --- |
| ``All`` flattens; one condition per parameter | a repeated parameter is refused |
| ``Any_`` only as one list parameter's ``in``, merged | the API has no OR |
| ``in`` only on a ``lists`` parameter | it matches any element of a list |
| a value as JSON under one uppercase operator | a lowercase operator is refused |
| ``codes``: a label sent as its code | the API filters by codes |
| ``ranges``: a label's ``==`` sent as ``BETWEEN`` | a band is a range of scores |
| a null test holds an empty text | the operator needs a value |
"""

import json
from collections.abc import Callable, Iterator, Mapping
from dataclasses import KW_ONLY, dataclass, replace
from dataclasses import field as dataclass_field
from typing import Annotated, Final, Literal, Self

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
    EQUALITY_OPS,
    NEGATIONS,
    NULL_OPS,
    PATTERN_OPS,
    All,
    Any_,
    Condition,
    Filter,
    Op,
    Scalar,
    iter_conditions,
    scalars,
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

    def conditions(self, filter: Filter) -> list[Condition]:  # noqa: A002
        """The leaves of *filter*: the tree keeps every ``Any_`` as an ``or``."""
        return list(iter_conditions(filter))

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


EDGE_LIST_WIRE: Final = replace(EDGES_WIRE, and_root=True)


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
        "is_null": "isNull",
        "is_not_null": "isNotNull",
    },
    like_wildcards=True,
)


_ANY_OPS: Final[frozenset[Op]] = frozenset({"==", "in"})

type FlatValues = Literal["list", "each", "one_or_list"]
type FlatLeaf[L] = Callable[[str, str, Scalar | list[Scalar]], L]


def _disjuncts(node: Filter) -> Iterator[Filter]:
    if isinstance(node, Any_):
        for child in node.any:
            yield from _disjuncts(child)
    else:
        yield node


def _merged(node: Any_) -> Condition:
    leaves = list(_disjuncts(node))
    conditions = [leaf for leaf in leaves if isinstance(leaf, Condition)]
    field = conditions[0].field if conditions else None
    if len(conditions) != len(leaves) or any(
        c.field != field or c.op not in _ANY_OPS for c in conditions
    ):
        raise FilterError(
            "the VCO ANDs every condition of this read's filter, so an any group "
            "would be read as all: only one field's == and in tests can be "
            "combined with any"
        )
    values = list(dict.fromkeys(v for c in conditions for v in scalars(c)))
    if len(values) == 1:
        return Condition(field=conditions[0].field, op="==", value=values[0])
    return Condition(field=conditions[0].field, op="in", value=values)


def _conjuncts(node: Filter) -> Iterator[Condition]:
    match node:
        case All():
            for child in node.all:
                yield from _conjuncts(child)
        case Any_() if len(node.any) == 1:
            yield from _conjuncts(node.any[0])
        case Any_():
            yield _merged(node)
        case Condition(op="between"):
            low, high = scalars(node)
            yield Condition(field=node.field, op=">=", value=low)
            yield Condition(field=node.field, op="<=", value=high)
        case Condition():
            yield node


@dataclass(frozen=True)
class FlatWire[L, W]:
    """The flat condition list of a read, built from the read's leaf model."""

    ops: Mapping[Op, str]
    leaf: FlatLeaf[L]
    group: Callable[[list[L]], W]
    _: KW_ONLY
    values: FlatValues = "list"
    first_value_only: frozenset[str] = frozenset()
    ignores_empty: frozenset[str] = frozenset()
    one_rule_per_field: bool = False

    def _checked(self, filter: Filter) -> list[Condition]:  # noqa: A002
        conditions = list(_conjuncts(filter))
        repeated: set[tuple[str, str]] = set()
        fields: set[str] = set()
        for condition in conditions:
            refusal = self._refusal(condition)
            if refusal is not None:
                raise FilterError(refusal)
            if self.one_rule_per_field and condition.field in fields:
                raise FilterError(
                    f"field {condition.field!r} has a second test: the VCO answers an "
                    f"error, not an empty result, when the first of two tests on one "
                    f"field matches nothing. Test the field once"
                )
            fields.add(condition.field)
            if condition.op in NEGATIONS:
                continue
            key = (condition.field, self.ops[condition.op])
            if key in repeated:
                raise FilterError(
                    f"field {condition.field!r} has two {key[1]!r} tests: the VCO ORs "
                    f"the values of a field's repeated test, so both together would "
                    f"match rows either one matches. Combine them into one test"
                )
            repeated.add(key)
        return conditions

    def _refusal(self, condition: Condition) -> str | None:
        if condition.op not in self.ops:
            return (
                f"this read's VCO filter has no {condition.op!r}: the VCO ignores an "
                f"operator it does not take and returns every row. Allowed: "
                f"{', '.join(map(repr, self.ops))}"
            )
        values = scalars(condition)
        if _has_bool(values):
            return (
                f"field {condition.field!r} has a bool value: the VCO takes strings "
                f"and numbers, so a bool would be misread"
            )
        if _has_like_wildcard(condition):
            return _like_refusal(condition)
        if condition.field in self.first_value_only and len(values) > 1:
            return (
                f"field {condition.field!r} has {len(values)} values: the VCO reads "
                f"the first value only and drops the rest. Test one value at a time"
            )
        if "" in values and (
            self.values == "each" or condition.field in self.ignores_empty
        ):
            return (
                f"field {condition.field!r} tests an empty text: this read drops an "
                f"empty value and returns every row"
            )
        return None

    def conditions(self, filter: Filter) -> list[Condition]:  # noqa: A002
        """The leaves of *filter*, an ``Any_`` merged into one ``==`` or ``in``."""
        return list(_conjuncts(filter))

    def carries(self, filter: Filter) -> bool:  # noqa: A002
        """Whether every condition reaches the VCO as written, ANDed with the rest."""
        try:
            _ = self._checked(filter)
        except FilterError:
            return False
        return True

    def encode(self, server: Filter) -> W:
        """The leaves of *server*, refusing a part the flat list would misread."""
        leaves: list[L] = []
        for condition in self._checked(server):
            op = self.ops[condition.op]
            values = scalars(condition)
            match self.values:
                case "list":
                    leaves.append(self.leaf(condition.field, op, values))
                case "each":
                    leaves.extend(
                        self.leaf(condition.field, op, _as_text(value))
                        for value in values
                    )
                case "one_or_list":
                    one = values[0] if len(values) == 1 else values
                    leaves.append(self.leaf(condition.field, op, one))
        return self.group(leaves)


def _as_text(value: Scalar) -> Scalar:
    return str(value) if isinstance(value, int | float) else value


FLAT_OPS: Final[Mapping[Op, str]] = {
    "==": "is",
    "!=": "isNot",
    "in": "is",
    "not_in": "isNot",
    "contains": "contains",
    "not_contains": "notContains",
    "starts_with": "startsWith",
    "not_starts_with": "notStartsWith",
    ">=": "greaterOrEquals",
    "<=": "lesserOrEquals",
}
FLAT_ORDERED_OPS: Final[frozenset[Op]] = EQUALITY_OPS | frozenset[Op](
    {">=", "<=", "between"}
)
FLAT_TEXT_OPS: Final[frozenset[Op]] = EQUALITY_OPS | frozenset[Op](
    {"contains", "not_contains", "starts_with", "not_starts_with"}
)


type SearchCode = str | int


def _search_conjuncts(node: Filter) -> Iterator[Condition]:
    match node:
        case All():
            for child in node.all:
                yield from _search_conjuncts(child)
        case Any_() if len(node.any) == 1:
            yield from _search_conjuncts(node.any[0])
        case Any_():
            yield _merged_in(node)
        case Condition():
            yield node


def _merged_in(node: Any_) -> Condition:
    leaves = list(_disjuncts(node))
    conditions = [leaf for leaf in leaves if isinstance(leaf, Condition)]
    if len(conditions) != len(leaves) or any(
        c.field != conditions[0].field or c.op != "in" for c in conditions
    ):
        raise FilterError(
            "the search API ANDs its parameters, so an any group would be read as "
            "all: only one list field's in tests can be combined with any"
        )
    values = list(dict.fromkeys(v for c in conditions for v in scalars(c)))
    return Condition(field=conditions[0].field, op="in", value=values)


@dataclass(frozen=True)
class SearchWire:
    """The search API's query parameters: one per condition, JSON under one operator."""

    ops: Mapping[Op, str]
    _: KW_ONLY
    lists: frozenset[str] = frozenset()
    codes: Mapping[str, Mapping[str, SearchCode]] = dataclass_field(
        default_factory=dict
    )
    ranges: Mapping[str, Mapping[str, tuple[int, int]]] = dataclass_field(
        default_factory=dict
    )

    def __post_init__(self) -> None:
        """Refuse a lowercase operator name, which the API answers with an error."""
        lowercase = [name for name in self.ops.values() if name != name.upper()]
        if lowercase:
            raise FilterError(
                f"operators {', '.join(map(repr, lowercase))} are not uppercase: the "
                f"search API refuses the call. Name them in uppercase"
            )

    def _refusal(self, condition: Condition) -> str | None:
        name, op = condition.field, condition.op
        if op not in self.ops:
            return (
                f"the search API takes no {op!r} here: it would drop the condition "
                f"and return every row. Allowed: {', '.join(map(repr, self.ops))}"
            )
        if _has_bool(condition.value):
            return (
                f"field {name!r} has a bool value: the search API takes strings and "
                f"numbers, so a bool would be misread"
            )
        if (op == "in") != (name in self.lists):
            return (
                f"field {name!r} cannot take {op!r}: the search API matches in only "
                f"against a list field, and a list field only with in"
            )
        bands = self.ranges.get(name)
        if bands is not None and (op != "==" or condition.value not in bands):
            return (
                f"field {name!r} is sent as a range of scores: only == on "
                f"{', '.join(map(repr, bands))} has one"
            )
        return None

    def _checked(self, filter: Filter) -> list[Condition]:  # noqa: A002
        conditions = list(_search_conjuncts(filter))
        seen: set[str] = set()
        for condition in conditions:
            refusal = self._refusal(condition)
            if refusal is None and condition.field in seen:
                refusal = (
                    f"field {condition.field!r} has a second condition: the search "
                    f"API refuses a repeated parameter. Test the field once"
                )
            if refusal is not None:
                raise FilterError(refusal)
            seen.add(condition.field)
        return conditions

    def conditions(self, filter: Filter) -> list[Condition]:  # noqa: A002
        """The conditions of *filter*, an ``Any_`` of ``in`` tests merged into one."""
        return list(_search_conjuncts(filter))

    def carries(self, filter: Filter) -> bool:  # noqa: A002
        """Whether every condition reaches the API as written, ANDed with the rest."""
        try:
            _ = self._checked(filter)
        except FilterError:
            return False
        return True

    def encode(self, server: Filter) -> dict[str, str]:
        """One query parameter per condition, refusing one the API would misread."""
        return {
            condition.field: json.dumps(self._operand(condition), separators=(",", ":"))
            for condition in self._checked(server)
        }

    def _operand(self, condition: Condition) -> dict[str, object]:
        name = condition.field
        if condition.op in NULL_OPS:
            return {self.ops[condition.op]: ""}
        bands = self.ranges.get(name)
        if bands is not None:
            return {"BETWEEN": list(bands[str(condition.value)])}
        codes = self.codes.get(name, {})
        values = [codes.get(str(v), v) for v in scalars(condition)]
        value = values if condition.op == "in" else values[0]
        return {self.ops[condition.op]: value}
