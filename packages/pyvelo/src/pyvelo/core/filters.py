"""The common filter and sort form: data, builders and parsers.

A filter is a ``Condition``, an ``All`` group (every child matches) or an ``Any_`` group
(one child matches), nested to any depth. JSON: ``{"field": "edge_id", "op": "in",
"value": [42, 43]}``, ``{"all": [...]}``, ``{"any": [...]}``. Fields are the pyvelo
names of the frame columns, such as ``edge_id``.

Operators, with the value each takes:

| op | value |
| --- | --- |
| ``==`` ``!=`` ``>`` ``>=`` ``<`` ``<=`` | one scalar |
| ``in`` ``not_in`` | a non-empty list of scalars |
| ``contains`` ``not_contains`` | one scalar |
| ``starts_with`` ``not_starts_with`` | one scalar |
| ``ends_with`` ``not_ends_with`` | one scalar |
| ``is_null`` ``is_not_null`` | none |
| ``between`` | ``[low, high]``, both ends included |

A sort is a list of ``{"field": ..., "dir": "asc" | "desc"}``, most significant first.
``F.<field>`` and ``S.<field>`` build the same data in code.
"""

from collections.abc import Callable, Iterator
from dataclasses import dataclass
from typing import (
    Annotated,
    ClassVar,
    Final,
    Literal,
    Self,
    final,
    override,
)

from pydantic import (
    BaseModel,
    ConfigDict,
    Discriminator,
    Field,
    StrictBool,
    StrictFloat,
    StrictInt,
    StrictStr,
    Tag,
    TypeAdapter,
    model_validator,
)

from .base import aware_time
from .narrowing import is_number

type Op = Literal[
    "==",
    "!=",
    ">",
    ">=",
    "<",
    "<=",
    "in",
    "not_in",
    "contains",
    "not_contains",
    "starts_with",
    "not_starts_with",
    "ends_with",
    "not_ends_with",
    "is_null",
    "is_not_null",
    "between",
]

LIST_OPS: Final[frozenset[Op]] = frozenset({"in", "not_in"})
EQUALITY_OPS: Final[frozenset[Op]] = frozenset({"==", "!=", "in", "not_in"})
PATTERN_OPS: Final[frozenset[Op]] = frozenset(
    {
        "contains",
        "not_contains",
        "starts_with",
        "not_starts_with",
        "ends_with",
        "not_ends_with",
    }
)
NULL_OPS: Final[frozenset[Op]] = frozenset({"is_null", "is_not_null"})
NEGATIONS: Final[dict[Op, Op]] = {
    "!=": "==",
    "not_in": "in",
    "not_contains": "contains",
    "not_starts_with": "starts_with",
    "not_ends_with": "ends_with",
}
_BETWEEN_ITEMS: Final = 2

type Scalar = StrictStr | StrictInt | StrictFloat | StrictBool


def _reversed(low: Scalar, high: Scalar) -> bool:
    low_time, high_time = aware_time(low), aware_time(high)
    if low_time is not None and high_time is not None:
        return low_time > high_time
    if is_number(low) and is_number(high):
        return low > high
    return isinstance(low, str) and isinstance(high, str) and low > high


def _tag(node: object) -> str | None:
    if isinstance(node, Condition):
        return "condition"
    if isinstance(node, All):
        return "all"
    if isinstance(node, Any_):
        return "any"
    if not isinstance(node, dict):
        return None
    return next((key for key in ("all", "any") if key in node), "condition")


type Filter = Annotated[
    Annotated[Condition, Tag("condition")]
    | Annotated[All, Tag("all")]
    | Annotated[Any_, Tag("any")],
    Discriminator(_tag),
]


def _and(left: Filter, right: Filter) -> "All":
    """Join two filters into one ``All``, flattening groups of the same kind."""
    return All(all=[*_all_of(left), *_all_of(right)])


def _or(left: Filter, right: Filter) -> "Any_":
    """Join two filters into one ``Any_``, flattening groups of the same kind."""
    return Any_(any=[*_any_of(left), *_any_of(right)])


def _all_of(node: Filter) -> "list[Filter]":
    return node.all if isinstance(node, All) else [node]


def _any_of(node: Filter) -> "list[Filter]":
    return node.any if isinstance(node, Any_) else [node]


class Condition(BaseModel):
    """One test of one field."""

    model_config: ClassVar[ConfigDict] = ConfigDict(frozen=True, extra="forbid")

    field: Annotated[str, Field(min_length=1)]
    op: Op
    value: Scalar | list[Scalar] | None = None

    @model_validator(mode="after")
    def _check_value(self) -> Self:
        op, value = self.op, self.value
        if op in NULL_OPS:
            if value is not None:
                raise ValueError(
                    f"{op} takes no value, got {value!r}: a value there is a sign the "
                    f"wrong operator was chosen, so == or in may be what was meant"
                )
        elif op in LIST_OPS:
            if not isinstance(value, list) or not value:
                raise ValueError(
                    f"{op} takes a non-empty list of scalars, got {value!r}: an "
                    f"empty list matches nothing, and a bare scalar is not a list"
                )
        elif op == "between":
            if not isinstance(value, list) or len(value) != _BETWEEN_ITEMS:
                raise ValueError(
                    f"between takes [low, high], two scalars, got {value!r}"
                )
            low, high = value
            if _reversed(low, high):
                raise ValueError(
                    f"between takes the low end first, got {value!r}: a range with "
                    f"its high end first matches nothing. Use [{high!r}, {low!r}]"
                )
        elif value is None:
            raise ValueError(
                f"{op} takes one scalar, got none: use is_null or is_not_null to "
                f"test for a missing value"
            )
        elif isinstance(value, list):
            raise ValueError(
                f"{op} takes one scalar, got {value!r}: use in or not_in to test "
                f"against several values"
            )
        return self

    def __and__(self, other: Filter) -> "All":
        """Join with ``&`` into an ``All``."""
        return _and(self, other)

    def __or__(self, other: Filter) -> "Any_":
        """Join with ``|`` into an ``Any_``."""
        return _or(self, other)


class All(BaseModel):
    """A group that matches when every child matches."""

    model_config: ClassVar[ConfigDict] = ConfigDict(frozen=True, extra="forbid")

    all: Annotated[list[Filter], Field(min_length=1)]

    def __and__(self, other: Filter) -> "All":
        """Join with ``&`` into an ``All``."""
        return _and(self, other)

    def __or__(self, other: Filter) -> "Any_":
        """Join with ``|`` into an ``Any_``."""
        return _or(self, other)


class Any_(BaseModel):  # noqa: N801
    """A group that matches when one child matches; its JSON key is ``any``."""

    model_config: ClassVar[ConfigDict] = ConfigDict(frozen=True, extra="forbid")

    any: Annotated[list[Filter], Field(min_length=1)]

    def __and__(self, other: Filter) -> "All":
        """Join with ``&`` into an ``All``."""
        return _and(self, other)

    def __or__(self, other: Filter) -> "Any_":
        """Join with ``|`` into an ``Any_``."""
        return _or(self, other)


All.model_rebuild()
Any_.model_rebuild()

_FILTER: Final = TypeAdapter[Filter](Filter)


def parse_filter(data: object) -> Filter:
    """Read the data form, or a filter itself, into a filter."""
    return _FILTER.validate_python(data)


def scalars(condition: Condition) -> list[Scalar]:
    """The values of *condition* as a list; none for a null test."""
    value = condition.value
    return list(value) if isinstance(value, list) else [] if value is None else [value]


def iter_conditions(filter: Filter) -> Iterator[Condition]:  # noqa: A002
    """Yield every condition of a filter, depth first, in order."""
    match filter:
        case Condition():
            yield filter
        case All():
            for child in filter.all:
                yield from iter_conditions(child)
        case Any_():
            for child in filter.any:
                yield from iter_conditions(child)


@final
@dataclass(frozen=True, slots=True, eq=False)
class FieldRef:  # noqa: PLW1641
    """A field named in a filter; its operators build conditions."""

    name: str

    def _make(self, op: Op, value: Scalar | list[Scalar] | None = None) -> Condition:
        return Condition(field=self.name, op=op, value=value)

    @override
    def __eq__(self, other: object) -> Condition:  # pyright: ignore[reportIncompatibleMethodOverride]
        """Build an ``==`` condition."""
        return self._make("==", other)  # pyright: ignore[reportArgumentType]

    @override
    def __ne__(self, other: object) -> Condition:  # pyright: ignore[reportIncompatibleMethodOverride]
        """Build a ``!=`` condition."""
        return self._make("!=", other)  # pyright: ignore[reportArgumentType]

    def __gt__(self, other: Scalar) -> Condition:
        """Build a ``>`` condition."""
        return self._make(">", other)

    def __ge__(self, other: Scalar) -> Condition:
        """Build a ``>=`` condition."""
        return self._make(">=", other)

    def __lt__(self, other: Scalar) -> Condition:
        """Build a ``<`` condition."""
        return self._make("<", other)

    def __le__(self, other: Scalar) -> Condition:
        """Build a ``<=`` condition."""
        return self._make("<=", other)

    def in_(self, values: list[Scalar]) -> Condition:
        """Build an ``in`` condition."""
        return self._make("in", values)

    def not_in(self, values: list[Scalar]) -> Condition:
        """Build a ``not_in`` condition."""
        return self._make("not_in", values)

    def contains(self, value: Scalar) -> Condition:
        """Build a ``contains`` condition."""
        return self._make("contains", value)

    def not_contains(self, value: Scalar) -> Condition:
        """Build a ``not_contains`` condition."""
        return self._make("not_contains", value)

    def starts_with(self, value: Scalar) -> Condition:
        """Build a ``starts_with`` condition."""
        return self._make("starts_with", value)

    def not_starts_with(self, value: Scalar) -> Condition:
        """Build a ``not_starts_with`` condition."""
        return self._make("not_starts_with", value)

    def ends_with(self, value: Scalar) -> Condition:
        """Build an ``ends_with`` condition."""
        return self._make("ends_with", value)

    def not_ends_with(self, value: Scalar) -> Condition:
        """Build a ``not_ends_with`` condition."""
        return self._make("not_ends_with", value)

    def is_null(self) -> Condition:
        """Build an ``is_null`` condition."""
        return self._make("is_null")

    def is_not_null(self) -> Condition:
        """Build an ``is_not_null`` condition."""
        return self._make("is_not_null")

    def between(self, low: Scalar, high: Scalar) -> Condition:
        """Build a ``between`` condition, both ends included."""
        return self._make("between", [low, high])


class SortKey(BaseModel):
    """One field to order by."""

    model_config: ClassVar[ConfigDict] = ConfigDict(frozen=True, extra="forbid")

    field: Annotated[str, Field(min_length=1)]
    dir: Literal["asc", "desc"] = "asc"


type Sort = list[SortKey]

_SORT: Final = TypeAdapter[Sort](Sort)


def parse_sort(data: object) -> Sort:
    """Read the data form, or a list of sort keys, into a sort."""
    return _SORT.validate_python(data)


@final
@dataclass(frozen=True, slots=True)
class SortRef:
    """A field named in a sort."""

    name: str

    def asc(self) -> SortKey:
        """Sort this field ascending."""
        return SortKey(field=self.name, dir="asc")

    def desc(self) -> SortKey:
        """Sort this field descending."""
        return SortKey(field=self.name, dir="desc")


@final
class _Builder[T]:
    def __init__(self, make: Callable[[str], T]) -> None:
        self._make = make

    def __getattr__(self, name: str) -> T:
        if name.startswith("_"):
            raise AttributeError(
                f"{name} is not a field name: names start with a letter"
            )
        return self._make(name)


F: Final = _Builder(FieldRef)
"""``F.edge_id`` is a ``FieldRef``; its operators build conditions."""

S: Final = _Builder(SortRef)
"""``S.edge_id`` is a ``SortRef``; ``asc()`` and ``desc()`` build sort keys."""
