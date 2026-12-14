"""The common filter form as one Polars expression over a frame's columns."""

import math
import operator
from collections.abc import Callable, Sequence
from typing import Final
from zoneinfo import ZoneInfo

import polars as pl

from pyvelo.client.filters.spec import (
    Bool,
    Date,
    FilterError,
    Number,
    Text,
    ValueType,
    accepted_values,
    default_ops,
    listed,
)
from pyvelo.core.base import aware_time
from pyvelo.core.filters import (
    NEGATIONS,
    PATTERN_OPS,
    All,
    Any_,
    Condition,
    Filter,
    Op,
    Scalar,
    iter_conditions,
)

_NULL_TESTS: Final[tuple[Op, ...]] = ("is_null", "is_not_null")
_INTEGER_CELLS: Final = 2.0**64
_COMPARE: Final[dict[Op, Callable[[pl.Expr, pl.Expr], pl.Expr]]] = {
    "==": operator.eq,
    ">": operator.gt,
    ">=": operator.ge,
    "<": operator.lt,
    "<=": operator.le,
}


def check_columns(filter: Filter, schema: pl.Schema) -> None:  # noqa: A002
    """Refuse a condition on a field that is not a column of *schema*."""
    for condition in iter_conditions(filter):
        if condition.field not in schema:
            raise FilterError(
                f"field {condition.field!r} is not a column of the frame: the filter "
                f"would test nothing there. Columns: {listed(schema.names())}"
            )


def filter_expr(filter: Filter, schema: pl.Schema) -> pl.Expr:  # noqa: A002
    """*filter* as one expression on *schema*'s columns; a null cell fails its test."""
    match filter:
        case Condition():
            return _condition(filter, schema[filter.field]).fill_null(value=False)
        case All():
            return pl.all_horizontal(filter_expr(c, schema) for c in filter.all)
        case Any_():
            return pl.any_horizontal(filter_expr(c, schema) for c in filter.any)


def _value_type(name: str, dtype: pl.DataType) -> ValueType:
    if dtype == pl.String:
        return Text
    if dtype.is_numeric() and not dtype.is_decimal():
        return Number
    if dtype == pl.Boolean:
        return Bool
    if isinstance(dtype, pl.Datetime) and dtype.time_zone is not None:
        return Date
    raise FilterError(
        f"column {name!r} holds {dtype}, which the filter cannot compare as a read "
        f"does, so its rows could be wrong: only is_null and is_not_null test it"
    )


def _condition(condition: Condition, dtype: pl.DataType) -> pl.Expr:
    name, op, value = condition.field, condition.op, condition.value
    column = pl.col(name)
    if op == "is_null":
        return column.is_null()
    if op == "is_not_null":
        return column.is_not_null()
    if dtype == pl.Null:
        return pl.lit(value=False)
    type_ = _value_type(name, dtype)
    allowed = default_ops(type_)
    if op not in allowed:
        raise FilterError(
            f"field {name!r} does not take {op!r}: the column holds {dtype}, and a "
            f"read of that type refuses it, so the frame would keep other rows than "
            f"the read. Allowed: {listed(dict.fromkeys((*allowed, *_NULL_TESTS)))}"
        )
    values = value if isinstance(value, list) else [] if value is None else [value]
    expected, accepts = accepted_values(type_)
    for item in values:
        if not accepts(item):
            raise FilterError(
                f"column {name!r} holds {dtype} and takes {expected}, got {item!r}: "
                f"Polars would cast or compare it silently and keep the wrong rows"
            )
    positive = NEGATIONS.get(op, op)
    test = _positive(column, dtype, positive, values)
    return ~test if op in NEGATIONS else test


def _positive(
    column: pl.Expr, dtype: pl.DataType, op: Op, values: Sequence[Scalar]
) -> pl.Expr:
    if op in PATTERN_OPS:
        text = column.str.to_lowercase()
        pattern = pl.lit(values[0]).str.to_lowercase()
        if op == "contains":
            return text.str.contains(pattern, literal=True)
        if op == "starts_with":
            return text.str.starts_with(pattern)
        return text.str.ends_with(pattern)
    if op == "in":
        return pl.any_horizontal(_compare(column, dtype, "==", v) for v in values)
    if op == "between":
        low, high = values
        return _compare(column, dtype, ">=", low) & _compare(column, dtype, "<=", high)
    return _compare(column, dtype, op, values[0])


def _compare(column: pl.Expr, dtype: pl.DataType, op: Op, value: Scalar) -> pl.Expr:
    # NaN equals and orders against nothing, as in Python; Polars sorts it above
    # every number and equal to itself.
    if isinstance(value, float) and math.isnan(value):
        return pl.when(column.is_null()).then(None).otherwise(pl.lit(value=False))
    result = _COMPARE[op](_exact(column, dtype), _literal(dtype, value))
    return result & column.is_not_nan() if dtype.is_float() else result


def _exact(column: pl.Expr, dtype: pl.DataType) -> pl.Expr:
    if isinstance(dtype, pl.Datetime) and dtype.time_unit == "ms":
        return column.dt.cast_time_unit("us")
    return column


def _literal(dtype: pl.DataType, value: Scalar) -> pl.Expr:
    if isinstance(dtype, pl.Datetime) and dtype.time_zone is not None:
        time = aware_time(value)
        if time is not None:
            return pl.lit(time.astimezone(ZoneInfo(dtype.time_zone)))
    # Past 2**64 no integer cell rounds to the value, so Float64 compares exactly.
    if (
        dtype.is_integer()
        and isinstance(value, float)
        and value.is_integer()
        and abs(value) <= _INTEGER_CELLS
    ):
        return pl.lit(int(value))
    return pl.lit(value)
