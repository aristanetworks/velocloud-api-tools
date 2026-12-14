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
    NULL_OPS,
    PATTERN_OPS,
    All,
    Any_,
    Condition,
    Filter,
    Op,
    Scalar,
)

_FLOAT_INT_EXACT_LIMIT: Final = 2.0**64
_COMPARE: Final[dict[Op, Callable[[pl.Expr, pl.Expr], pl.Expr]]] = {
    "==": operator.eq,
    ">": operator.gt,
    ">=": operator.ge,
    "<": operator.lt,
    "<=": operator.le,
}


def filter_expr(filter_: Filter, schema: pl.Schema) -> pl.Expr:
    """*filter_* as one expression on *schema*'s columns; a null cell fails its test."""
    match filter_:
        case Condition():
            if filter_.field not in schema:
                raise FilterError(
                    f"field {filter_.field!r} is not a column of the frame: the "
                    f"filter would test nothing there. Columns: "
                    f"{listed(schema.names())}"
                )
            return _condition(filter_, schema[filter_.field]).fill_null(value=False)
        case All():
            return pl.all_horizontal(filter_expr(c, schema) for c in filter_.all)
        case Any_():
            return pl.any_horizontal(filter_expr(c, schema) for c in filter_.any)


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
        allowed_ops = dict.fromkeys((*allowed, *sorted(NULL_OPS)))
        raise FilterError(
            f"field {name!r} does not take {op!r}: the column holds {dtype}, and a "
            f"read of that type refuses it, so the frame would keep other rows than "
            f"the read. Allowed: {listed(allowed_ops)}"
        )
    assert value is not None  # noqa: S101  # only the null ops lack a value
    values = value if isinstance(value, list) else [value]
    expected, accepts = accepted_values(type_)
    for item in values:
        if not accepts(item):
            raise FilterError(
                f"column {name!r} holds {dtype} and takes {expected}, got {item!r}: "
                f"Polars would cast or compare it silently and keep the wrong rows"
            )
    positive = NEGATIONS.get(op, op)
    test = _positive(column, dtype, type_, positive, values)
    return ~test if op in NEGATIONS else test


def _positive(
    column: pl.Expr,
    dtype: pl.DataType,
    type_: ValueType,
    op: Op,
    values: Sequence[Scalar],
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
        return pl.any_horizontal(
            _compare(column, dtype, type_, "==", v) for v in values
        )
    if op == "between":
        low, high = values
        return _compare(column, dtype, type_, ">=", low) & _compare(
            column, dtype, type_, "<=", high
        )
    return _compare(column, dtype, type_, op, values[0])


def _compare(
    column: pl.Expr, dtype: pl.DataType, type_: ValueType, op: Op, value: Scalar
) -> pl.Expr:
    # NaN equals and orders against nothing, as in Python; Polars sorts it above
    # every number and equal to itself.
    if isinstance(value, float) and math.isnan(value):
        return pl.when(column.is_not_null()).then(pl.lit(value=False))
    result = _COMPARE[op](
        _at_literal_precision(column, dtype), _literal(type_, dtype, value)
    )
    return result & column.is_not_nan() if dtype.is_float() else result


def _at_literal_precision(column: pl.Expr, dtype: pl.DataType) -> pl.Expr:
    # Polars casts a literal to an ms column's unit, truncating it.
    if isinstance(dtype, pl.Datetime) and dtype.time_unit == "ms":
        return column.dt.cast_time_unit("us")
    return column


def _literal(type_: ValueType, dtype: pl.DataType, value: Scalar) -> pl.Expr:
    if type_ is Date:
        time = aware_time(value)
        assert time is not None and isinstance(dtype, pl.Datetime) and dtype.time_zone  # noqa: S101, PT018  # earlier checks
        return pl.lit(time.astimezone(ZoneInfo(dtype.time_zone)))
    # Past 2**64 no integer cell rounds to the value, so Float64 compares exactly.
    if (
        dtype.is_integer()
        and isinstance(value, float)
        and value.is_integer()
        and abs(value) <= _FLOAT_INT_EXACT_LIMIT
    ):
        return pl.lit(int(value))
    return pl.lit(value)
