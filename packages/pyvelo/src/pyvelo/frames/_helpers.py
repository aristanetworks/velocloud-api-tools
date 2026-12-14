from __future__ import annotations

import math
from functools import lru_cache
from typing import TYPE_CHECKING, Any, Final, NamedTuple, Protocol

import polars as pl

from pyvelo.core import value_or
from pyvelo.frames.columns import Col
from pyvelo.frames.meta import ColumnMeta, Facets

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable, Mapping, Sequence
    from enum import StrEnum

    from pydantic import MISSING

    from pyvelo.core.base import VcoModel
    from pyvelo.frames.meta import Direction, Unit


VERB: Final = {"rx": "received", "tx": "sent"}


def split_direction(name: str) -> tuple[str, Direction | None]:
    if name.endswith("_rx"):
        return name[:-3], "rx"
    if name.endswith("_tx"):
        return name[:-3], "tx"
    return name, None


class CounterSpec(NamedTuple):
    """A counted quantity: its unit, its phrase, and its metric when not its name."""

    unit: Unit
    phrase: str
    metric: str | None = None
    totalled: bool = False


def counter_measure(
    name: str, counters: Mapping[str, CounterSpec], *, actor: str = "", place: str = ""
) -> Col:
    """Summed column *name*: ``total_x`` or ``x_rx``/``x_tx``; else ``KeyError``."""
    wire, direction = split_direction(name)
    total = wire.startswith("total_")
    if total != (direction is None):
        raise KeyError(name)
    counter = counters[wire.removeprefix("total_")]
    if total and not counter.totalled:
        raise KeyError(name)
    side = (
        "in both directions"
        if direction is None
        else " ".join(w for w in (actor, VERB[direction]) if w)
    )
    meta = ColumnMeta(
        name=name,
        role="measure",
        unit=counter.unit,
        stat="sum",
        agg="sum",
        metric=counter.metric or wire,
        facets=Facets(direction=direction),
        description=f"{counter.phrase[:1].upper()}{counter.phrase[1:]} {side}{place}.",
    )
    return Col(meta, pl.Int64)


@lru_cache(maxsize=128)
def camel_to_snake(name: str) -> str:
    result: list[str] = []
    for i, c in enumerate(name):
        if c.isupper():
            if (i > 0 and not name[i - 1].isupper()) or (
                i > 0
                and i + 1 < len(name)
                and name[i - 1].isupper()
                and not name[i + 1].isupper()
            ):
                result.append("_")
            result.append(c.lower())
        else:
            result.append(c)
    return "".join(result)


def number_cell(value: object) -> object:
    """*value* as a cell: unset and NaN to null, a float to a whole number."""
    value = value_or(value, None)
    if isinstance(value, float):
        return None if math.isnan(value) else int(value)
    return value


def float_cell(value: object) -> float | None:
    """*value* as a float cell: unset, None and NaN to null."""
    value = value_or(value, None)
    if value is None:
        return None
    if not isinstance(value, int | float):
        raise TypeError(f"not a number: {value!r}")
    number = float(value)
    return None if math.isnan(number) else number


def text_cell(value: object) -> str | None:
    """*value* as a text cell: unset and None to null."""
    value = value_or(value, None)
    return None if value is None else str(value)


def cell_converter(col: Col) -> Callable[[object], object]:
    """The cell conversion for *col*'s dtype."""
    if col.dtype == pl.Int64:
        return number_cell
    if col.dtype == pl.Float64:
        return float_cell
    if col.dtype == pl.Utf8:
        return text_cell
    raise TypeError(f"{col.name}: no cell conversion for {col.dtype}")


class _OtherEntry(Protocol):
    @property
    def count(self) -> int | None | MISSING: ...
    @property
    def metrics(self) -> Mapping[str, float | None] | MISSING: ...


def others_meta(other: _OtherEntry | None) -> dict[str, object] | None:
    """The VCO's others entry as ``FrameMeta.others``: its count and its metrics."""
    if other is None:
        return None
    count = number_cell(other.count)
    metrics = value_or(other.metrics, None) or {}
    found: dict[str, object] = {} if count is None else {"count": count}
    return found | {camel_to_snake(str(k)): v for k, v in metrics.items()}


def metric_columns(metrics: Iterable[StrEnum]) -> list[str]:
    """The snake-case column of each metric, in order, without duplicates."""
    return list(dict.fromkeys(camel_to_snake(m.value) for m in metrics))


def get_field(obj: VcoModel | dict[str, Any], field: str) -> object:
    if isinstance(obj, dict):
        return obj.get(field)
    return value_or(getattr(obj, field, None), None)


def field(model: object, name: str) -> object:
    """*model*'s *name* field; null when *model* or the field is unset or absent."""
    model = value_or(model, None)
    return None if model is None else value_or(getattr(model, name, None), None)


def cells(model: object, columns: Mapping[str, str]) -> dict[str, object]:
    """One cell per column of *columns*, read from the field it names on *model*."""
    return {column: field(model, name) for column, name in columns.items()}


def split_synthetic_other[T: VcoModel | dict[str, Any]](
    items: Sequence[T], measures: Sequence[str]
) -> tuple[Sequence[T], T | None]:
    """The items without the VCO's synthetic last "other" entry, and that entry."""
    if not items:
        return items, None
    last = items[-1]
    if get_field(last, "name") != "other":
        return items, None
    if any(get_field(last, m) is not None for m in measures):
        return items, None
    return items[:-1], last


def without_synthetic_other[T: VcoModel | dict[str, Any]](
    items: Sequence[T], measures: Sequence[str]
) -> Sequence[T]:
    """Drop the VCO's synthetic last "other" entry: no value in any of *measures*."""
    return split_synthetic_other(items, measures)[0]
