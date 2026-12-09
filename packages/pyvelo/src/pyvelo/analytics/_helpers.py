from __future__ import annotations

from typing import TYPE_CHECKING, Any

from pydantic import MISSING

from pyvelo.analytics.frame import MetricFrame

if TYPE_CHECKING:
    from collections.abc import Sequence

    from pyvelo.core.base import VcoModel


def get_field(obj: VcoModel | dict[str, Any], field: str) -> Any:
    if isinstance(obj, dict):
        return obj.get(field)
    val = getattr(obj, field, None)
    if val is MISSING:
        return None
    return val


def without_synthetic_other[T: VcoModel | dict[str, Any]](
    items: Sequence[T], measures: Sequence[str]
) -> Sequence[T]:
    """Drop the VCO's synthetic last "other" entry: no value in any of *measures*."""
    if not items:
        return items
    last = items[-1]
    if get_field(last, "name") != "other":
        return items
    if any(get_field(last, m) is not None for m in measures):
        return items
    return items[:-1]


def items_to_frame(
    items: Sequence[VcoModel] | Sequence[dict[str, Any]],
    fields: list[str],
) -> MetricFrame:
    if not items:
        return MetricFrame(columns=fields, rows=[])

    kept = (
        without_synthetic_other(items, [f for f in fields if f != "name"])
        if "name" in fields
        else items
    )
    rows: list[dict[str, Any]] = []
    for item in kept:
        row: dict[str, Any] = {}
        for field in fields:
            val = get_field(item, field)
            row[field] = val
        rows.append(row)

    return MetricFrame(columns=fields, rows=rows)
