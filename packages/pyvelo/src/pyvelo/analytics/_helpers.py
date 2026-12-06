from __future__ import annotations

from typing import TYPE_CHECKING, Any

from pydantic import MISSING

from pyvelo.analytics.frame import MetricFrame

if TYPE_CHECKING:
    from collections.abc import Sequence

    from pyvelo.core.base import VcoModel


def is_other_bucket(value: Any) -> bool:
    return isinstance(value, str) and value.lower() == "other"


def get_field(obj: VcoModel | dict[str, Any], field: str) -> Any:
    if isinstance(obj, dict):
        return obj.get(field)
    val = getattr(obj, field, None)
    if val is MISSING:
        return None
    return val


def items_to_frame(
    items: Sequence[VcoModel] | Sequence[dict[str, Any]],
    fields: list[str],
) -> MetricFrame:
    rows = [{field: get_field(item, field) for field in fields} for item in items]
    return MetricFrame(columns=fields, rows=rows)
