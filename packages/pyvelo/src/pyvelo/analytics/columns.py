"""Frames built from a declared column list, so types do not depend on the rows."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

import polars as pl

from pyvelo.analytics.frame import MetricFrame
from pyvelo.analytics.meta import ColumnMeta, FrameMeta

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence


@dataclass(frozen=True, slots=True)
class Col:
    """One declared column: its metadata and its Polars type."""

    meta: ColumnMeta
    dtype: pl.DataType | type[pl.DataType]

    @property
    def name(self) -> str:
        """The column name."""
        return self.meta.name


def _utc(value: object) -> object:
    if isinstance(value, datetime) and value.tzinfo is not None:
        return value.astimezone(UTC)
    return value


def declared_frame(
    rows: Sequence[Mapping[str, object]], columns: Sequence[Col], **meta: Any
) -> MetricFrame:
    """A frame of *rows* typed by *columns*, with ``FrameMeta(columns=..., **meta)``."""
    data = {c.name: [_utc(row.get(c.name)) for row in rows] for c in columns}
    schema = {c.name: c.dtype for c in columns}
    df = pl.DataFrame(data, schema=schema, strict=True)
    return MetricFrame.from_polars(
        df, FrameMeta(columns=[c.meta for c in columns], **meta)
    )
