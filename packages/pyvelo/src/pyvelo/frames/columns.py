"""Frames built from a declared column list, so types do not depend on the rows."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, Final

import polars as pl

from pyvelo.frames._time import interval_end
from pyvelo.frames.display_names import with_display
from pyvelo.frames.frame import Frame
from pyvelo.frames.meta import ENTITY_KEYS, INTERVAL_AS_REQUESTED, ColumnMeta, FrameMeta

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

    from pyvelo.core import ApiInterval
    from pyvelo.core.entities import FrameEntity
    from pyvelo.frames.meta import Source, Vantage


@dataclass(frozen=True, slots=True)
class Col:
    """One declared column: its metadata and its Polars type."""

    meta: ColumnMeta
    dtype: pl.DataType | type[pl.DataType]

    @property
    def name(self) -> str:
        """The column name."""
        return self.meta.name


@dataclass(frozen=True, slots=True)
class Output:
    """What a frame's rows describe and every column the frame can carry."""

    entity: FrameEntity
    columns: tuple[Col, ...]


UTC_TIMESTAMP: Final = pl.Datetime("us", "UTC")
TS: Final = Col(
    ColumnMeta(
        name="ts", role="time", agg="none", description="The start of the sample."
    ),
    UTC_TIMESTAMP,
)


def _utc(name: str, value: object) -> object:
    if not isinstance(value, datetime):
        return value
    if value.tzinfo is None:
        raise ValueError(f"{name}: naive datetime; give a timezone")
    return value.astimezone(UTC)


def declared_frame(
    rows: Sequence[Mapping[str, object]], columns: Sequence[Col], **meta: Any
) -> Frame:
    """A frame of *rows* typed by *columns*, with ``FrameMeta(columns=..., **meta)``."""
    unknown = sorted(meta.keys() - FrameMeta.model_fields.keys())
    if unknown:
        raise TypeError(f"FrameMeta has no fields {unknown}")
    stray = sorted(set().union(*rows) - {c.name for c in columns})
    if stray:
        raise ValueError(f"row keys {stray} are not declared columns")
    data = {c.name: [_utc(c.name, row.get(c.name)) for row in rows] for c in columns}
    schema = {c.name: c.dtype for c in columns}
    df = pl.DataFrame(data, schema=schema, strict=True)
    return Frame.from_polars(
        df, FrameMeta(columns=[with_display(c.meta) for c in columns], **meta)
    )


def totals_frame(  # noqa: PLR0913 (the parts of one frame)
    rows: Sequence[Mapping[str, object]],
    output: Output,
    *,
    enterprise_id: int | None,
    source: Source,
    interval: ApiInterval,
    vantage: Vantage | None = None,
    grain: Sequence[str] | None = None,
    warnings: Sequence[str] = (),
    others: dict[str, object] | None = None,
) -> Frame:
    """A totals frame of *output* over the asked interval, keyed by *grain*."""
    return declared_frame(
        rows,
        output.columns,
        kind="totals",
        entity=output.entity,
        grain=list(ENTITY_KEYS[output.entity] if grain is None else grain),
        enterprise_id=enterprise_id,
        source=source,
        vantage=vantage,
        interval_start=interval.start,
        interval_end=interval_end(interval),
        warnings=[INTERVAL_AS_REQUESTED, *warnings],
        others=others,
    )
