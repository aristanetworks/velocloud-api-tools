"""Frames read from one edge: its read context, identity cells and frame builders."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from pyvelo.frames._metric_series import metric_series_rows
from pyvelo.frames._time import interval_end, series_span
from pyvelo.frames.columns import TS, declared_frame
from pyvelo.frames.id_columns import ENTITY_KEYS
from pyvelo.frames.meta import INTERVAL_AS_REQUESTED, Vantage

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

    from pyvelo.core import ApiInterval
    from pyvelo.frames._metric_series import MetricSeries
    from pyvelo.frames._names import Names
    from pyvelo.frames.columns import Col
    from pyvelo.frames.frame import Frame
    from pyvelo.frames.meta import Source


@dataclass(frozen=True)
class EdgeReadContext:
    """The request an edge frame answers."""

    enterprise_id: int | None
    edge_id: int
    interval: ApiInterval
    source: Source


def edge_cells(
    enterprise_id: int | None, edge_id: int, names: Names
) -> dict[str, object]:
    """An edge's identity cells, with its name and logical ID from *names*."""
    edge = names.edge_by_id(edge_id)
    return {
        "enterprise_id": enterprise_id,
        "edge_id": edge_id,
        "edge_name": None if edge is None else edge.name,
        "edge_logical_id": None if edge is None else str(edge.logical_id),
    }


def edge_totals_frame(  # noqa: PLR0913 (the parts of one frame)
    rows: Sequence[Mapping[str, object]],
    columns: Sequence[Col],
    *,
    entity: str,
    ctx: EdgeReadContext,
    names: Names,
    others: dict[str, object] | None = None,
) -> Frame:
    """A totals frame of *entity* rows seen from the edge over the asked interval."""
    return declared_frame(
        rows,
        columns,
        kind="totals",
        entity=entity,
        grain=list(ENTITY_KEYS[entity]),
        enterprise_id=ctx.enterprise_id,
        source=ctx.source,
        vantage=Vantage(entity="edge", id=ctx.edge_id),
        interval_start=ctx.interval.start,
        interval_end=interval_end(ctx.interval),
        warnings=[INTERVAL_AS_REQUESTED, *names.warnings],
        others=others,
    )


def edge_series_frame(  # noqa: PLR0913 (the parts of one frame)
    entries: Sequence[tuple[Mapping[str, object], Sequence[MetricSeries]]],
    identity: Sequence[Col],
    measures: Sequence[Col],
    *,
    entity: str,
    ctx: EdgeReadContext,
    names: Names,
) -> Frame:
    """A series frame of *entity* rows per sample time, seen from the edge."""
    rows, grids = metric_series_rows(entries, measures)
    span = series_span(grids, ctx.interval.start, interval_end(ctx.interval))
    span["warnings"] = [*span["warnings"], *names.warnings]
    return declared_frame(
        rows,
        [*identity, TS, *measures],
        kind="series",
        entity=entity,
        grain=[*ENTITY_KEYS[entity], "ts"],
        enterprise_id=ctx.enterprise_id,
        source=ctx.source,
        vantage=Vantage(entity="edge", id=ctx.edge_id),
        **span,
    )
