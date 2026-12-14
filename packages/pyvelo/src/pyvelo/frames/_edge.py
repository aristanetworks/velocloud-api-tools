"""Frames read from one edge: its read context, identity cells and frame builders."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from pyvelo.frames._metric_series import metric_series_frame
from pyvelo.frames.columns import totals_frame
from pyvelo.frames.meta import Vantage

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

    from pyvelo.core import ApiInterval
    from pyvelo.frames._metric_series import MetricSeries
    from pyvelo.frames._names import Names
    from pyvelo.frames.columns import Col
    from pyvelo.frames.frame import Frame
    from pyvelo.frames.meta import FrameEntity, Source


@dataclass(frozen=True)
class EdgeReadContext:
    """The request an edge frame answers."""

    enterprise_id: int | None
    edge_id: int
    interval: ApiInterval
    source: Source

    @property
    def vantage(self) -> Vantage:
        """The edge the frame is seen from."""
        return Vantage(entity="edge", id=self.edge_id)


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
    entity: FrameEntity,
    ctx: EdgeReadContext,
    names: Names,
    others: dict[str, object] | None = None,
) -> Frame:
    """A totals frame of *entity* rows seen from the edge over the asked interval."""
    return totals_frame(
        rows,
        columns,
        entity=entity,
        enterprise_id=ctx.enterprise_id,
        source=ctx.source,
        interval=ctx.interval,
        vantage=ctx.vantage,
        warnings=names.warnings,
        others=others,
    )


def edge_series_frame(  # noqa: PLR0913 (the parts of one frame)
    entries: Sequence[tuple[Mapping[str, object], Sequence[MetricSeries]]],
    identity: Sequence[Col],
    measures: Sequence[Col],
    *,
    entity: FrameEntity,
    ctx: EdgeReadContext,
    names: Names,
) -> Frame:
    """A series frame of *entity* rows per sample time, seen from the edge."""
    return metric_series_frame(
        entries,
        identity,
        measures,
        entity=entity,
        enterprise_id=ctx.enterprise_id,
        source=ctx.source,
        vantage=ctx.vantage,
        interval=ctx.interval,
        warnings=names.warnings,
    )
