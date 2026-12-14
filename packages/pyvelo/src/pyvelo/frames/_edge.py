"""Frames read from one edge: its read context, identity cells and frame builders."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Final

from pyvelo.frames._helpers import field
from pyvelo.frames._inventory import plain
from pyvelo.frames._metric_series import metric_series_frame
from pyvelo.frames.columns import Col, totals_frame
from pyvelo.frames.id_columns import (
    EDGE_ID,
    EDGE_LOGICAL_ID,
    EDGE_NAME,
    ENTERPRISE_ID,
    LINK_ID,
    LINK_INTERNAL_ID,
    LINK_LOGICAL_ID,
    LINK_NAME,
)
from pyvelo.frames.meta import Vantage

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

    from pyvelo.core import ApiInterval
    from pyvelo.core.identity import EdgeIdentity, LinkIdentity
    from pyvelo.frames._metric_series import MetricSeries
    from pyvelo.frames._names import Names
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


EDGE_IDENTITY: Final[tuple[Col, ...]] = (
    ENTERPRISE_ID,
    EDGE_ID,
    EDGE_NAME,
    EDGE_LOGICAL_ID,
)


def resolved_edge_cells(edge: EdgeIdentity | None) -> dict[str, object]:
    """*edge*'s name and logical ID cells; null when unresolved."""
    return {
        EDGE_NAME.name: field(edge, "name"),
        EDGE_LOGICAL_ID.name: plain(field(edge, "logical_id")),
    }


def edge_cells(
    enterprise_id: int | None, edge_id: int, names: Names
) -> dict[str, object]:
    """The ``EDGE_IDENTITY`` cells of edge *edge_id*, named from *names*."""
    return {
        ENTERPRISE_ID.name: enterprise_id,
        EDGE_ID.name: edge_id,
    } | resolved_edge_cells(names.edge_by_id(edge_id))


def link_cells(link: LinkIdentity | None) -> dict[str, object]:
    """*link*'s own identity cells; null when unresolved."""
    return {
        LINK_ID.name: field(link, "id"),
        LINK_NAME.name: field(link, "name"),
        LINK_LOGICAL_ID.name: field(link, "logical_id") or None,
        LINK_INTERNAL_ID.name: plain(field(link, "internal_id")),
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
