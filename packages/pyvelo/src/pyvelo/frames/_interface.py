"""Edge interface measure columns, and the interface frames built from them."""

from __future__ import annotations

from typing import TYPE_CHECKING, Final

import polars as pl

from pyvelo.client.enums.metrics import NetworkInterfaceMetric
from pyvelo.core import value_or
from pyvelo.frames._edge import (
    EDGE_IDENTITY,
    edge_cells,
    edge_series_frame,
    edge_totals_frame,
)
from pyvelo.frames._helpers import (
    VERB,
    CounterSpec,
    cell_converter,
    counter_measure,
    metric_columns,
    split_direction,
)
from pyvelo.frames._inventory import attr, plain
from pyvelo.frames._metric_series import series_output
from pyvelo.frames.columns import Col, Output
from pyvelo.frames.id_columns import INTERFACE_NAME
from pyvelo.frames.meta import ColumnMeta, Facets

if TYPE_CHECKING:
    from collections.abc import Sequence

    from pyvelo.client.schemas.metrics import (
        EdgeNetworkInterfaceMetricsItem,
        EdgeNetworkInterfaceSeriesItem,
    )
    from pyvelo.frames._edge import EdgeReadContext
    from pyvelo.frames._names import Names
    from pyvelo.frames._time import SentGrid
    from pyvelo.frames.frame import Frame

INTERFACE_TYPE: Final = attr(
    "interface_type", pl.Utf8, "The interface's type, such as ROUTED."
)
INTERFACE_IDENTITY: Final[tuple[Col, ...]] = (*EDGE_IDENTITY, INTERFACE_NAME)
_COUNTERS: Final = {
    "bytes": CounterSpec("bytes", "bytes", totaled=True),
    "packets": CounterSpec("packets", "packets", totaled=True),
    "dropped": CounterSpec("packets", "dropped packets", totaled=True),
    "errors": CounterSpec("count", "errors", totaled=True),
}


def interface_measure(name: str) -> Col:
    """The declared measure for interface column *name*; ``KeyError`` when unknown."""
    metric, direction = split_direction(name)
    if name == "state":
        meta = ColumnMeta(
            name=name,
            role="measure",
            stat="last",
            agg="none",
            metric="interface_state",
            description="Interface state, such as UP.",
        )
        return Col(meta, pl.Utf8)
    if metric == "avg_pkt_size" and direction is not None:
        meta = ColumnMeta(
            name=name,
            role="measure",
            unit="bytes",
            stat="sum",
            agg="none",
            metric=metric,
            facets=Facets(direction=direction),
            description=(
                "The sum of the per-report average sizes of packets "
                f"{VERB[direction]}, in bytes; not a mean packet size."
            ),
        )
        return Col(meta, pl.Int64)
    return counter_measure(name, _COUNTERS)


def interface_measures(metrics: Sequence[NetworkInterfaceMetric] | None) -> list[Col]:
    """The measures for *metrics*; with none, every interface metric."""
    return [
        interface_measure(n)
        for n in metric_columns(metrics or list(NetworkInterfaceMetric))
    ]


def interface_totals(measures: Sequence[Col]) -> Output:
    """The output of an edge's interface totals with *measures*."""
    return Output("interface", (*INTERFACE_IDENTITY, INTERFACE_TYPE, *measures))


def interface_series(measures: Sequence[Col]) -> Output:
    """The output of an edge's interface series with *measures*."""
    return series_output("interface", INTERFACE_IDENTITY, measures)


def _identity(
    name: str | None, ctx: EdgeReadContext, names: Names
) -> dict[str, object]:
    return edge_cells(ctx.enterprise_id, ctx.edge_id, names) | {
        INTERFACE_NAME.name: name
    }


def interface_totals_frame(
    items: Sequence[EdgeNetworkInterfaceMetricsItem],
    metrics: Sequence[NetworkInterfaceMetric] | None,
    *,
    ctx: EdgeReadContext,
    names: Names,
) -> Frame:
    """One row per interface."""
    measures = interface_measures(metrics)
    convert = {m.name: cell_converter(m) for m in measures}
    rows = [
        _identity(value_or(item.interface_name, None), ctx, names)
        | {INTERFACE_TYPE.name: plain(item.interface_type)}
        | {n: f(getattr(item, n, None)) for n, f in convert.items()}
        for item in items
    ]
    return edge_totals_frame(
        rows,
        interface_totals(measures),
        ctx=ctx,
        names=names,
    )


def interface_series_frame(
    items: Sequence[EdgeNetworkInterfaceSeriesItem],
    metrics: Sequence[NetworkInterfaceMetric] | None,
    *,
    ctx: EdgeReadContext,
    names: Names,
    grid: SentGrid,
) -> Frame:
    """One row per interface and sample time."""
    measures = interface_measures(metrics)
    entries = [
        (_identity(value_or(item.name, None), ctx, names), value_or(item.series, []))
        for item in items
    ]
    return edge_series_frame(
        entries, interface_series(measures), measures, ctx=ctx, names=names, grid=grid
    )
