"""Edge interface measure columns, and the interface frames built from them."""

from __future__ import annotations

from typing import TYPE_CHECKING, Final

import polars as pl

from pyvelo.client.enums.metrics import NetworkInterfaceMetric
from pyvelo.core import value_or
from pyvelo.frames._helpers import metric_columns
from pyvelo.frames._inventory import attr, plain
from pyvelo.frames._metric_series import cell_converter, metric_series_rows
from pyvelo.frames._time import series_span, utc_now
from pyvelo.frames.columns import TS, Col, declared_frame
from pyvelo.frames.id_columns import (
    EDGE_ID,
    EDGE_LOGICAL_ID,
    EDGE_NAME,
    ENTERPRISE_ID,
    ENTITY_KEYS,
    INTERFACE_NAME,
)
from pyvelo.frames.meta import INTERVAL_AS_REQUESTED, ColumnMeta, Facets, Vantage

if TYPE_CHECKING:
    from collections.abc import Sequence

    from pyvelo.client.schemas.metrics import (
        EdgeNetworkInterfaceMetricsItem,
        EdgeNetworkInterfaceSeriesItem,
    )
    from pyvelo.frames._link import LinkContext
    from pyvelo.frames._names import Names
    from pyvelo.frames.frame import Frame
    from pyvelo.frames.meta import Direction, Unit

INTERFACE_TYPE: Final = attr(
    "interface_type", pl.Utf8, "The interface's type, such as ROUTED."
)
_IDENTITY: Final[tuple[Col, ...]] = (
    ENTERPRISE_ID,
    EDGE_ID,
    EDGE_NAME,
    EDGE_LOGICAL_ID,
    INTERFACE_NAME,
)
_UNITS: Final[dict[str, tuple[Unit, str]]] = {
    "bytes": ("bytes", "Bytes"),
    "packets": ("packets", "Packets"),
    "dropped": ("packets", "Dropped packets"),
    "errors": ("count", "Errors"),
}
_VERB: Final = {"rx": "received", "tx": "sent"}


def _split(name: str) -> tuple[str, Direction | None]:
    if name.endswith("_rx"):
        return name[:-3], "rx"
    if name.endswith("_tx"):
        return name[:-3], "tx"
    return name, None


def interface_measure(name: str) -> Col:
    """The declared measure for interface column *name*; ``KeyError`` when unknown."""
    metric, direction = _split(name)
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
                "The sum of the per-report average packet sizes, in bytes; "
                f"not a mean packet size. Packets {_VERB[direction]}."
            ),
        )
        return Col(meta, pl.Int64)
    total = metric.startswith("total_")
    unit, phrase = _UNITS[metric.removeprefix("total_")]
    if total == (direction is not None):
        raise KeyError(name)
    side = "in both directions" if direction is None else _VERB[direction]
    meta = ColumnMeta(
        name=name,
        role="measure",
        unit=unit,
        stat="sum",
        agg="sum",
        metric=metric,
        facets=Facets(direction=direction),
        description=f"{phrase} {side}.",
    )
    return Col(meta, pl.Int64)


def interface_measures(metrics: Sequence[NetworkInterfaceMetric] | None) -> list[Col]:
    """The measures for *metrics*; with none, every interface metric."""
    return [
        interface_measure(n)
        for n in metric_columns(metrics or list(NetworkInterfaceMetric))
    ]


def _identity(
    item: EdgeNetworkInterfaceMetricsItem | None,
    name: str | None,
    ctx: LinkContext,
    names: Names,
) -> dict[str, object]:
    edge = names.edge_by_id(ctx.edge_id)
    return {
        "enterprise_id": ctx.enterprise_id,
        "edge_id": ctx.edge_id,
        "edge_name": None if edge is None else edge.name,
        "edge_logical_id": None if edge is None else str(edge.logical_id),
        "interface_name": name,
        "interface_type": None if item is None else plain(item.interface_type),
    }


def interface_totals_frame(
    items: Sequence[EdgeNetworkInterfaceMetricsItem],
    metrics: Sequence[NetworkInterfaceMetric] | None,
    *,
    ctx: LinkContext,
    names: Names,
) -> Frame:
    """One row per interface."""
    measures = interface_measures(metrics)
    convert = {m.name: cell_converter(m) for m in measures}
    rows = [
        _identity(item, value_or(item.interface_name, None), ctx, names)
        | {n: f(getattr(item, n, None)) for n, f in convert.items()}
        for item in items
    ]
    return declared_frame(
        rows,
        [*_IDENTITY, INTERFACE_TYPE, *measures],
        kind="totals",
        entity="interface",
        grain=list(ENTITY_KEYS["interface"]),
        enterprise_id=ctx.enterprise_id,
        source=ctx.source,
        vantage=Vantage(entity="edge", id=ctx.edge_id),
        interval_start=ctx.interval.start,
        interval_end=value_or(ctx.interval.end, None) or utc_now(),
        warnings=[INTERVAL_AS_REQUESTED, *names.warnings],
    )


def interface_series_frame(
    items: Sequence[EdgeNetworkInterfaceSeriesItem],
    metrics: Sequence[NetworkInterfaceMetric] | None,
    *,
    ctx: LinkContext,
    names: Names,
) -> Frame:
    """One row per interface and sample time."""
    measures = interface_measures(metrics)
    entries = [
        (
            _identity(None, value_or(item.name, None), ctx, names),
            value_or(item.series, []),
        )
        for item in items
    ]
    rows, grids = metric_series_rows(entries, measures)
    span = series_span(
        grids, ctx.interval.start, value_or(ctx.interval.end, None) or utc_now()
    )
    span["warnings"] = [*span["warnings"], *names.warnings]
    return declared_frame(
        rows,
        [*_IDENTITY, TS, *measures],
        kind="series",
        entity="interface",
        grain=[*ENTITY_KEYS["interface"], "ts"],
        enterprise_id=ctx.enterprise_id,
        source=ctx.source,
        vantage=Vantage(entity="edge", id=ctx.edge_id),
        **span,
    )
