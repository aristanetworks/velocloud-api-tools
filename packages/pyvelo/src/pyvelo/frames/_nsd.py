"""NSD tunnel measure columns, and the tunnel series frame built from them."""

from __future__ import annotations

from typing import TYPE_CHECKING, Final, cast

import polars as pl

from pyvelo.client.enums.metrics import NsdTunnelStatsMetric
from pyvelo.client.schemas.metrics import NsdTunnelStatsResultItem
from pyvelo.core import value_or
from pyvelo.frames._edge import edge_cells
from pyvelo.frames._helpers import VERB, metric_columns, split_direction
from pyvelo.frames._metric_series import metric_series_rows
from pyvelo.frames._time import interval_end, series_span
from pyvelo.frames.columns import TS, Col, declared_frame
from pyvelo.frames.id_columns import (
    EDGE_ID,
    EDGE_IP,
    EDGE_LOGICAL_ID,
    EDGE_NAME,
    ENTERPRISE_ID,
    ENTITY_KEYS,
    GATEWAY_IP,
    NSD_LOGICAL_ID,
    NSD_PUBLIC_IP,
)
from pyvelo.frames.meta import ColumnMeta, Facets, Vantage

if TYPE_CHECKING:
    import uuid
    from collections.abc import Sequence
    from datetime import datetime

    from pyvelo.client.schemas.metrics import NsdEdgeTunnelStatsResultItem
    from pyvelo.core import ApiInterval
    from pyvelo.frames._names import Names
    from pyvelo.frames.frame import Frame
    from pyvelo.frames.meta import Source, Unit

_ENTITY: Final = "nsd_tunnel"
_GATEWAY_IDENTITY: Final[tuple[Col, ...]] = (
    ENTERPRISE_ID,
    NSD_LOGICAL_ID,
    NSD_PUBLIC_IP,
    GATEWAY_IP,
)
_EDGE_IDENTITY: Final[tuple[Col, ...]] = (
    ENTERPRISE_ID,
    EDGE_ID,
    EDGE_NAME,
    EDGE_LOGICAL_ID,
    NSD_LOGICAL_ID,
    NSD_PUBLIC_IP,
    EDGE_IP,
)
_GATEWAY_GRAIN: Final = (*ENTITY_KEYS[_ENTITY], GATEWAY_IP.name)
_EDGE_GRAIN: Final = (
    ENTERPRISE_ID.name,
    NSD_LOGICAL_ID.name,
    EDGE_ID.name,
    NSD_PUBLIC_IP.name,
    EDGE_IP.name,
)


def nsd_metrics(
    metrics: Sequence[NsdTunnelStatsMetric] | None, *, edge: bool
) -> list[NsdTunnelStatsMetric]:
    """The metrics to send; with none, every one the read reports."""
    flows = NsdTunnelStatsMetric.FLOW_COUNT
    if not metrics:
        return [m for m in NsdTunnelStatsMetric if not (edge and m == flows)]
    if edge and flows in metrics:
        msg = f"metrics: {flows.name} is not reported per edge; drop it or edge_id"
        raise ValueError(msg)
    return list(metrics)


def nsd_measure(name: str) -> Col:
    """The declared measure for NSD tunnel column *name*; ``KeyError`` when unknown."""
    wire, direction = split_direction(name)
    if wire == "flow_count" and direction is None:
        unit: Unit = "count"
        description = "Flows through the tunnel."
    elif wire.removeprefix("total_") in {"bytes", "packets"}:
        unit = "bytes" if wire.endswith("bytes") else "packets"
        if (direction is None) != wire.startswith("total_"):
            raise KeyError(name)
        description = (
            f"{unit.capitalize()} in both directions through the tunnel."
            if direction is None
            else f"{unit.capitalize()} the reporting end {VERB[direction]}"
            " through the tunnel."
        )
    else:
        raise KeyError(name)
    meta = ColumnMeta(
        name=name,
        role="measure",
        unit=unit,
        stat="sum",
        agg="sum",
        metric=wire,
        facets=Facets(direction=direction),
        description=description,
    )
    return Col(meta, pl.Int64)


def _sum(a: object, b: object) -> object:
    if a is None:
        return b
    if b is None:
        return a
    return cast("int", a) + cast("int", b)


def _summed(
    rows: Sequence[dict[str, object]], keys: Sequence[str], measures: Sequence[Col]
) -> list[dict[str, object]]:
    groups: dict[tuple[object, ...], dict[datetime, dict[str, object]]] = {}
    for row in rows:
        by_ts = groups.setdefault(tuple(row[k] for k in keys), {})
        kept = by_ts.setdefault(cast("datetime", row["ts"]), row)
        if kept is not row:
            for m in measures:
                kept[m.name] = _sum(kept[m.name], row[m.name])
    return [by_ts[ts] for by_ts in groups.values() for ts in sorted(by_ts)]


def _tunnel_cells(
    item: NsdTunnelStatsResultItem | NsdEdgeTunnelStatsResultItem,
) -> dict[str, object]:
    if isinstance(item, NsdTunnelStatsResultItem):
        return {
            "nsd_public_ip": value_or(item.data_center_public_ip, None),
            "gateway_ip": value_or(item.gateway_ip, None),
        }
    return {
        "nsd_public_ip": value_or(item.nvs_public_ip, None),
        "edge_ip": value_or(item.edge_ip, None),
    }


def nsd_series_frame(  # noqa: PLR0913 (the parts of one frame)
    items: Sequence[NsdTunnelStatsResultItem | NsdEdgeTunnelStatsResultItem],
    metrics: Sequence[NsdTunnelStatsMetric],
    *,
    nsd_logical_id: uuid.UUID,
    edge_id: int | None,
    enterprise_id: int | None,
    interval: ApiInterval,
    source: Source,
    names: Names,
) -> Frame:
    """One row per tunnel and sample time, seen from the gateway or the edge."""
    measures = [nsd_measure(n) for n in metric_columns(metrics)]
    base: dict[str, object]
    if edge_id is None:
        base = {"enterprise_id": enterprise_id}
        identity, grain = _GATEWAY_IDENTITY, _GATEWAY_GRAIN
        vantage = Vantage(entity="gateway", column=GATEWAY_IP.name)
    else:
        base = edge_cells(enterprise_id, edge_id, names)
        identity, grain = _EDGE_IDENTITY, _EDGE_GRAIN
        vantage = Vantage(entity="edge", id=edge_id)
    base["nsd_logical_id"] = str(nsd_logical_id)
    entries = [(base | _tunnel_cells(i), value_or(i.series, [])) for i in items]
    rows, grids = metric_series_rows(entries, measures)
    span = series_span(
        [g for g in grids if g.count], interval.start, interval_end(interval)
    )
    span["warnings"] = [*span["warnings"], *names.warnings]
    return declared_frame(
        _summed(rows, grain, measures),
        [*identity, TS, *measures],
        kind="series",
        entity=_ENTITY,
        grain=[*grain, TS.name],
        enterprise_id=enterprise_id,
        source=source,
        vantage=vantage,
        **span,
    )
