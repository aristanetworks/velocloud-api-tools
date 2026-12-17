"""NSD tunnel measure columns, and the tunnel series frame built from them."""

from __future__ import annotations

from datetime import datetime
from typing import TYPE_CHECKING, Final

import polars as pl

from pyvelo.client.enums.metrics import NsdTunnelStatsMetric
from pyvelo.client.schemas.metrics import NsdTunnelStatsResultItem
from pyvelo.core import value_or
from pyvelo.frames._edge import EDGE_IDENTITY, edge_cells
from pyvelo.frames._helpers import CounterSpec, counter_measure, metric_columns
from pyvelo.frames._metric_series import metric_series_frame, series_output
from pyvelo.frames.columns import TS, Col, Output
from pyvelo.frames.id_columns import (
    EDGE_ID,
    EDGE_IP,
    ENTERPRISE_ID,
    GATEWAY_IP,
    NSD_LOGICAL_ID,
    NSD_PUBLIC_IP,
)
from pyvelo.frames.meta import ENTITY_KEYS, ColumnMeta, Vantage

if TYPE_CHECKING:
    import uuid
    from collections.abc import Sequence

    from pyvelo.client.schemas.metrics import NsdEdgeTunnelStatsResultItem
    from pyvelo.core import ApiInterval
    from pyvelo.frames._names import Names
    from pyvelo.frames.frame import Frame
    from pyvelo.frames.meta import Source

_ENTITY: Final = "nsd_tunnel"
NSD_GATEWAY_IDENTITY: Final[tuple[Col, ...]] = (
    ENTERPRISE_ID,
    NSD_LOGICAL_ID,
    NSD_PUBLIC_IP,
    GATEWAY_IP,
)
NSD_EDGE_IDENTITY: Final[tuple[Col, ...]] = (
    *EDGE_IDENTITY,
    NSD_LOGICAL_ID,
    NSD_PUBLIC_IP,
    EDGE_IP,
)
_COUNTERS: Final = {
    unit: CounterSpec(unit, unit, totaled=True) for unit in ("bytes", "packets")
}
_FLOW_COUNT: Final = Col(
    ColumnMeta(
        name="flow_count",
        role="measure",
        unit="count",
        stat="sum",
        agg="sum",
        metric="flow_count",
        description="Flows through the tunnel.",
    ),
    pl.Int64,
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
    if name == _FLOW_COUNT.name:
        return _FLOW_COUNT
    return counter_measure(
        name, _COUNTERS, actor="the reporting end", place=" through the tunnel"
    )


def nsd_measures(metrics: Sequence[NsdTunnelStatsMetric]) -> list[Col]:
    """The measures for *metrics*."""
    return [nsd_measure(n) for n in metric_columns(metrics)]


def nsd_series(measures: Sequence[Col], *, edge: bool) -> Output:
    """The output of an NSD tunnel series from an edge or from the gateways."""
    identity = NSD_EDGE_IDENTITY if edge else NSD_GATEWAY_IDENTITY
    return series_output(_ENTITY, identity, measures)


def _sum(a: object, b: object) -> int | None:
    total: int | None = None
    for v in (a, b):
        if v is None:
            continue
        if not isinstance(v, int):
            raise TypeError(f"not a count: {v!r}")
        total = (total or 0) + v
    return total


def _summed(
    rows: Sequence[dict[str, object]], keys: Sequence[str], measures: Sequence[Col]
) -> list[dict[str, object]]:
    groups: dict[tuple[object, ...], dict[datetime, dict[str, object]]] = {}
    for row in rows:
        by_ts = groups.setdefault(tuple(row[k] for k in keys), {})
        ts = row[TS.name]
        if not isinstance(ts, datetime):
            raise TypeError(f"not a time: {ts!r}")
        kept = by_ts.setdefault(ts, row)
        if kept is not row:
            for m in measures:
                kept[m.name] = _sum(kept[m.name], row[m.name])
    return [by_ts[ts] for by_ts in groups.values() for ts in sorted(by_ts)]


def _tunnel_cells(
    item: NsdTunnelStatsResultItem | NsdEdgeTunnelStatsResultItem,
) -> dict[str, object]:
    if isinstance(item, NsdTunnelStatsResultItem):
        return {
            NSD_PUBLIC_IP.name: value_or(item.data_center_public_ip, None),
            GATEWAY_IP.name: value_or(item.gateway_ip, None),
        }
    return {
        NSD_PUBLIC_IP.name: value_or(item.nvs_public_ip, None),
        EDGE_IP.name: value_or(item.edge_ip, None),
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
    measures = nsd_measures(metrics)
    base: dict[str, object]
    if edge_id is None:
        base = {ENTERPRISE_ID.name: enterprise_id}
        grain = _GATEWAY_GRAIN
        vantage = Vantage(entity="gateway", column=GATEWAY_IP.name)
    else:
        base = edge_cells(enterprise_id, edge_id, names)
        grain = _EDGE_GRAIN
        vantage = Vantage(entity="edge", id=edge_id)
    base[NSD_LOGICAL_ID.name] = str(nsd_logical_id)
    entries = [(base | _tunnel_cells(i), value_or(i.series, [])) for i in items]
    return metric_series_frame(
        entries,
        nsd_series(measures, edge=edge_id is not None),
        measures,
        enterprise_id=enterprise_id,
        source=source,
        vantage=vantage,
        interval=interval,
        grain=grain,
        warnings=names.warnings,
        merge_rows=lambda rows: _summed(rows, grain, measures),
    )
