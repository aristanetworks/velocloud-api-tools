"""Link measure columns, and the link frames built from them."""

from __future__ import annotations

from typing import TYPE_CHECKING, Final, NamedTuple

import polars as pl

from pyvelo.client.enums.metrics import AggregateEdgeLinkMetric, LinkMetric
from pyvelo.client.exceptions import VcoOperationError
from pyvelo.client.groups.monitoring import MonitoringGroup
from pyvelo.client.schemas.metrics import (
    AggregateEdgeLinkMetricsLink,
    EdgeLinkMetricsLink,
)
from pyvelo.core import value_or
from pyvelo.core.identity import link_name
from pyvelo.frames._buckets import INTERVAL_CUT, INTERVAL_WIDENED
from pyvelo.frames._edge import (
    edge_cells,
    edge_series_frame,
    edge_totals_frame,
    link_cells,
)
from pyvelo.frames._helpers import (
    VERB,
    CounterSpec,
    cell_converter,
    counter_measure,
    metric_columns,
    others_meta,
    split_direction,
    split_synthetic_other,
)
from pyvelo.frames._inventory import attr, plain
from pyvelo.frames._link_insights import LINK_IDENTITY_COLUMNS, LINK_IP_ADDRESS
from pyvelo.frames._link_insights_series import BUCKET_END, BUCKET_START, bucket_series
from pyvelo.frames._metric_series import series_output
from pyvelo.frames.columns import (
    UTC_TIMESTAMP,
    Col,
    Output,
    declared_frame,
    totals_frame,
)
from pyvelo.frames.id_columns import (
    EDGE_ID,
    EDGE_LOGICAL_ID,
    EDGE_NAME,
    ENTERPRISE_ID,
    ENTERPRISE_NAME,
    INTERFACE,
    ISP,
    LINK_ID,
    LINK_INTERNAL_ID,
    LINK_LOGICAL_ID,
    LINK_NAME,
)
from pyvelo.frames.meta import ENTITY_KEYS, ColumnMeta, Facets, Vantage

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

    from pyvelo.client.schemas.metrics import (
        AggregateEdgeLinkMetricsItem,
        EdgeLinkMetricsItem,
        EdgeLinkSeriesItem,
    )
    from pyvelo.core import ApiInterval
    from pyvelo.frames._buckets import Bucket, BucketGrid
    from pyvelo.frames._edge import EdgeReadContext
    from pyvelo.frames._names import Names
    from pyvelo.frames._time import SentGrid
    from pyvelo.frames.frame import Frame
    from pyvelo.frames.meta import Source, Stat, Unit

_TRAFFIC: Final = {
    "": "",
    "p1_": "high-priority",
    "p2_": "medium-priority",
    "p3_": "low-priority",
    "control_": "control traffic",
}
_ENCRYPTION: Final = {"": "", "encrypted_": "encrypted", "unencrypted_": "unencrypted"}
_COUNTERS: Final = {
    f"{traffic}{encryption}{unit}": CounterSpec(
        unit,
        " ".join(w for w in (_ENCRYPTION[encryption], _TRAFFIC[traffic], unit) if w),
        totaled=not (traffic or encryption),
    )
    for traffic in _TRAFFIC
    for encryption in _ENCRYPTION
    if not (traffic and encryption == "unencrypted_")
    for unit in ("bytes", "packets")
}


class _MeasureSpec(NamedTuple):
    unit: Unit | None
    stat: Stat
    dtype: type[pl.DataType]
    description: str
    directed: bool = True
    metric: str | None = None


_NON_COUNTERS: Final = {
    "best_jitter_ms": _MeasureSpec("ms", "mean", pl.Float64, "Mean best-path jitter"),
    "best_latency_ms": _MeasureSpec(
        "ms", "mean", pl.Float64, "Mean of nonzero best-path latency"
    ),
    "best_loss_pct": _MeasureSpec("pct", "mean", pl.Float64, "Mean best-path loss"),
    "bps_of_best_path": _MeasureSpec(
        "bps", "mean", pl.Float64, "Mean of nonzero best-path rates"
    ),
    "score": _MeasureSpec(
        "score",
        "mean",
        pl.Float64,
        "Deprecated MOS-style score, mean of nonzero",
        metric="mos_score",
    ),
    "signal_strength": _MeasureSpec(
        None,
        "mean",
        pl.Float64,
        "Mean of nonzero modem readings, with no common unit across modems",
        directed=False,
    ),
    "max_interval_bps": _MeasureSpec(
        "bps", "p95", pl.Float64, "95th percentile of short-window maximum rates"
    ),
    "min_interval_bps": _MeasureSpec(
        "bps", "p95", pl.Float64, "95th percentile of short-window minimum rates"
    ),
    "auto_dual_mode": _MeasureSpec(
        None,
        "last",
        pl.Utf8,
        "SIM and auto-switchover state, such as SIM_IN_AS_ENABLE",
        directed=False,
    ),
    "state": _MeasureSpec(
        None, "last", pl.Utf8, "Link state, such as STABLE", directed=False
    ),
}


def link_measure(name: str) -> Col:
    """The declared measure for link column *name*; ``KeyError`` when unknown."""
    metric, direction = split_direction(name)
    if metric.endswith(("bytes", "packets")):
        return counter_measure(name, _COUNTERS, actor="the link")
    spec = _NON_COUNTERS[metric]
    if spec.directed != (direction is not None):
        raise KeyError(name)
    clause = "" if direction is None else f" on traffic the link {VERB[direction]}"
    meta = ColumnMeta(
        name=name,
        role="measure",
        unit=spec.unit,
        stat=spec.stat,
        agg="none",
        metric=spec.metric or metric,
        facets=Facets(direction=direction),
        description=f"{spec.description}{clause}.",
    )
    return Col(meta, spec.dtype)


LINK_STATE_MEASURE: Final = link_measure("state")


def link_measures[M: (LinkMetric, AggregateEdgeLinkMetric)](
    metrics: Sequence[M] | None, every: type[M]
) -> list[Col]:
    """The measures for *metrics*; with none, every member of *every* and ``state``."""
    if metrics:
        return [link_measure(n) for n in metric_columns(metrics)]
    return [*(link_measure(n) for n in metric_columns(every)), LINK_STATE_MEASURE]


def _availability(
    name: str,
    dtype: type[pl.DataType] | pl.DataType,
    description: str,
    unit: Unit | None = None,
) -> Col:
    additive = unit in ("s", "count")
    meta = ColumnMeta(
        name=name,
        role="measure" if unit is not None else "attribute",
        unit=unit,
        stat="sum" if additive else None,
        agg="sum" if additive else "none",
        description=f"{description}; null on VCO 7.0.",
    )
    return Col(meta, dtype)


LINK_AVAILABILITY_COLUMNS: Final[tuple[Col, ...]] = (
    _availability(
        "uptime_pct", pl.Float64, "Percent of known time the link was up", "pct"
    ),
    _availability("seconds_up", pl.Int64, "Seconds the link was up", "s"),
    _availability("seconds_down", pl.Int64, "Seconds the link was down", "s"),
    _availability(
        "seconds_unknown", pl.Int64, "Seconds the link's state was unknown", "s"
    ),
    _availability(
        "total_flaps", pl.Int64, "Times the link went down and up again", "count"
    ),
    _availability("current_state", pl.Utf8, "The link's current state"),
    _availability(
        "current_state_since",
        UTC_TIMESTAMP,
        "When the link entered its current state, which can precede the interval",
    ),
)


def _unresolved_link_cells(
    item: EdgeLinkMetricsItem | EdgeLinkSeriesItem,
    where: EdgeLinkMetricsLink,
    item_logical_id: str | None,
) -> dict[str, object]:
    logical_id = item_logical_id or value_or(where.logical_id, None)
    return {
        LINK_NAME.name: link_name(
            value_or(where.display_name, None), value_or(item.name, None), logical_id
        ),
        LINK_LOGICAL_ID.name: logical_id,
        LINK_INTERNAL_ID.name: value_or(where.internal_id, None),
    }


def _identity(
    item: EdgeLinkMetricsItem | EdgeLinkSeriesItem,
    ctx: EdgeReadContext,
    names: Names,
    item_logical_id: str | None = None,
) -> dict[str, object]:
    link_id = value_or(item.link_id, None)
    link = None if link_id is None else names.link_by_id(link_id)
    where = value_or(item.link, None) or EdgeLinkMetricsLink()
    return (
        {c.name: None for c in LINK_IDENTITY_COLUMNS}
        | edge_cells(ctx.enterprise_id, ctx.edge_id, names)
        | link_cells(link)
        | (_unresolved_link_cells(item, where, item_logical_id) if link is None else {})
        | {
            LINK_ID.name: link_id,
            INTERFACE.name: value_or(where.interface, None),
            LINK_IP_ADDRESS.name: value_or(where.ip_address, None),
            ISP.name: value_or(where.isp, None),
        }
    )


def _availability_cells(item: EdgeLinkMetricsItem) -> dict[str, object]:
    return {c.name: plain(getattr(item, c.name)) for c in LINK_AVAILABILITY_COLUMNS}


def edge_link_totals(measures: Sequence[Col]) -> Output:
    """The output of an edge's link totals with *measures*."""
    return Output(
        "link", (*LINK_IDENTITY_COLUMNS, *measures, *LINK_AVAILABILITY_COLUMNS)
    )


def edge_link_series(measures: Sequence[Col]) -> Output:
    """The output of an edge's link series with *measures*."""
    return series_output("link", LINK_IDENTITY_COLUMNS, measures)


def edge_link_totals_frame(
    items: Sequence[EdgeLinkMetricsItem],
    metrics: Sequence[LinkMetric] | None,
    *,
    ctx: EdgeReadContext,
    names: Names,
) -> Frame:
    """One row per link; the VCO's "other" entry goes to ``meta.others``."""
    measures = link_measures(metrics, LinkMetric)
    kept, other = split_synthetic_other(items, [m.name for m in measures])
    convert = {m.name: cell_converter(m) for m in measures}
    rows = [
        _identity(item, ctx, names, value_or(item.link_logical_id, None))
        | {name: f(getattr(item, name, None)) for name, f in convert.items()}
        | _availability_cells(item)
        for item in kept
    ]
    return edge_totals_frame(
        rows,
        edge_link_totals(measures),
        ctx=ctx,
        names=names,
        others=others_meta(other),
    )


def edge_link_series_frame(
    items: Sequence[EdgeLinkSeriesItem],
    metrics: Sequence[LinkMetric] | None,
    *,
    ctx: EdgeReadContext,
    names: Names,
    grid: SentGrid,
) -> Frame:
    """One row per link and sample time."""
    measures = link_measures(metrics, LinkMetric)
    entries = [
        (_identity(item, ctx, names), value_or(item.series, [])) for item in items
    ]
    return edge_series_frame(
        entries, edge_link_series(measures), measures, ctx=ctx, names=names, grid=grid
    )


_METHOD: Final = MonitoringGroup.get_aggregate_edge_link_metrics.method
EDGE_STATE: Final = attr(
    "edge_state",
    pl.Utf8,
    "The edge's connection state as the VCO lists it now, not over the interval.",
)
LINK_STATE: Final = attr(
    "link_state",
    pl.Utf8,
    "The link's connection state as the VCO lists it now; "
    "the state measure is the latest sampled in the interval.",
)
AGGREGATE_IDENTITY: Final[tuple[Col, ...]] = (
    ENTERPRISE_ID,
    ENTERPRISE_NAME,
    EDGE_ID,
    EDGE_NAME,
    EDGE_LOGICAL_ID,
    LINK_ID,
    LINK_NAME,
    LINK_LOGICAL_ID,
    LINK_INTERNAL_ID,
    INTERFACE,
    LINK_IP_ADDRESS,
    ISP,
    EDGE_STATE,
    LINK_STATE,
)


_AGGREGATE_VANTAGE: Final = Vantage(entity="edge", column="edge_id")
_LINK_GRAIN: Final = ENTITY_KEYS["link"]
NULL_FILLED: Final = (
    "a null measure means the VCO sent no row for that link in that bucket,"
    " as it does when the link's edge reported no samples; it is not a zero"
)


def _aggregate_identity(
    item: AggregateEdgeLinkMetricsItem, enterprise_id: int | None
) -> dict[str, object]:
    where = value_or(item.link, None) or AggregateEdgeLinkMetricsLink()
    row_enterprise = value_or(where.enterprise_id, None)
    if enterprise_id is not None and row_enterprise not in (None, enterprise_id):
        raise VcoOperationError(_METHOD, "Returned link belongs to another enterprise")
    link_id, nested_id = value_or(item.link_id, None), value_or(where.link_id, None)
    if link_id is not None and nested_id is not None and link_id != nested_id:
        raise VcoOperationError(_METHOD, "Returned link identifiers conflict")
    logical_id = value_or(item.link_logical_id, None) or value_or(
        where.link_logical_id, None
    )
    return {
        ENTERPRISE_ID.name: enterprise_id if row_enterprise is None else row_enterprise,
        ENTERPRISE_NAME.name: value_or(where.enterprise_name, None),
        EDGE_ID.name: value_or(where.edge_id, None),
        EDGE_NAME.name: value_or(where.edge_name, None),
        EDGE_LOGICAL_ID.name: plain(item.edge_logical_id)
        or plain(where.edge_logical_id),
        LINK_ID.name: link_id if link_id is not None else nested_id,
        LINK_NAME.name: link_name(
            value_or(where.display_name, None), value_or(item.name, None), logical_id
        ),
        LINK_LOGICAL_ID.name: logical_id,
        LINK_INTERNAL_ID.name: value_or(where.internal_id, None),
        INTERFACE.name: value_or(where.interface, None),
        LINK_IP_ADDRESS.name: value_or(where.link_ip_address, None),
        ISP.name: value_or(where.isp, None),
        EDGE_STATE.name: plain(value_or(where.edge_state, None)),
        LINK_STATE.name: plain(value_or(where.link_state, None)),
    }


def aggregate_link(measures: Sequence[Col]) -> Output:
    """The output of the enterprise's link metrics with *measures*."""
    return Output("link", (*AGGREGATE_IDENTITY, *measures))


def _aggregate_rows(
    items: Sequence[AggregateEdgeLinkMetricsItem],
    measures: Sequence[Col],
    enterprise_id: int | None,
) -> list[dict[str, object]]:
    convert = {m.name: cell_converter(m) for m in measures}
    return [
        _aggregate_identity(item, enterprise_id)
        | {name: f(getattr(item, name, None)) for name, f in convert.items()}
        for item in items
    ]


def aggregate_link_frame(
    items: Sequence[AggregateEdgeLinkMetricsItem],
    metrics: Sequence[AggregateEdgeLinkMetric] | None,
    *,
    enterprise_id: int | None,
    interval: ApiInterval,
    source: Source,
) -> Frame:
    """One row per link across the enterprises the VCO returned."""
    measures = link_measures(metrics, AggregateEdgeLinkMetric)
    return totals_frame(
        _aggregate_rows(items, measures, enterprise_id),
        aggregate_link(measures),
        enterprise_id=enterprise_id,
        source=source,
        interval=interval,
        vantage=_AGGREGATE_VANTAGE,
    )


def aggregate_link_series(measures: Sequence[Col]) -> Output:
    """The output of the enterprise's link metrics per bucket with *measures*."""
    return bucket_series(aggregate_link(measures))


def _link_key(row: Mapping[str, object]) -> tuple[object, ...]:
    return tuple(row[name] for name in _LINK_GRAIN)


def _keyed_rows(
    rows: Sequence[dict[str, object]], span: Bucket
) -> dict[tuple[object, ...], dict[str, object]]:
    keyed: dict[tuple[object, ...], dict[str, object]] = {}
    for row in rows:
        key = _link_key(row)
        if key in keyed:
            msg = f"Returned link {key} twice in bucket {span.start:%Y-%m-%dT%H:%MZ}"
            raise VcoOperationError(_METHOD, msg)
        keyed[key] = row
    return keyed


def aggregate_link_series_frame(
    buckets: Sequence[tuple[Bucket, Sequence[AggregateEdgeLinkMetricsItem]]],
    metrics: Sequence[AggregateEdgeLinkMetric] | None,
    *,
    enterprise_id: int | None,
    grid: BucketGrid,
    source: Source,
) -> Frame:
    """One row per bucket and link seen in any bucket; null where the VCO sent none."""
    measures = link_measures(metrics, AggregateEdgeLinkMetric)
    found = [
        (span, _keyed_rows(_aggregate_rows(items, measures, enterprise_id), span))
        for span, items in buckets
    ]
    latest: dict[tuple[object, ...], dict[str, object]] = {}
    for _, keyed in found:
        latest.update(keyed)
    rows: list[dict[str, object]] = []
    filled = False
    for span, keyed in found:
        times = {BUCKET_START.name: span.start, BUCKET_END.name: span.end}
        for key, last in latest.items():
            row = keyed.get(key)
            filled = filled or row is None
            identity = {c.name: last[c.name] for c in AGGREGATE_IDENTITY}
            rows.append(times | (identity if row is None else row))
    output = aggregate_link_series(measures)
    warnings = [
        *([INTERVAL_WIDENED] if grid.widened else []),
        *([INTERVAL_CUT] if grid.cut else []),
        *([NULL_FILLED] if filled else []),
    ]
    return declared_frame(
        rows,
        output.columns,
        kind="series",
        entity=output.entity,
        grain=[BUCKET_START.name, *_LINK_GRAIN],
        enterprise_id=enterprise_id,
        vantage=_AGGREGATE_VANTAGE,
        interval_start=grid.start,
        interval_end=grid.end,
        bucket_s=int(grid.bucket.total_seconds()),
        source=source,
        warnings=warnings,
    )
