"""Link measure columns, and the aggregate link mapping."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any, Final, NamedTuple

import polars as pl
from pydantic import MISSING

from pyvelo.client.exceptions import VcoOperationError
from pyvelo.client.schemas.metrics import (
    AggregateEdgeLinkMetricsItem,
    GetAggregateEdgeLinkMetrics,
)
from pyvelo.frames._helpers import get_field, metric_columns
from pyvelo.frames.columns import UTC_TIMESTAMP, Col
from pyvelo.frames.frame import Frame
from pyvelo.frames.meta import ColumnMeta, Facets

if TYPE_CHECKING:
    from collections.abc import Sequence
    from enum import StrEnum

    from pyvelo.client.enums.metrics import AggregateEdgeLinkMetric
    from pyvelo.client.protocol import VcoClientProtocol
    from pyvelo.core import ApiInterval
    from pyvelo.frames.meta import Direction, Stat, Unit

_TRAFFIC: Final = {
    "": "",
    "p1_": "high-priority",
    "p2_": "medium-priority",
    "p3_": "low-priority",
    "control_": "control traffic",
}
_ENCRYPTION: Final = {"": "", "encrypted_": "encrypted", "unencrypted_": "unencrypted"}
_COUNTERS: Final = {
    f"{traffic}{encryption}{unit}": " ".join(
        w for w in (_ENCRYPTION[encryption], _TRAFFIC[traffic], unit) if w
    )
    for traffic in _TRAFFIC
    for encryption in _ENCRYPTION
    if not (traffic and encryption == "unencrypted_")
    for unit in ("bytes", "packets")
}
_TOTALS: Final = {"total_bytes": "bytes", "total_packets": "packets"}


class _Measure(NamedTuple):
    unit: Unit | None
    stat: Stat
    dtype: type[pl.DataType]
    description: str
    directed: bool = True
    metric: str | None = None


_OTHERS: Final = {
    "best_jitter_ms": _Measure("ms", "mean", pl.Float64, "Mean best-path jitter"),
    "best_latency_ms": _Measure(
        "ms", "mean", pl.Float64, "Mean of nonzero best-path latency"
    ),
    "best_loss_pct": _Measure("pct", "mean", pl.Float64, "Mean best-path loss"),
    "bps_of_best_path": _Measure(
        "bps", "mean", pl.Float64, "Mean of nonzero best-path rates"
    ),
    "score": _Measure(
        "score",
        "mean",
        pl.Float64,
        "Deprecated MOS-style score, mean of nonzero",
        metric="mos_score",
    ),
    "signal_strength": _Measure(
        None,
        "mean",
        pl.Float64,
        "Modem signal reading, with no common unit across modems",
        directed=False,
    ),
    "max_interval_bps": _Measure(
        "bps", "p95", pl.Float64, "95th percentile of short-window maximum rates"
    ),
    "min_interval_bps": _Measure(
        "bps", "p95", pl.Float64, "95th percentile of short-window minimum rates"
    ),
    "auto_dual_mode": _Measure(
        None,
        "last",
        pl.Utf8,
        "SIM and auto-switchover state, such as SIM_IN_AS_ENABLE",
        directed=False,
    ),
    "state": _Measure(
        None, "last", pl.Utf8, "Link state, such as STABLE", directed=False
    ),
}
_VERB: Final = {"rx": "received", "tx": "sent"}


def _split(name: str) -> tuple[str, Direction | None]:
    if name.endswith("_rx"):
        return name[:-3], "rx"
    if name.endswith("_tx"):
        return name[:-3], "tx"
    return name, None


def _counter(name: str, metric: str, direction: Direction | None) -> Col:
    if direction is None:
        phrase = _TOTALS[metric]
        description = f"{phrase.capitalize()} in both directions."
    else:
        phrase = _COUNTERS[metric]
        description = f"{phrase.capitalize()} the link {_VERB[direction]}."
    meta = ColumnMeta(
        name=name,
        role="measure",
        unit="bytes" if metric.endswith("bytes") else "packets",
        stat="sum",
        agg="sum",
        metric=metric,
        facets=Facets(direction=direction),
        description=description,
    )
    return Col(meta, pl.Int64)


def link_measure(name: str) -> Col:
    """The declared measure for link column *name*; ``KeyError`` when unknown."""
    metric, direction = _split(name)
    if metric.endswith(("bytes", "packets")):
        return _counter(name, metric, direction)
    spec = _OTHERS[metric]
    if spec.directed != (direction is not None):
        raise KeyError(name)
    clause = "" if direction is None else f" on traffic the link {_VERB[direction]}"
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


def link_measures(metrics: Sequence[StrEnum] | None, every: type[StrEnum]) -> list[Col]:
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

_IDENTITY_FIELDS = [
    "enterprise_id",
    "enterprise_name",
    "edge_id",
    "edge_name",
    "internal_id",
]
_METRIC_FIELDS = [
    field for field in AggregateEdgeLinkMetricsItem.model_fields if field != "link"
]
_COLUMNS = [*_METRIC_FIELDS, *_IDENTITY_FIELDS, "link", "details"]
_OPERATION = "monitoring/getAggregateEdgeLinkMetrics"


async def get_aggregate_link_metrics(
    client: VcoClientProtocol,
    interval: ApiInterval,
    *,
    enterprise_id: int | None = None,
    metrics: list[AggregateEdgeLinkMetric] | None = None,
) -> Frame:
    request = GetAggregateEdgeLinkMetrics(
        enterprises=[enterprise_id] if enterprise_id is not None else MISSING,
        interval=interval,
        metrics=metrics or MISSING,
    )
    items = await client.get_aggregate_edge_link_metrics(request)
    rows: list[dict[str, Any]] = []
    for item in items:
        link = get_field(item, "link")
        row = {field: get_field(item, field) for field in _METRIC_FIELDS}
        row.update(
            {
                field: get_field(link, field) if link is not None else None
                for field in _IDENTITY_FIELDS
            }
        )
        if enterprise_id is not None and row["enterprise_id"] not in (
            None,
            enterprise_id,
        ):
            raise VcoOperationError(
                _OPERATION, "Returned link belongs to another enterprise"
            )
        nested_id = get_field(link, "link_id") if link is not None else None
        if (
            row["link_id"] is not None
            and nested_id is not None
            and row["link_id"] != nested_id
        ):
            raise VcoOperationError(_OPERATION, "Returned link identifiers conflict")
        if row["link_id"] is None:
            row["link_id"] = nested_id
        row["link"] = (
            link.model_dump(mode="json", by_alias=True) if link is not None else None
        )
        # Native structs normalize absent fields to NULL across rows. Retain the
        # complete typed source as JSON to preserve missing/null distinctions.
        row["details"] = item.model_dump_json(by_alias=True)
        rows.append(row)
    # A real link may be called "other"; do not discard named rows as buckets.
    return Frame(columns=_COLUMNS, rows=rows)
