"""NNI measure columns, and the NNI frames built from them."""

from __future__ import annotations

from typing import TYPE_CHECKING, Final

import polars as pl

from pyvelo.client.enums.metrics import NniMetric
from pyvelo.core import value_or
from pyvelo.core.identity import gateway_logical_id_text
from pyvelo.frames._helpers import VERB, cell_converter, metric_columns, split_direction
from pyvelo.frames._metric_series import metric_series_rows
from pyvelo.frames._time import interval_end, series_span
from pyvelo.frames.columns import TS, Col, declared_frame
from pyvelo.frames.id_columns import (
    ENTERPRISE_ID,
    ENTITY_KEYS,
    GATEWAY_LOGICAL_ID,
    SEGMENT_ID,
    SEGMENT_LOGICAL_ID,
    SEGMENT_NAME,
    VNI_ID,
)
from pyvelo.frames.meta import INTERVAL_AS_REQUESTED, ColumnMeta, Facets, Vantage

if TYPE_CHECKING:
    from collections.abc import Sequence

    from pyvelo.client.schemas.monitoring import (
        GetEnterpriseNniMetricsResultItem,
        GetEnterpriseNniSeriesResultItem,
    )
    from pyvelo.core import ApiInterval
    from pyvelo.frames._names import Names
    from pyvelo.frames.frame import Frame
    from pyvelo.frames.meta import Source, Unit

_IDENTITY: Final[tuple[Col, ...]] = (
    ENTERPRISE_ID,
    GATEWAY_LOGICAL_ID,
    SEGMENT_ID,
    SEGMENT_NAME,
    SEGMENT_LOGICAL_ID,
)
_METRICS: Final[dict[str, tuple[str, Unit, str]]] = {
    "bytes": ("bytes", "bytes", "Bytes"),
    "packets": ("packets", "packets", "Packets"),
    "errors": ("errors", "count", "Errors"),
    "drops": ("dropped", "packets", "Dropped packets"),
}
_VANTAGE: Final = Vantage(entity="gateway", column=GATEWAY_LOGICAL_ID.name)


def nni_measure(name: str) -> Col:
    """The declared measure for NNI column *name*; ``KeyError`` when unknown."""
    wire, direction = split_direction(name)
    if direction is None:
        raise KeyError(name)
    metric, unit, phrase = _METRICS[wire]
    meta = ColumnMeta(
        name=name,
        role="measure",
        unit=unit,
        stat="sum",
        agg="sum",
        metric=metric,
        facets=Facets(direction=direction),
        description=f"{phrase} {VERB[direction]}.",
    )
    return Col(meta, pl.Int64)


def nni_measures(metrics: Sequence[NniMetric] | None) -> list[Col]:
    """The measures for *metrics*; with none, every NNI metric."""
    return [nni_measure(n) for n in metric_columns(metrics or list(NniMetric))]


def _identity(
    enterprise_id: int | None,
    item: GetEnterpriseNniMetricsResultItem | GetEnterpriseNniSeriesResultItem,
    names: Names,
) -> dict[str, object]:
    segment = names.segment_by_logical_id(item.segment_logical_id)
    return {
        "enterprise_id": enterprise_id,
        "gateway_logical_id": gateway_logical_id_text(item.gateway_logical_id),
        "segment_id": None if segment is None else segment.segment_id,
        "segment_name": None if segment is None else segment.name,
        "segment_logical_id": str(item.segment_logical_id),
    }


def nni_totals_frame(  # noqa: PLR0913 (the parts of one frame)
    items: Sequence[GetEnterpriseNniMetricsResultItem],
    metrics: Sequence[NniMetric] | None,
    *,
    enterprise_id: int | None,
    interval: ApiInterval,
    source: Source,
    names: Names,
) -> Frame:
    """One row per gateway, segment and VNI."""
    measures = nni_measures(metrics)
    convert = {m.name: cell_converter(m) for m in measures}
    rows = [
        _identity(enterprise_id, item, names)
        | {"vni_id": value_or(item.vni_id, None)}
        | {n: f(getattr(item, n)) for n, f in convert.items()}
        for item in items
    ]
    return declared_frame(
        rows,
        [*_IDENTITY, VNI_ID, *measures],
        kind="totals",
        entity="nni",
        grain=[*ENTITY_KEYS["nni"], VNI_ID.name],
        enterprise_id=enterprise_id,
        source=source,
        vantage=_VANTAGE,
        interval_start=interval.start,
        interval_end=interval_end(interval),
        warnings=[INTERVAL_AS_REQUESTED, *names.warnings],
    )


def nni_series_frame(  # noqa: PLR0913 (the parts of one frame)
    items: Sequence[GetEnterpriseNniSeriesResultItem],
    metrics: Sequence[NniMetric] | None,
    *,
    enterprise_id: int | None,
    interval: ApiInterval,
    source: Source,
    names: Names,
) -> Frame:
    """One row per gateway, segment and sample time."""
    measures = nni_measures(metrics)
    entries = [
        (_identity(enterprise_id, item, names), value_or(item.series, []))
        for item in items
    ]
    rows, grids = metric_series_rows(entries, measures)
    span = series_span(
        [g for g in grids if g.count], interval.start, interval_end(interval)
    )
    span["warnings"] = [*span["warnings"], *names.warnings]
    return declared_frame(
        rows,
        [*_IDENTITY, TS, *measures],
        kind="series",
        entity="nni",
        grain=[*ENTITY_KEYS["nni"], TS.name],
        enterprise_id=enterprise_id,
        source=source,
        vantage=_VANTAGE,
        **span,
    )
