"""NNI measure columns, and the NNI frames built from them."""

from __future__ import annotations

from typing import TYPE_CHECKING, Final

from pyvelo.client.enums.metrics import NniMetric
from pyvelo.core import value_or
from pyvelo.core.identity import gateway_logical_id_text
from pyvelo.frames._helpers import (
    CounterSpec,
    cell_converter,
    counter_measure,
    metric_columns,
)
from pyvelo.frames._metric_series import metric_series_frame, series_output
from pyvelo.frames._names import segment_cells
from pyvelo.frames.columns import Col, Output, totals_frame
from pyvelo.frames.id_columns import (
    ENTERPRISE_ID,
    GATEWAY_LOGICAL_ID,
    SEGMENT_ID,
    SEGMENT_LOGICAL_ID,
    SEGMENT_NAME,
    VNI_ID,
)
from pyvelo.frames.meta import ENTITY_KEYS, Vantage

if TYPE_CHECKING:
    from collections.abc import Sequence

    from pyvelo.client.schemas.monitoring import (
        GetEnterpriseNniMetricsResultItem,
        GetEnterpriseNniSeriesResultItem,
    )
    from pyvelo.core import ApiInterval
    from pyvelo.frames._names import Names
    from pyvelo.frames.frame import Frame
    from pyvelo.frames.meta import Source

NNI_IDENTITY: Final[tuple[Col, ...]] = (
    ENTERPRISE_ID,
    GATEWAY_LOGICAL_ID,
    SEGMENT_ID,
    SEGMENT_NAME,
    SEGMENT_LOGICAL_ID,
)
_COUNTERS: Final = {
    "bytes": CounterSpec("bytes", "bytes"),
    "packets": CounterSpec("packets", "packets"),
    "errors": CounterSpec("count", "errors"),
    "drops": CounterSpec("packets", "dropped packets", metric="dropped"),
}
_VANTAGE: Final = Vantage(entity="gateway", column=GATEWAY_LOGICAL_ID.name)


def nni_measure(name: str) -> Col:
    """The declared measure for NNI column *name*; ``KeyError`` when unknown."""
    return counter_measure(name, _COUNTERS)


def nni_measures(metrics: Sequence[NniMetric] | None) -> list[Col]:
    """The measures for *metrics*; with none, every NNI metric."""
    return [nni_measure(n) for n in metric_columns(metrics or list(NniMetric))]


def nni_totals(measures: Sequence[Col]) -> Output:
    """The output of the NNI totals with *measures*."""
    return Output("nni", (*NNI_IDENTITY, VNI_ID, *measures))


def nni_series(measures: Sequence[Col]) -> Output:
    """The output of the NNI series with *measures*."""
    return series_output("nni", NNI_IDENTITY, measures)


def _identity(
    enterprise_id: int | None,
    item: GetEnterpriseNniMetricsResultItem | GetEnterpriseNniSeriesResultItem,
    names: Names,
) -> dict[str, object]:
    return {
        ENTERPRISE_ID.name: enterprise_id,
        GATEWAY_LOGICAL_ID.name: gateway_logical_id_text(item.gateway_logical_id),
        SEGMENT_LOGICAL_ID.name: str(item.segment_logical_id),
    } | segment_cells(names.segment_by_logical_id(item.segment_logical_id))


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
        | {VNI_ID.name: value_or(item.vni_id, None)}
        | {n: f(getattr(item, n)) for n, f in convert.items()}
        for item in items
    ]
    output = nni_totals(measures)
    return totals_frame(
        rows,
        output,
        enterprise_id=enterprise_id,
        source=source,
        interval=interval,
        vantage=_VANTAGE,
        grain=[*ENTITY_KEYS[output.entity], VNI_ID.name],
        warnings=names.warnings,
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
    return metric_series_frame(
        entries,
        nni_series(measures),
        measures,
        enterprise_id=enterprise_id,
        source=source,
        vantage=_VANTAGE,
        interval=interval,
        warnings=names.warnings,
    )
