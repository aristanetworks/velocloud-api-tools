from __future__ import annotations

from typing import TYPE_CHECKING

from pydantic import MISSING

from pyvelo.client.enums.metrics import StatusMetric
from pyvelo.client.schemas.metrics import (
    GetEdgeStatusMetrics,
    GetEdgeStatusSeries,
)
from pyvelo.frames._helpers import get_field, metric_columns
from pyvelo.frames._series import denormalize_flat_series
from pyvelo.frames.frame import Frame

if TYPE_CHECKING:
    from pyvelo.client.protocol import VcoClientProtocol
    from pyvelo.core import ApiInterval


async def get_edge_health_metrics(
    client: VcoClientProtocol,
    edge_id: int,
    interval: ApiInterval,
    *,
    enterprise_id: int | None = None,
    metrics: list[StatusMetric] | None = None,
) -> Frame:
    requested = metrics or list(StatusMetric)
    request = GetEdgeStatusMetrics(
        edge_id=edge_id,
        interval=interval,
        enterprise_id=enterprise_id if enterprise_id is not None else MISSING,
        metrics=requested,
    )
    result = await client.get_edge_status_metrics(request)

    columns = metric_columns(requested)
    return Frame(
        columns=columns, rows=[{field: get_field(result, field) for field in columns}]
    )


async def get_edge_health_series(
    client: VcoClientProtocol,
    edge_id: int,
    interval: ApiInterval,
    *,
    enterprise_id: int | None = None,
    metrics: list[StatusMetric] | None = None,
) -> Frame:
    requested = metrics or list(StatusMetric)
    request = GetEdgeStatusSeries(
        edge_id=edge_id,
        interval=interval,
        enterprise_id=enterprise_id if enterprise_id is not None else MISSING,
        metrics=requested,
    )
    result = await client.get_edge_status_series(request)

    points = result.series if result.series is not MISSING and result.series else []
    return denormalize_flat_series(list(points), metric_columns(requested))
