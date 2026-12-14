from __future__ import annotations

from datetime import UTC, datetime
from typing import TYPE_CHECKING, cast, final

import pytest
from pyvelo.client.filters.report import Reported
from pyvelo.client.schemas.metrics import EdgeDestMetricsItem, EdgeDestSeriesItem
from pyvelo.core import ApiInterval
from pyvelo.frames._helpers import without_synthetic_other
from pyvelo.frames._series import denormalize_timeseries
from pyvelo.frames.enums import FlowGroupBy
from pyvelo.frames.reader import FrameReader

if TYPE_CHECKING:
    from pyvelo.client.protocol import VcoClientProtocol
    from pyvelo.client.schemas.metrics import GetEdgeDestMetrics, GetEdgeDestSeries

MEASURES = ["bytes_rx", "flow_count"]
SYNTHETIC = {"name": "other", "count": 14, "metrics": {"bytesRx": 9}}
SERIES = [{"metric": "bytesRx", "start_time": 0, "tick_interval": 300000, "data": [1]}]


@pytest.fixture
def interval() -> ApiInterval:
    return ApiInterval(
        start=datetime(2026, 1, 1, tzinfo=UTC), end=datetime(2026, 1, 2, tzinfo=UTC)
    )


def test_last_synthetic_row_dropped() -> None:
    items = [{"name": "a", "bytes_rx": 1, "flow_count": 1}, SYNTHETIC]
    assert [i["name"] for i in without_synthetic_other(items, MEASURES)] == ["a"]


def test_synthetic_shape_not_last_kept() -> None:
    items = [SYNTHETIC, {"name": "a", "bytes_rx": 1, "flow_count": 1}]
    assert len(without_synthetic_other(items, MEASURES)) == 2


def test_last_real_other_with_values_kept() -> None:
    items = [{"name": "other", "bytes_rx": 5, "flow_count": 1}]
    assert len(without_synthetic_other(items, MEASURES)) == 1


def test_capitalised_other_kept() -> None:
    items = [{"name": "Other"}]
    assert len(without_synthetic_other(items, MEASURES)) == 1


def test_series_last_other_dropped_only_when_asked() -> None:
    items = [{"name": "a", "series": SERIES}, {"name": "other", "series": SERIES}]
    dropped = denormalize_timeseries(items, "name", drop_synthetic_other=True)
    assert set(dropped.to_polars()["name"]) == {"a"}
    assert set(denormalize_timeseries(items, "name").to_polars()["name"]) == {
        "a",
        "other",
    }


def test_series_other_not_last_kept() -> None:
    items = [{"name": "other", "series": SERIES}, {"name": "a", "series": SERIES}]
    frame = denormalize_timeseries(items, "name", drop_synthetic_other=True)
    assert set(frame.to_polars()["name"]) == {"other", "a"}


@final
class DestTestClient:
    async def get_edge_dest_metrics(
        self, _request: GetEdgeDestMetrics, **_: object
    ) -> Reported[list[EdgeDestMetricsItem]]:
        return Reported(
            [
                EdgeDestMetricsItem.model_validate(
                    {"name": "x.example", "destDomain": "x.example", "bytesRx": 1}
                ),
                EdgeDestMetricsItem.model_validate(SYNTHETIC),
            ],
            None,
        )

    async def get_edge_dest_series(
        self, _request: GetEdgeDestSeries, **_: object
    ) -> Reported[list[EdgeDestSeriesItem]]:
        return Reported(
            [
                EdgeDestSeriesItem.model_validate({"name": name, "series": SERIES})
                for name in ("x.example", "other")
            ],
            None,
        )


@pytest.mark.anyio
async def test_flow_metrics_drop_synthetic_last_row(interval: ApiInterval) -> None:
    reader = FrameReader(cast("VcoClientProtocol", cast("object", DestTestClient())))
    frame = await reader.get_edge_flow_metrics(2, interval, FlowGroupBy.DEST_DOMAIN)
    assert frame.to_polars()["dest_domain"].to_list() == ["x.example"]
    assert frame.meta is not None
    assert frame.meta.others == {"count": 14, "bytes_rx": 9}


@pytest.mark.anyio
async def test_flow_series_drop_last_other(interval: ApiInterval) -> None:
    reader = FrameReader(cast("VcoClientProtocol", cast("object", DestTestClient())))
    frame = await reader.get_edge_flow_series(2, interval, FlowGroupBy.DEST_DOMAIN)
    assert set(frame.to_polars()["dest_domain"]) == {"x.example"}
    assert frame.meta is not None
    assert frame.meta.others is None
