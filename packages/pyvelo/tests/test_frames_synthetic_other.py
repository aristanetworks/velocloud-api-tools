from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from typing import TYPE_CHECKING, cast, final

import pytest
from pyvelo.client.filters.report import Reported
from pyvelo.client.schemas.metrics import EdgeDestMetricsItem, EdgeDestSeriesItem
from pyvelo.core import ApiInterval
from pyvelo.frames._helpers import others_meta, without_synthetic_other
from pyvelo.frames.enums import FlowGroupBy
from pyvelo.frames.reader import FrameReader
from pyvelo.testing.operations import stub_group

if TYPE_CHECKING:
    from types import SimpleNamespace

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

    @property
    def metrics(self) -> SimpleNamespace:
        return stub_group(
            get_edge_dest_metrics=self.get_edge_dest_metrics,
            get_edge_dest_series=self.get_edge_dest_series,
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


@dataclass(frozen=True)
class _Other:
    count: int
    metrics: dict[str, float]


def test_others_keep_fractional_metric_values() -> None:
    other = _Other(3, {"bestLossPct": 0.75, "bytesRx": 9})
    assert others_meta(other) == {"count": 3, "best_loss_pct": 0.75, "bytes_rx": 9}
