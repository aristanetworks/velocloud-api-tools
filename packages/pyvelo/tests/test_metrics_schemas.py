"""Tests for metrics schema models and field typing."""

from datetime import UTC, datetime

import pytest
from pydantic import ValidationError
from pyvelo.client.enums.metrics import (
    FirewallIdpsMetric,
)
from pyvelo.client.schemas.metrics import (
    FirewallIdpsSeriesItem,
    GetEdgeFlowVisibilityMetrics,
)

from ._type_support import JsonObject, require_present


@pytest.mark.parametrize(
    "raw",
    [
        {"sortBy": [{"attribute": "application", "type": "DESC"}]},
        {"sort": "totalBytes"},
        {"filters": {"and": []}},
    ],
)
def test_flow_visibility_request_refuses_raw_filter_and_sort(raw: JsonObject) -> None:
    with pytest.raises(ValidationError, match="Pass the"):
        _ = GetEdgeFlowVisibilityMetrics.model_validate(
            {"edgeId": 1, "interval": {"start": "2024-01-01T00:00:00Z"}, **raw}
        )


class TestFirewallIdpsSeries:
    def test_wire_aliases_are_normalized_inside_series(self) -> None:
        item = FirewallIdpsSeriesItem.model_validate(
            {
                "name": "major",
                "series": [
                    {
                        "metric": "majorThreatsCount",
                        "startTime": 1767225600000,
                        "tickInterval": 1000,
                        "data": [3, None],
                        "min": 3,
                        "max": 3,
                        "total": 3,
                    }
                ],
            }
        )

        series = require_present(item.series)[0]
        assert series.metric == FirewallIdpsMetric.MAJOR_THREATS_COUNT
        assert series.start_time == datetime(2026, 1, 1, tzinfo=UTC)
        assert series.tick_interval == 1000
        assert series.data == [3, None]
        assert series.min_ == series.max_ == series.total == 3
