from datetime import UTC, datetime, timedelta

from pyvelo.client.schemas.metrics import LinkNumericTimeSeries, LinkStateTimeSeries
from pyvelo.frames._link import LINK_STATE_MEASURE, link_measure
from pyvelo.frames._metric_series import metric_series_rows
from pyvelo.frames._time import Grid

T0 = datetime(2026, 12, 1, tzinfo=UTC)
TICK = 300_000


def _numeric(metric: str, data: list[float | None]) -> LinkNumericTimeSeries:
    return LinkNumericTimeSeries.model_validate(
        {"metric": metric, "startTime": T0, "tickInterval": TICK, "data": data}
    )


def test_rows_merge_series_by_timestamp_and_keep_nulls() -> None:
    series = [_numeric("bytesRx", [5, None]), _numeric("bestLatencyMsRx", [1.5, 2.0])]
    measures = [link_measure("bytes_rx"), link_measure("best_latency_ms_rx")]
    rows, _ = metric_series_rows([({"link_id": 7}, series)], measures)
    assert rows == [
        {"link_id": 7, "ts": T0, "bytes_rx": 5, "best_latency_ms_rx": 1.5},
        {
            "link_id": 7,
            "ts": T0 + timedelta(minutes=5),
            "bytes_rx": None,
            "best_latency_ms_rx": 2.0,
        },
    ]


def test_unrequested_series_are_skipped_and_missing_measures_null() -> None:
    series = [_numeric("bytesRx", [5]), _numeric("packetsRx", [9])]
    measures = [link_measure("bytes_rx"), link_measure("bytes_tx")]
    rows, _ = metric_series_rows([({"link_id": 7}, series)], measures)
    assert rows == [{"link_id": 7, "ts": T0, "bytes_rx": 5, "bytes_tx": None}]


def test_one_grid_per_series() -> None:
    series = [_numeric("bytesRx", [5, 6]), _numeric("bytesTx", [1])]
    measures = [link_measure("bytes_rx"), link_measure("bytes_tx")]
    entries = [({"link_id": 7}, series), ({"link_id": 8}, series[:1])]
    _, grids = metric_series_rows(entries, measures)
    assert grids == [Grid(T0, TICK, 2), Grid(T0, TICK, 1), Grid(T0, TICK, 2)]


def test_string_series_keep_strings() -> None:
    state = LinkStateTimeSeries.model_validate(
        {
            "metric": "state",
            "startTime": T0,
            "tickInterval": TICK,
            "data": ["STABLE", None],
        }
    )
    rows, _ = metric_series_rows([({}, [state])], [LINK_STATE_MEASURE])
    assert [r["state"] for r in rows] == ["STABLE", None]
