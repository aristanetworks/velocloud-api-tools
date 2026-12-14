import polars as pl
import pytest
from pyvelo.client.enums.metrics import AggregateEdgeLinkMetric, LinkMetric
from pyvelo.frames._helpers import metric_columns
from pyvelo.frames._link import (
    LINK_AVAILABILITY_COLUMNS,
    LINK_STATE_MEASURE,
    link_measure,
    link_measures,
)
from pyvelo.frames.display_names import display_for, uses_fallback

QUALITY = [
    "best_jitter_ms_rx",
    "best_latency_ms_tx",
    "best_loss_pct_rx",
    "bps_of_best_path_tx",
    "score_rx",
    "signal_strength",
    "max_interval_bps_rx",
    "min_interval_bps_tx",
    "auto_dual_mode",
    "state",
]


def test_counter_columns() -> None:
    col = link_measure("p1_encrypted_bytes_rx")
    assert col.dtype == pl.Int64
    assert col.meta.metric == "p1_encrypted_bytes"
    assert col.meta.facets.direction == "rx"
    assert (col.meta.unit, col.meta.stat, col.meta.agg) == ("bytes", "sum", "sum")
    assert col.meta.description == "Encrypted high-priority bytes the link received."
    total = link_measure("total_packets")
    assert (total.meta.unit, total.meta.facets.direction) == ("packets", None)


def test_quality_columns_do_not_roll_up() -> None:
    assert all(link_measure(name).meta.agg == "none" for name in QUALITY)
    assert link_measure("signal_strength").meta.unit is None
    assert link_measure("max_interval_bps_tx").meta.stat == "p95"
    assert link_measure("auto_dual_mode").dtype == pl.Utf8


@pytest.mark.parametrize("name", ["latency_ms_rx", "signal_strength_rx", "bytes"])
def test_unknown_names_raise(name: str) -> None:
    with pytest.raises(KeyError):
        link_measure(name)


def test_every_link_metric_has_a_column() -> None:
    for name in metric_columns([*LinkMetric, *AggregateEdgeLinkMetric]):
        assert link_measure(name).name == name


def test_default_measures_add_state() -> None:
    default = link_measures(None, AggregateEdgeLinkMetric)
    assert default[-1] == LINK_STATE_MEASURE
    assert len(default) == len(AggregateEdgeLinkMetric) + 1
    chosen = link_measures([LinkMetric.BYTES_RX], LinkMetric)
    assert [c.name for c in chosen] == ["bytes_rx"]


def test_display_names_cover_link_columns() -> None:
    columns = [
        *link_measures(None, LinkMetric),
        *LINK_AVAILABILITY_COLUMNS,
    ]
    assert [c.name for c in columns if uses_fallback(c.meta)] == []
    assert all(
        "null on VCO 7.0" in str(c.meta.description) for c in LINK_AVAILABILITY_COLUMNS
    )


def test_link_scores_are_their_own_metric() -> None:
    meta = link_measure("score_rx").meta
    assert meta.metric == "mos_score"
    assert display_for(meta).name == "MOS score · received"
