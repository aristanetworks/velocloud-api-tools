from datetime import UTC, datetime
from pathlib import Path

import polars as pl
import pyarrow as pa
import pytest
from pyvelo.analytics import ColumnMeta, FrameMeta, MetricFrame, Vantage
from pyvelo.analytics.columns import Col, declared_frame

T0 = datetime(2026, 1, 1, tzinfo=UTC)
T1 = datetime(2026, 1, 2, tzinfo=UTC)

COLUMNS = [
    Col(ColumnMeta(name="edge_id", role="id"), pl.Int64),
    Col(ColumnMeta(name="edge_name", role="label"), pl.Utf8),
    Col(
        ColumnMeta(
            name="bytes_rx",
            role="measure",
            unit="bytes",
            agg="sum",
            facets={"direction": "rx"},  # pyright: ignore[reportArgumentType]  # validated from a dict
        ),
        pl.Int64,
    ),
    Col(
        ColumnMeta(name="score", role="measure", unit="score", stat="mean"), pl.Float64
    ),
    Col(ColumnMeta(name="active", role="attribute"), pl.Boolean),
    Col(
        ColumnMeta(name="last_active", role="attribute"),
        pl.Datetime("us", "UTC"),
    ),
    Col(ColumnMeta(name="tags", role="attribute"), pl.List(pl.Utf8)),
]
ROWS: list[dict[str, object]] = [
    {
        "edge_id": 1,
        "edge_name": "a",
        "bytes_rx": 5,
        "score": 0.5,
        "active": True,
        "last_active": T0,
        "tags": ["x", "y"],
    },
    {
        "edge_id": 2,
        "edge_name": None,
        "bytes_rx": None,
        "score": None,
        "active": False,
        "last_active": None,
        "tags": [],
    },
]


def _frame(rows: list[dict[str, object]] | None = None) -> MetricFrame:
    return declared_frame(
        ROWS if rows is None else rows,
        COLUMNS,
        kind="totals",
        entity="edge",
        grain=["edge_id"],
        interval_start=T0,
        interval_end=T1,
        enterprise_id=7,
        source={"method": "monitoring/getX", "params": {"k": [1, 2]}},
        vantage=Vantage(entity="edge", column="edge_id"),
        others={"Others Avg": {"score": 0.25}},
    )


def _assert_same(a: MetricFrame, b: MetricFrame) -> None:
    assert a.to_polars().equals(b.to_polars())
    assert a.to_polars().schema == b.to_polars().schema
    assert a.meta == b.meta


def test_parquet_round_trip_keeps_rows_types_and_meta(tmp_path: Path) -> None:
    frame = _frame()
    path = tmp_path / "frame.parquet"
    frame.write_parquet(path)
    _assert_same(MetricFrame.read_parquet(path), frame)


def test_pruned_frame_round_trips_through_parquet(tmp_path: Path) -> None:
    frame = _frame().select(["edge_name", "bytes_rx"])
    assert frame.meta is not None
    assert "pruned" in frame.meta.warnings
    path = str(tmp_path / "pruned.parquet")
    frame.write_parquet(path)
    _assert_same(MetricFrame.read_parquet(path), frame)


def test_arrow_round_trip_keeps_meta() -> None:
    frame = _frame()
    table = frame.to_arrow()
    assert table.schema.metadata is not None
    assert FrameMeta.model_validate_json(table.schema.metadata[b"pyvelo"]) == frame.meta
    _assert_same(MetricFrame.from_arrow(table), frame)


def test_zero_row_and_all_null_frames_have_the_full_schema() -> None:
    full = _frame().to_arrow().schema
    for rows in ([], [{}, {}]):
        schema = _frame(rows).to_arrow().schema
        assert schema.equals(full, check_metadata=False)
        assert not any(pa.types.is_null(t) for t in schema.types)


def test_frame_without_meta_round_trips_with_meta_none() -> None:
    frame = MetricFrame.from_polars(pl.DataFrame({"a": [1, 2], "b": ["x", None]}))
    table = frame.to_arrow()
    assert not table.schema.metadata or b"pyvelo" not in table.schema.metadata
    back = MetricFrame.from_arrow(table)
    assert back.meta is None
    _assert_same(back, frame)


def test_from_arrow_refuses_meta_for_other_columns() -> None:
    table = _frame().to_arrow().drop_columns(["tags"])
    with pytest.raises(ValueError, match="tags"):
        MetricFrame.from_arrow(table)
