from __future__ import annotations

import json
from datetime import UTC, date, datetime, time, timedelta, timezone
from decimal import Decimal
from typing import cast
from uuid import UUID
from zoneinfo import ZoneInfo

import polars as pl
import pytest
from pyvelo.client.schemas.metrics import EdgeDestMetricsItem
from pyvelo.core import ApiInterval
from pyvelo.frames._flow import FlowContext, edge_flow_totals_frame
from pyvelo.frames._names import Names
from pyvelo.frames._series import denormalize_timeseries
from pyvelo.frames._time import align_interval
from pyvelo.frames.columns import Col, declared_frame
from pyvelo.frames.enums import FlowGroupBy
from pyvelo.frames.frame import Frame
from pyvelo.frames.meta import ColumnMeta, Display, FrameMeta, Source, Vantage


class TestMetricFrameBackwardCompat:
    def test_columns_and_rows(self) -> None:
        f = Frame(columns=["a", "b"], rows=[{"a": 1, "b": "x"}])
        assert f.columns == ["a", "b"]
        assert f.rows == [{"a": 1, "b": "x"}]

    def test_empty_frame(self) -> None:
        f = Frame(columns=["a", "b"], rows=[])
        assert len(f) == 0
        assert f.columns == ["a", "b"]
        assert f.rows == []

    def test_len(self) -> None:
        f = Frame(columns=["a"], rows=[{"a": 1}, {"a": 2}, {"a": 3}])
        assert len(f) == 3

    def test_iter(self) -> None:
        rows = [{"a": 1}, {"a": 2}]
        f = Frame(columns=["a"], rows=rows)
        assert list(f) == rows

    def test_repr(self) -> None:
        f = Frame(columns=["x"], rows=[{"x": 1}])
        assert "Frame" in repr(f)
        assert "rows=1" in repr(f)

    def test_to_dataframe_returns_polars(self) -> None:
        f = Frame(columns=["a"], rows=[{"a": 1}])
        df = f.to_dataframe()
        assert isinstance(df, pl.DataFrame)

    def test_datetime_values(self) -> None:
        ts = datetime(2024, 1, 1, tzinfo=UTC)
        f = Frame(columns=["ts", "v"], rows=[{"ts": ts, "v": 42}])
        assert len(f) == 1
        assert f.rows[0]["v"] == 42

    def test_none_values(self) -> None:
        f = Frame(
            columns=["a", "b"],
            rows=[{"a": 1, "b": None}, {"a": None, "b": "y"}],
        )
        assert len(f) == 2

    def test_mixed_int_string_column(self) -> None:
        f = Frame(
            columns=["name", "count"],
            rows=[
                {"name": 205, "count": 50},
                {"name": 1448, "count": 25},
            ],
        )
        assert len(f) == 2
        assert all(isinstance(r["name"], int) for r in f)


class TestMetricFrameFilter:
    @pytest.fixture
    def frame(self) -> Frame:
        return Frame(
            columns=["name", "count", "status"],
            rows=[
                {"name": "alpha", "count": 10, "status": "up"},
                {"name": "beta", "count": 20, "status": "down"},
                {"name": "gamma", "count": 30, "status": "up"},
                {"name": "delta", "count": 5, "status": "down"},
            ],
        )

    def test_filter_eq(self, frame: Frame) -> None:
        result = frame.filter("status", "==", "up")
        assert len(result) == 2
        assert all(r["status"] == "up" for r in result)

    def test_filter_ne(self, frame: Frame) -> None:
        result = frame.filter("status", "!=", "up")
        assert len(result) == 2

    def test_filter_gt(self, frame: Frame) -> None:
        result = frame.filter("count", ">", 10)
        assert len(result) == 2

    def test_filter_in(self, frame: Frame) -> None:
        result = frame.filter("name", "in", ["alpha", "delta"])
        assert len(result) == 2
        names = {r["name"] for r in result}
        assert names == {"alpha", "delta"}

    def test_filter_not_in(self, frame: Frame) -> None:
        result = frame.filter("name", "not_in", ["alpha"])
        assert len(result) == 3

    def test_filter_contains(self, frame: Frame) -> None:
        result = frame.filter("name", "contains", "lph")
        assert len(result) == 1  # alpha

    def test_filter_is_null(self) -> None:
        f = Frame(columns=["a"], rows=[{"a": 1}, {"a": None}])
        assert len(f.filter("a", "is_null", None)) == 1
        assert len(f.filter("a", "is_not_null", None)) == 1

    def test_filter_unknown_operator(self, frame: Frame) -> None:
        with pytest.raises(ValueError, match="Unknown operator"):
            _ = frame.filter("count", "~", 5)

    def test_filter_returns_new_frame(self, frame: Frame) -> None:
        result = frame.filter("count", "==", 10)
        assert len(frame) == 4
        assert len(result) == 1


class TestMetricFrameGroupBy:
    def test_group_by_count(self) -> None:
        f = Frame(
            columns=["cat", "val"],
            rows=[
                {"cat": "A", "val": 10},
                {"cat": "A", "val": 20},
                {"cat": "B", "val": 30},
            ],
        )
        result = f.group_by("cat").agg(count="n")
        result = result.sort("cat")
        assert len(result) == 2
        assert result.rows[0]["cat"] == "A"
        assert result.rows[0]["n"] == 2
        assert result.rows[1]["n"] == 1

    def test_group_by_sum(self) -> None:
        f = Frame(
            columns=["cat", "val"],
            rows=[
                {"cat": "A", "val": 10},
                {"cat": "A", "val": 20},
                {"cat": "B", "val": 30},
            ],
        )
        result = f.group_by("cat").agg(sum_="val")
        result = result.sort("cat")
        assert result.rows[0]["val_sum"] == 30
        assert result.rows[1]["val_sum"] == 30

    def test_group_by_multiple_keys(self) -> None:
        f = Frame(
            columns=["a", "b", "v"],
            rows=[
                {"a": "X", "b": 1, "v": 10},
                {"a": "X", "b": 1, "v": 20},
                {"a": "X", "b": 2, "v": 30},
            ],
        )
        result = f.group_by(["a", "b"]).agg(count="n")
        assert len(result) == 2

    def test_group_by_with_polars_expr(self) -> None:
        f = Frame(
            columns=["cat", "val"],
            rows=[
                {"cat": "A", "val": 10},
                {"cat": "A", "val": 20},
            ],
        )
        result = f.group_by("cat").agg(pl.col("val").max().alias("val_max"))
        assert result.rows[0]["val_max"] == 20


class TestMetricFrameTopN:
    def test_top_n(self) -> None:
        f = Frame(
            columns=["name", "count"],
            rows=[
                {"name": "a", "count": 1},
                {"name": "b", "count": 3},
                {"name": "c", "count": 2},
            ],
        )
        result = f.top_n(2, by="count", descending=True)
        assert len(result) == 2
        assert result.rows[0]["count"] == 3
        assert result.rows[1]["count"] == 2

    def test_top_n_ascending(self) -> None:
        f = Frame(
            columns=["name", "count"],
            rows=[
                {"name": "a", "count": 1},
                {"name": "b", "count": 3},
                {"name": "c", "count": 2},
            ],
        )
        result = f.top_n(1, by="count", descending=False)
        assert result.rows[0]["count"] == 1


class TestMetricFrameSort:
    def test_sort_ascending(self) -> None:
        f = Frame(columns=["v"], rows=[{"v": 3}, {"v": 1}, {"v": 2}])
        result = f.sort("v")
        assert [r["v"] for r in result] == [1, 2, 3]

    def test_sort_descending(self) -> None:
        f = Frame(columns=["v"], rows=[{"v": 3}, {"v": 1}, {"v": 2}])
        result = f.sort("v", descending=True)
        assert [r["v"] for r in result] == [3, 2, 1]


class TestMetricFrameSelectDrop:
    def test_select(self) -> None:
        f = Frame(columns=["a", "b", "c"], rows=[{"a": 1, "b": 2, "c": 3}])
        result = f.select(["a", "c"])
        assert result.columns == ["a", "c"]

    def test_drop(self) -> None:
        f = Frame(columns=["a", "b", "c"], rows=[{"a": 1, "b": 2, "c": 3}])
        result = f.drop(["b"])
        assert result.columns == ["a", "c"]


class TestMetricFrameExport:
    def test_to_polars(self) -> None:
        f = Frame(columns=["a"], rows=[{"a": 1}])
        df = f.to_polars()
        assert isinstance(df, pl.DataFrame)
        assert df.shape == (1, 1)

    def test_to_dict(self) -> None:
        f = Frame(columns=["a"], rows=[{"a": i} for i in range(100)])
        d = cast("dict[str, object]", f.to_dict(max_rows=10))
        assert d["total_rows"] == 100
        assert d["truncated"] is True
        assert d["showing"] == 10
        assert len(cast("list[object]", d["rows"])) == 10
        assert "schema" in d

    def test_to_dict_round_trips_as_strict_json(self) -> None:
        timestamp = datetime(2026, 1, 1, 12, 30, tzinfo=ZoneInfo("Etc/GMT+6"))
        identifier = UUID("00000000-0000-0000-0000-000000000001")
        native = pl.DataFrame(
            {
                "timestamp": [timestamp, None],
                "date": [date(2026, 1, 1), None],
                "time": [time(12, 30), None],
                "duration": [timedelta(seconds=30), None],
                "id": pl.Series([identifier, None], dtype=pl.Object),
                "rx": [float("nan"), 7.0],
                "nested": [{"tx": [float("inf"), float("-inf"), None]}, None],
            }
        )
        frame = Frame.from_polars(native)

        exported = json.loads(json.dumps(frame.to_dict(max_rows=1), allow_nan=False))

        assert exported == {
            "columns": ["timestamp", "date", "time", "duration", "id", "rx", "nested"],
            "rows": [
                {
                    "timestamp": "2026-01-01T12:30:00-06:00",
                    "date": "2026-01-01",
                    "time": "12:30:00",
                    "duration": "PT30S",
                    "id": "00000000-0000-0000-0000-000000000001",
                    "rx": None,
                    "nested": {"tx": [None, None, None]},
                }
            ],
            "schema": {name: str(dtype) for name, dtype in native.schema.items()},
            "total_rows": 2,
            "truncated": True,
            "showing": 1,
        }
        assert frame.rows[0]["timestamp"] == timestamp
        assert frame.rows[0]["id"] == identifier
        assert frame.to_polars() is native

        empty = json.loads(json.dumps(frame.head(0).to_dict(), allow_nan=False))
        assert empty == {
            "columns": exported["columns"],
            "rows": [],
            "schema": exported["schema"],
            "total_rows": 0,
        }

    def test_to_dict_handles_nonfinite_decimals_inside_object_columns(self) -> None:
        positive_inf = Decimal("Infinity")
        negative_inf = Decimal("-Infinity")
        nan = Decimal("NaN")
        finite = Decimal("123.4500")
        native = pl.DataFrame(
            {
                "decimal": pl.Series([positive_inf, finite], dtype=pl.Object),
                "details": pl.Series(
                    [{"nested": [nan, (negative_inf, finite)]}, None],
                    dtype=pl.Object,
                ),
            }
        )
        frame = Frame.from_polars(native)

        exported = json.loads(json.dumps(frame.to_dict(), allow_nan=False))

        assert exported["rows"] == [
            {"decimal": None, "details": {"nested": [None, [None, "123.4500"]]}},
            {"decimal": "123.4500", "details": None},
        ]
        assert frame.rows[0]["decimal"] == positive_inf
        assert frame.rows[0]["details"]["nested"][0].is_nan()
        assert frame.rows[1]["decimal"] == finite
        assert frame.to_polars() is native

    def test_to_dict_no_truncation(self) -> None:
        f = Frame(columns=["a"], rows=[{"a": 1}])
        d = f.to_dict()
        assert d["total_rows"] == 1
        assert "truncated" not in d


class TestMetricFrameImmutability:
    def test_operations_return_new_frames(self) -> None:
        f = Frame(columns=["a"], rows=[{"a": 1}, {"a": 2}, {"a": 3}])
        filtered = f.filter("a", ">", 1)
        sorted_ = f.sort("a", descending=True)
        top = f.top_n(1, by="a")
        assert len(f) == 3
        assert len(filtered) == 2
        assert len(sorted_) == 3
        assert len(top) == 1


class TestOtherBucketFiltering:
    def test_items_to_frame_keeps_real_other(self) -> None:
        items = [
            EdgeDestMetricsItem(name="chat", bytes_rx=100, bytes_tx=200),
            EdgeDestMetricsItem(name="other", bytes_rx=50, bytes_tx=75),
            EdgeDestMetricsItem(name="mail", bytes_rx=10, bytes_tx=20),
        ]
        start = datetime(2026, 1, 1, tzinfo=UTC)
        ctx = FlowContext(
            enterprise_id=1,
            edge_id=2,
            interval=align_interval(
                ApiInterval(start=start, end=start + timedelta(days=1))
            ),
            source=Source(method="get_edge_flow_metrics", params={}),
            vantage=Vantage(entity="edge", id=2),
        )
        frame = edge_flow_totals_frame(
            items,
            FlowGroupBy.DEST_DOMAIN,
            None,
            ctx=ctx,
            names=Names(ids=None, apps=None, segments=None),
        )
        assert [r["dest_domain"] for r in frame] == ["chat", "other", "mail"]
        assert frame.meta is not None
        assert frame.meta.others is None

    def test_denormalize_timeseries_drops_last_other(self) -> None:
        items = [
            {
                "name": "app1",
                "series": [
                    {
                        "metric": "bytesRx",
                        "start_time": 1700000000000,
                        "tick_interval": 300000,
                        "data": [1, 2],
                    },
                ],
            },
            {
                "name": "other",
                "series": [
                    {
                        "metric": "bytesRx",
                        "start_time": 1700000000000,
                        "tick_interval": 300000,
                        "data": [9, 9],
                    },
                ],
            },
        ]
        frame = denormalize_timeseries(items, "name", drop_synthetic_other=True)
        assert [row["name"] for row in frame] == ["app1", "app1"]


T0 = datetime(2026, 1, 1, tzinfo=UTC)
T1 = datetime(2026, 1, 2, tzinfo=UTC)

LINK_COLUMNS = [
    Col(ColumnMeta(name="enterprise_id", role="id"), pl.Int64),
    Col(ColumnMeta(name="edge_id", role="id"), pl.Int64),
    Col(ColumnMeta(name="link_id", role="id"), pl.Utf8),
    Col(ColumnMeta(name="link_name", role="label"), pl.Utf8),
    Col(ColumnMeta(name="bytes_rx", role="measure", unit="bytes", agg="sum"), pl.Int64),
]
LINK_ROWS = [
    {
        "enterprise_id": 1,
        "edge_id": 10,
        "link_id": "a",
        "link_name": "A",
        "bytes_rx": 5,
    },
    {
        "enterprise_id": 1,
        "edge_id": 10,
        "link_id": "b",
        "link_name": "B",
        "bytes_rx": 7,
    },
    {
        "enterprise_id": 1,
        "edge_id": 11,
        "link_id": "c",
        "link_name": "C",
        "bytes_rx": 1,
    },
]


def _links(rows: list[dict[str, object]] | None = None) -> Frame:
    return declared_frame(
        LINK_ROWS if rows is None else rows,
        LINK_COLUMNS,
        kind="totals",
        entity="link",
        grain=["enterprise_id", "edge_id", "link_id"],
        interval_start=T0,
        interval_end=T1,
        source={"method": "monitoring/getX", "params": {}},
    )


def _meta(frame: Frame) -> FrameMeta:
    assert frame.meta is not None
    return frame.meta


class TestDeclaredFrame:
    def test_declared_frame_types_do_not_depend_on_rows(self) -> None:
        empty = _links([])
        nulls = _links([{}, {}])
        full = _links()
        assert empty.to_polars().schema == full.to_polars().schema
        assert nulls.to_polars().schema == full.to_polars().schema
        assert len(empty) == 0
        assert nulls.rows[0]["link_name"] is None

    def test_offset_datetime_stored_as_utc_instant(self) -> None:
        plus5 = timezone(timedelta(hours=5))
        frame = declared_frame(
            [{"ts": datetime(2026, 1, 1, 5, tzinfo=plus5)}],
            [Col(ColumnMeta(name="ts", role="time"), pl.Datetime("us", "UTC"))],
            kind="series",
            entity="edge",
            grain=["ts"],
            interval_start=T0,
            interval_end=T1,
            bucket_s=300,
            source={"method": "m", "params": {}},
        )
        assert frame.rows == [{"ts": datetime(2026, 1, 1, 0, tzinfo=UTC)}]
        assert frame.to_polars().schema["ts"] == pl.Datetime("us", "UTC")

    def test_naive_datetime_is_refused_naming_the_column(self) -> None:
        with pytest.raises(ValueError, match="ts"):
            declared_frame(
                [{"ts": datetime(2026, 1, 1, 5)}],  # noqa: DTZ001  # naive on purpose
                [Col(ColumnMeta(name="ts", role="time"), pl.Datetime("us", "UTC"))],
                kind="series",
                entity="edge",
                grain=["ts"],
                interval_start=T0,
                interval_end=T1,
                bucket_s=300,
                source={"method": "m", "params": {}},
            )

    def test_misspelled_meta_keyword_is_refused(self) -> None:
        with pytest.raises(TypeError, match="other"):
            declared_frame(
                LINK_ROWS,
                LINK_COLUMNS,
                kind="totals",
                entity="link",
                grain=["enterprise_id", "edge_id", "link_id"],
                interval_start=T0,
                interval_end=T1,
                source={"method": "monitoring/getX", "params": {}},
                other={"Others": {}},
            )

    def test_meta_must_name_the_frame_columns(self) -> None:
        meta = _meta(_links())
        df = _links().to_polars()
        with pytest.raises(ValueError, match="but the table has"):
            Frame.from_polars(df.drop("link_name"), meta)
        with pytest.raises(ValueError, match="but the table has"):
            Frame.from_polars(df.select(reversed(df.columns)), meta)
        with pytest.raises(ValueError, match="but the table has"):
            Frame(columns=["a"], rows=[{"a": 1}], meta=meta)
        assert Frame.from_polars(df, meta).meta == meta

    def test_to_dict_includes_meta(self) -> None:
        d = _links().to_dict()
        assert d["meta"]["format"] == "pyvelo.frame/1"
        assert [c["name"] for c in d["meta"]["columns"]] == _links().columns
        assert "meta" not in Frame(columns=["a"], rows=[]).to_dict()

    def test_frames_without_meta_stay_without(self) -> None:
        f = Frame(columns=["a"], rows=[{"a": 1}])
        assert f.filter("a", "==", 1).meta is None
        assert f.select(["a"]).meta is None
        assert f.group_by("a").agg(count="n").meta is None


class TestMetaThroughOperations:
    def test_filter_then_select_keeps_meta_for_selected_columns(self) -> None:
        frame = _links().filter("edge_id", "==", 10).select(["link_id", "link_name"])
        meta = _meta(frame)
        assert [c.name for c in meta.columns] == frame.columns
        assert meta.column("link_name").role == "label"

    def test_sort_head_tail_top_n_keep_meta(self) -> None:
        frame = _links()
        for result in (
            frame.sort("bytes_rx"),
            frame.head(2),
            frame.tail(2),
            frame.top_n(2, by="bytes_rx"),
        ):
            assert result.meta == frame.meta

    def test_select_without_grain_column_empties_grain(self) -> None:
        meta = _meta(_links().select(["link_name", "bytes_rx"]))
        assert meta.grain == []
        assert "pruned" in meta.warnings

    def test_drop_prunes_meta(self) -> None:
        frame = _links().drop(["link_name"])
        assert [c.name for c in _meta(frame).columns] == frame.columns


class TestGroupByMeta:
    def test_group_by_agg_carries_role_and_unit(self) -> None:
        frame = (
            _links()
            .group_by(["enterprise_id", "edge_id"])
            .agg(sum_="bytes_rx", count="links")
        )
        meta = _meta(frame)
        assert [c.name for c in meta.columns] == frame.columns
        assert meta.grain == ["enterprise_id", "edge_id"]
        assert meta.entity == "group"
        assert meta.kind == "totals"
        assert meta.column("bytes_rx_sum").unit == "bytes"
        assert meta.column("bytes_rx_sum").agg == "sum"
        assert meta.column("bytes_rx_sum").stat == "sum"
        assert meta.column("links").unit == "count"
        assert meta.column("links").agg == "sum"
        assert meta.column("enterprise_id").role == "id"
        assert "pruned" in meta.warnings
        assert "grouped by enterprise_id, edge_id" in meta.warnings

    def test_group_by_functions_and_expressions(self) -> None:
        frame = (
            _links()
            .group_by("edge_id")
            .agg(
                pl.col("link_name").first().alias("first_link"),
                mean="bytes_rx",
                min_="bytes_rx",
                max_="bytes_rx",
            )
        )
        meta = _meta(frame)
        assert meta.column("bytes_rx_mean").agg == "none"
        assert meta.column("bytes_rx_min").agg == "min"
        assert meta.column("bytes_rx_max").agg == "max"
        assert meta.column("bytes_rx_mean").unit == "bytes"
        assert meta.column("first_link").role == "attribute"
        assert meta.column("first_link").agg == "none"

    def test_sum_of_a_non_summing_column_does_not_sum_further(self) -> None:
        columns = [
            Col(ColumnMeta(name="k", role="id"), pl.Int64),
            Col(ColumnMeta(name="lat", role="measure", unit="ms"), pl.Float64),
        ]
        frame = declared_frame(
            [{"k": 1, "lat": 2.0}],
            columns,
            kind="snapshot",
            entity="edge",
            grain=["k"],
            as_of=T1,
            source={"method": "m", "params": {}},
        )
        assert (
            _meta(frame.group_by("k").agg(sum_="lat")).column("lat_sum").agg == "none"
        )

    def test_sum_over_a_coarser_grain_column_is_not_summable(self) -> None:
        columns = [
            Col(ColumnMeta(name="link_id", role="id"), pl.Utf8),
            Col(ColumnMeta(name="kind", role="dimension"), pl.Utf8),
            Col(
                ColumnMeta(
                    name="up_s",
                    role="measure",
                    unit="s",
                    agg="sum",
                    defined_at=["link_id"],
                ),
                pl.Int64,
            ),
        ]
        frame = declared_frame(
            [
                {"link_id": "a", "kind": "x", "up_s": 9},
                {"link_id": "a", "kind": "y", "up_s": 9},
            ],
            columns,
            kind="totals",
            entity="link",
            grain=["link_id", "kind"],
            interval_start=T0,
            interval_end=T1,
            source={"method": "m", "params": {}},
        )
        meta = _meta(frame.group_by("link_id").agg(sum_="up_s"))
        assert meta.column("up_s_sum").agg == "none"
        assert "up_s_sum double-counts up_s, defined at link_id" in meta.warnings

    def test_unknown_aggregate_column_raises_the_polars_error(self) -> None:
        plain = Frame(columns=["a", "b"], rows=[{"a": 1, "b": 2}])
        with pytest.raises(pl.exceptions.ColumnNotFoundError):
            plain.group_by("a").agg(sum_="nope")
        with pytest.raises(pl.exceptions.ColumnNotFoundError):
            _links().group_by("edge_id").agg(sum_="nope")

    def test_series_grouped_with_and_without_ts(self) -> None:
        columns = [
            Col(ColumnMeta(name="edge_id", role="id"), pl.Int64),
            Col(ColumnMeta(name="ts", role="time"), pl.Datetime("us", "UTC")),
            Col(
                ColumnMeta(name="b", role="measure", unit="bytes", agg="sum"), pl.Int64
            ),
        ]
        series = declared_frame(
            [{"edge_id": 1, "ts": T0, "b": 1}, {"edge_id": 1, "ts": T1, "b": 2}],
            columns,
            kind="series",
            entity="edge",
            grain=["edge_id", "ts"],
            interval_start=T0,
            interval_end=T1,
            bucket_s=300,
            source={"method": "m", "params": {}},
        )
        by_ts = _meta(series.group_by("ts").agg(sum_="b"))
        assert (by_ts.kind, by_ts.bucket_s, by_ts.grain) == ("series", 300, ["ts"])
        totals = _meta(series.group_by("edge_id").agg(sum_="b"))
        assert (totals.kind, totals.bucket_s) == ("totals", None)
        assert FrameMeta.model_validate_json(totals.model_dump_json()) == totals


def _named_frame() -> Frame:
    return declared_frame(
        [{"edge_name": "a"}],
        [
            Col(
                ColumnMeta(
                    name="edge_name", role="label", display=Display(name="Edge")
                ),
                pl.Utf8,
            )
        ],
        kind="snapshot",
        entity="edge",
        grain=[],
        as_of=datetime(2026, 1, 1, tzinfo=UTC),
        source=Source(method="m", params={}),
    )


def test_to_dict_leaves_display_out_by_default() -> None:
    d = _named_frame().to_dict()
    assert all("display" not in c for c in d["meta"]["columns"])


def test_to_dict_includes_display_when_asked() -> None:
    d = _named_frame().to_dict(include_display=True)
    assert d["meta"]["columns"][0]["display"] == {"name": "Edge"}


def test_to_dict_with_display_on_a_frame_without_meta() -> None:
    assert "meta" not in Frame.from_polars(pl.DataFrame({"a": [1]})).to_dict(
        include_display=True
    )
