from datetime import UTC, datetime, timedelta
from typing import Any

from pyvelo.client.enums.monitoring import DegradationViewBy
from pyvelo.client.schemas.monitoring import (
    GetLinkDegradationSummaryResult,
    GetLinkFlapSummaryResult,
)
from pyvelo.frames._buckets import INTERVAL_CUT, INTERVAL_WIDENED, Bucket, BucketGrid
from pyvelo.frames._link_insights import (
    DEGRADATION_COLUMNS,
    InsightsContext,
    SummaryRows,
    degradation_summary_rows,
    flap_summary_rows,
)
from pyvelo.frames._link_insights_series import (
    FOLDED,
    MAX_LIMIT,
    NARROWED,
    ZERO_FILLED,
    chosen_items,
    series_frame,
)
from pyvelo.frames.frame import Frame
from pyvelo.frames.meta import FrameMeta, Source

OTHERS = "00000000-0000-0000-0000-000000000000"
T0 = datetime(2026, 12, 1, tzinfo=UTC)
DAY = timedelta(days=1)
LINK, EDGE = DegradationViewBy.LINK, DegradationViewBy.EDGE
ZERO = [c.name for c in DEGRADATION_COLUMNS["before"]]
E1 = "e0000001-0001-4000-8000-000000000001"
E2 = "e0000001-0001-4000-8000-000000000002"
E3 = "e0000001-0001-4000-8000-000000000003"
L1 = "00000003-0001-4000-8000-000000000001"
L2 = "00000003-0001-4000-8000-000000000002"
B0 = Bucket(T0, T0 + DAY)
B1 = Bucket(T0 + DAY, T0 + 2 * DAY)
CTX = InsightsContext(
    enterprise_id=1,
    interval_start=T0,
    interval_end=T0 + 2 * DAY,
    source=Source(method="link_insights_series", params={}),
    ids=None,
)


def _grid(
    buckets: tuple[Bucket, ...] = (B0, B1),
    *,
    widened: bool = False,
    cut: bool = False,
    bucket: timedelta = DAY,
) -> BucketGrid:
    return BucketGrid(buckets[0].start, buckets[-1].end, buckets, widened, cut, bucket)


def _edge(key: str | None, name: str, total: float, links: int = 2) -> dict[str, Any]:
    return {
        "edgeLogicalId": key,
        "edgeName": name,
        "detail": {"numLinks": links, "numDegradedLinks": 1},
        "degradation": {"totalMinutes": total, "fairMinutes": total},
    }


def _edges(*items: dict[str, Any]) -> SummaryRows:
    result = GetLinkDegradationSummaryResult.model_validate({"data": list(items)})
    return degradation_summary_rows(result, EDGE, ["before"], CTX)


def _link(key: str, name: str, flaps: int) -> dict[str, Any]:
    return {"linkLogicalId": key, "edgeLogicalId": E1, "linkName": name,
            "edgeName": "edge-1", "totalFlaps": flaps, "isOther": False}  # fmt: skip


def _links(*items: dict[str, Any]) -> SummaryRows:
    result = GetLinkFlapSummaryResult.model_validate({"data": list(items)})
    return flap_summary_rows(result, LINK, CTX)


RANKING = _edges(
    _edge(E1, "edge-1", 50),
    _edge(E2, "edge-2", 40),
    _edge(OTHERS, "Others Avg", 5),
)


def _meta(frame: Frame) -> FrameMeta:
    assert frame.meta is not None
    return frame.meta


def _rows(
    frame: Frame, key: str, column: str = "edge_logical_id"
) -> list[dict[str, Any]]:
    return [r for r in frame.rows if r[column] == key]


def _row(frame: Frame, *, ts: datetime, key: str) -> dict[str, Any]:
    (row,) = [r for r in _rows(frame, key) if r["ts"] == ts]
    return row


def _edge_series(
    buckets: list[tuple[Bucket, SummaryRows]], grid: BucketGrid | None = None
) -> Frame:
    return series_frame(
        RANKING,
        buckets,
        EDGE,
        chosen=chosen_items(RANKING, EDGE),
        zero_columns=frozenset(ZERO),
        grid=grid or _grid(),
        ctx=CTX,
    )


def test_missing_item_gets_a_zero_row_with_null_counts() -> None:
    both = _edges(_edge(E1, "edge-1", 10), _edge(E2, "edge-2", 5))
    first_only = _edges(_edge(E1, "edge-1", 7))
    frame = _edge_series([(B0, both), (B1, first_only)])
    row = _row(frame, ts=B1.start, key=E2)
    assert row["degradation_min_before_total"] == 0
    assert row["num_links"] is None
    assert row["edge_name"] == "edge-2"
    assert row["rank"] == 2
    assert _row(frame, ts=B0.start, key=E2)["num_links"] == 2
    assert ZERO_FILLED in _meta(frame).warnings


def test_no_zero_warning_when_every_item_has_rows() -> None:
    both = _edges(_edge(E1, "edge-1", 10), _edge(E2, "edge-2", 5))
    frame = _edge_series([(B0, both), (B1, both)])
    assert ZERO_FILLED not in _meta(frame).warnings
    assert len(frame.rows) == 4


def test_rank_comes_from_the_ranking() -> None:
    swapped = _edges(_edge(E2, "edge-2", 30), _edge(E1, "edge-1", 1))
    frame = _edge_series([(B0, swapped), (B1, swapped)])
    assert _row(frame, ts=B0.start, key=E2)["rank"] == 2
    assert [(r["ts"], r["edge_logical_id"]) for r in frame.rows] == [
        (B0.start, E1),
        (B0.start, E2),
        (B1.start, E1),
        (B1.start, E2),
    ]


def test_split_rows_kept_and_share_the_first_rank() -> None:
    ranking = _links(
        _link(L1, "isp-a", 9), _link(L2, "isp-b", 5), _link(L1, "isp-c", 2)
    )
    bucket = _links(_link(L1, "isp-a", 1), _link(L1, "isp-c", 1))
    frame = series_frame(
        ranking,
        [(B0, bucket)],
        LINK,
        chosen=chosen_items(ranking, LINK),
        zero_columns=frozenset({"total_flaps"}),
        grid=_grid((B0,)),
        ctx=CTX,
    )
    rows = _rows(frame, L1, "link_internal_id")
    assert [(r["link_name"], r["rank"]) for r in rows] == [("isp-a", 1), ("isp-c", 1)]
    (filled,) = _rows(frame, L2, "link_internal_id")
    assert (filled["total_flaps"], filled["rank"]) == (0, 2)
    assert any(L1 in w and "2 rows" in w for w in _meta(frame).warnings)


def test_unchosen_rows_dropped_with_a_warning() -> None:
    rows = _edges(
        _edge(E1, "edge-1", 1), _edge(E2, "edge-2", 1), _edge(E3, "edge-3", 1)
    )
    frame = _edge_series([(B0, rows), (B1, rows)])
    assert _rows(frame, E3) == []
    warnings = _meta(frame).warnings
    assert (
        "bucket 2026-12-01T00:00Z: 1 rows outside the chosen items dropped" in warnings
    )
    assert (
        "bucket 2026-12-02T00:00Z: 1 rows outside the chosen items dropped" in warnings
    )


def test_bucket_with_others_leaves_missing_items_null() -> None:
    folded = _edges(_edge(E1, "edge-1", 9), _edge(OTHERS, "Others Avg", 3))
    complete = _edges(_edge(E1, "edge-1", 1), _edge(E2, "edge-2", 1))
    frame = _edge_series([(B0, folded), (B1, complete)])
    row = _row(frame, ts=B0.start, key=E2)
    assert row["degradation_min_before_total"] is None
    assert row["rank"] == 2
    warnings = _meta(frame).warnings
    assert FOLDED in warnings
    assert ZERO_FILLED not in warnings


def test_full_bucket_without_others_is_not_called_cut() -> None:
    keys = [f"e0000001-0001-4000-8000-{n:012d}" for n in range(1, MAX_LIMIT + 1)]
    full = _edges(*(_edge(k, f"edge-{n}", 1) for n, k in enumerate(keys, start=1)))
    frame = series_frame(full, [(B0, full)], EDGE, chosen=chosen_items(full, EDGE),
                         zero_columns=frozenset(ZERO), grid=_grid((B0,)),
                         ctx=CTX)  # fmt: skip
    assert len(frame.rows) == MAX_LIMIT
    assert _meta(frame).warnings == [
        NARROWED.format(key="edge_logical_id", count=MAX_LIMIT)
    ]


def test_counts_cannot_be_summed_over_time() -> None:
    meta = _meta(_edge_series([(B0, RANKING)]))
    assert meta.column("num_links").agg == "none"
    assert meta.column("num_degraded_links").agg == "none"
    assert meta.column("degradation_min_before_total").agg == "sum"


def test_series_meta() -> None:
    frame = _edge_series([(B0, RANKING), (B1, RANKING)], _grid(widened=True, cut=True))
    meta = _meta(frame)
    assert (meta.kind, meta.grain[0], meta.bucket_s) == ("series", "ts", 86400)
    assert meta.grain[1:] == list(RANKING.grain)
    assert frame.columns[:2] == ["ts", "bucket_end"]
    assert (meta.entity, meta.enterprise_id) == ("edge", 1)
    assert (meta.interval_start, meta.interval_end) == (B0.start, B1.end)
    assert meta.others == RANKING.others
    assert meta.others is not None
    assert meta.warnings[:2] == [INTERVAL_WIDENED, INTERVAL_CUT]
    assert "interval as requested" not in meta.warnings
    sixth = _edge_series([(B0, RANKING)], _grid(bucket=timedelta(hours=6)))
    assert _meta(sixth).bucket_s == 21600


def test_bucket_warnings_appear_once() -> None:
    split = _edges(_edge(E1, "edge-1", 1), _edge(E1, "edge-one", 1))
    frame = _edge_series([(B0, split), (B1, split)])
    split_warnings = [w for w in _meta(frame).warnings if E1 in w]
    assert len(split_warnings) == 1


def test_bucket_end_shows_a_short_last_bucket() -> None:
    short = Bucket(B1.start, B1.start + timedelta(hours=5))
    frame = _edge_series([(B0, RANKING), (short, RANKING)], _grid((B0, short)))
    assert _row(frame, ts=B0.start, key=E1)["bucket_end"] == B0.end
    assert _row(frame, ts=short.start, key=E1)["bucket_end"] == short.end
    assert _meta(frame).column("bucket_end").agg == "none"


def test_unusable_keys_left_out_with_a_warning() -> None:
    ranking = _edges(
        _edge(E1, "edge-1", 9),
        _edge(OTHERS, "edge-z", 8),
        _edge("", "edge-e", 7),
        _edge(None, "edge-n", 6),
        _edge(E1, "edge-one", 5),
    )
    chosen = chosen_items(ranking, EDGE)
    assert chosen.keys == [E1]
    assert chosen.rows[E1]["edge_name"] == "edge-1"
    assert chosen.warnings == tuple(
        f"edge {name} left out: the VCO gave it no key to filter on"
        for name in ("edge-z", "edge-e", "edge-n")
    )
    frame = series_frame(
        ranking,
        [(B0, ranking)],
        EDGE,
        chosen=chosen,
        zero_columns=frozenset(ZERO),
        grid=_grid((B0,)),
        ctx=CTX,
    )
    assert {r["edge_logical_id"] for r in frame.rows} == {E1}
    assert set(chosen.warnings) <= set(_meta(frame).warnings)
    assert ZERO_FILLED not in _meta(frame).warnings


def test_narrowing_recorded_when_buckets_were_read() -> None:
    frame = _edge_series([(B0, RANKING)])
    expected = NARROWED.format(key="edge_logical_id", count=2)
    assert expected in _meta(frame).warnings
