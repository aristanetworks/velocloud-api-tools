from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from pyvelo.core import ApiInterval
from pyvelo.frames._buckets import Bucket, BucketGrid, bucket_grid


def _t(text: str) -> datetime:
    return datetime.fromisoformat(text).astimezone(UTC)


def _iv(start: str, end: str) -> ApiInterval:
    return ApiInterval(start=_t(start), end=_t(end))


NOW = _t("2027-06-01T00:00Z")


def _grid(
    interval: ApiInterval, bucket: timedelta, tz: str, now: datetime = NOW
) -> BucketGrid:
    return bucket_grid(interval, bucket, tz, now=now)


def test_grid_carries_its_bucket() -> None:
    grid = _grid(
        _iv("2026-12-01T00:00Z", "2026-12-02T00:00Z"), timedelta(hours=6), "UTC"
    )
    assert grid.bucket == timedelta(hours=6)


def test_utc_days() -> None:
    grid = _grid(
        _iv("2026-12-01T00:00Z", "2026-12-08T00:00Z"), timedelta(days=1), "UTC"
    )
    assert len(grid.buckets) == 7
    assert grid.buckets[0] == Bucket(_t("2026-12-01T00:00Z"), _t("2026-12-02T00:00Z"))
    assert not grid.widened
    assert not grid.cut


def test_chicago_days_across_dst() -> None:
    grid = _grid(
        _iv("2026-03-07T06:00Z", "2026-03-10T05:00Z"),
        timedelta(days=1),
        "America/Chicago",
    )
    assert [b.end - b.start for b in grid.buckets] == [
        timedelta(hours=24),
        timedelta(hours=23),
        timedelta(hours=24),
    ]


def test_chicago_day_of_fall_back_is_25_hours() -> None:
    grid = _grid(
        _iv("2026-10-31T05:00Z", "2026-11-03T06:00Z"),
        timedelta(days=1),
        "America/Chicago",
    )
    assert [b.end - b.start for b in grid.buckets] == [
        timedelta(hours=24),
        timedelta(hours=25),
        timedelta(hours=24),
    ]


def test_six_hour_buckets_on_a_dst_day_follow_the_wall_clock() -> None:
    grid = _grid(
        _iv("2026-11-01T05:00Z", "2026-11-02T06:00Z"),
        timedelta(hours=6),
        "America/Chicago",
    )
    assert [b.end - b.start for b in grid.buckets] == [
        timedelta(hours=h) for h in (7, 6, 6, 6)
    ]


def test_short_first_and_last_buckets() -> None:
    grid = _grid(
        _iv("2026-12-01T15:00Z", "2026-12-03T09:00Z"), timedelta(days=1), "UTC"
    )
    assert grid.buckets[0] == Bucket(_t("2026-12-01T15:00Z"), _t("2026-12-02T00:00Z"))
    assert grid.buckets[-1] == Bucket(_t("2026-12-03T00:00Z"), _t("2026-12-03T09:00Z"))


def test_multi_day_buckets_count_from_the_local_midnight_before_the_start() -> None:
    grid = _grid(
        _iv("2026-12-01T12:00Z", "2026-12-15T00:00Z"), timedelta(days=7), "UTC"
    )
    assert [b.start for b in grid.buckets] == [
        _t("2026-12-01T12:00Z"),
        _t("2026-12-08T00:00Z"),
    ]


def test_widened_to_whole_hours() -> None:
    grid = _grid(
        _iv("2026-12-01T00:17Z", "2026-12-02T00:17Z"), timedelta(days=1), "UTC"
    )
    assert (grid.start, grid.end, grid.widened) == (
        _t("2026-12-01T00:00Z"),
        _t("2026-12-02T01:00Z"),
        True,
    )


def test_zone_off_the_hour_refused() -> None:
    with pytest.raises(ValueError, match=r"^tz:"):
        _grid(
            _iv("2026-04-01T00:00Z", "2026-04-10T00:00Z"),
            timedelta(days=1),
            "Asia/Kolkata",
        )


def test_half_hour_dst_zone_accepted_inside_dst() -> None:
    grid = _grid(
        _iv("2026-12-01T00:00Z", "2026-12-03T00:00Z"),
        timedelta(days=1),
        "Australia/Lord_Howe",
    )
    assert [b.start for b in grid.buckets] == [
        _t("2026-12-01T00:00Z"),
        _t("2026-12-01T13:00Z"),
        _t("2026-12-02T13:00Z"),
    ]


def test_half_hour_dst_zone_refused_across_its_change() -> None:
    with pytest.raises(ValueError, match=r"^tz:"):
        _grid(
            _iv("2026-04-01T00:00Z", "2026-04-10T00:00Z"),
            timedelta(days=1),
            "Australia/Lord_Howe",
        )


def test_hourly_spring_forward_has_no_empty_bucket() -> None:
    grid = _grid(
        _iv("2026-03-08T06:00Z", "2026-03-08T11:00Z"),
        timedelta(hours=1),
        "America/Chicago",
    )
    assert [b.end - b.start for b in grid.buckets] == [timedelta(hours=1)] * 5


def test_hourly_fall_back_gives_one_two_hour_bucket() -> None:
    grid = _grid(
        _iv("2026-11-01T05:00Z", "2026-11-01T09:00Z"),
        timedelta(hours=1),
        "America/Chicago",
    )
    assert grid.buckets == (
        Bucket(_t("2026-11-01T05:00Z"), _t("2026-11-01T06:00Z")),
        Bucket(_t("2026-11-01T06:00Z"), _t("2026-11-01T08:00Z")),
        Bucket(_t("2026-11-01T08:00Z"), _t("2026-11-01T09:00Z")),
    )


def test_naive_now_refused() -> None:
    with pytest.raises(ValueError, match=r"^now:"):
        bucket_grid(
            _iv("2026-12-01T00:00Z", "2026-12-02T00:00Z"),
            timedelta(days=1),
            "UTC",
            now=datetime(2026, 12, 10, 14, 25),  # noqa: DTZ001
        )


def test_unknown_zone_refused() -> None:
    with pytest.raises(ValueError, match=r"^tz:"):
        _grid(
            _iv("2026-12-01T00:00Z", "2026-12-02T00:00Z"), timedelta(days=1), "Nowhere"
        )


@pytest.mark.parametrize(
    "bucket",
    [timedelta(hours=5), timedelta(hours=36), timedelta(minutes=30), timedelta(0)],
)
def test_bucket_size_refused(bucket: timedelta) -> None:
    with pytest.raises(ValueError, match=r"^bucket:"):
        _grid(_iv("2026-12-01T00:00Z", "2026-12-02T00:00Z"), bucket, "UTC")


def test_span_over_31_days_refused() -> None:
    with pytest.raises(ValueError, match=r"^interval:"):
        _grid(_iv("2026-12-01T00:00Z", "2027-01-02T00:00Z"), timedelta(days=1), "UTC")


def test_exactly_31_days_accepted() -> None:
    grid = _grid(
        _iv("2026-12-01T00:00Z", "2027-01-01T00:00Z"), timedelta(days=1), "UTC"
    )
    assert len(grid.buckets) == 31


def test_exactly_200_buckets_accepted() -> None:
    grid = _grid(
        _iv("2026-12-01T00:00Z", "2026-12-09T08:00Z"), timedelta(hours=1), "UTC"
    )
    assert len(grid.buckets) == 200


def test_over_200_buckets_refused() -> None:
    with pytest.raises(ValueError, match=r"^bucket:"):
        _grid(_iv("2026-12-01T00:00Z", "2026-12-10T00:00Z"), timedelta(hours=1), "UTC")


def test_missing_end_refused() -> None:
    with pytest.raises(ValueError, match=r"^interval:"):
        _grid(ApiInterval(start=_t("2026-12-01T00:00Z")), timedelta(days=1), "UTC")


def test_future_end_cut_at_the_last_whole_hour() -> None:
    grid = _grid(
        _iv("2026-12-08T00:00Z", "2026-12-12T00:00Z"),
        timedelta(days=1),
        "UTC",
        now=_t("2026-12-10T14:05Z"),
    )
    assert grid.buckets[-1] == Bucket(_t("2026-12-10T00:00Z"), _t("2026-12-10T14:00Z"))
    assert (grid.end, grid.cut, grid.widened) == (_t("2026-12-10T14:00Z"), True, False)


def test_now_just_past_the_hour_cuts_at_the_hour_before() -> None:
    grid = _grid(
        _iv("2026-12-10T00:00Z", "2026-12-11T00:00Z"),
        timedelta(hours=1),
        "UTC",
        now=_t("2026-12-10T14:03Z"),
    )
    assert (grid.end, grid.cut) == (_t("2026-12-10T13:00Z"), True)
    assert grid.buckets[-1] == Bucket(_t("2026-12-10T12:00Z"), _t("2026-12-10T13:00Z"))


def test_widened_and_cut_together() -> None:
    grid = _grid(
        _iv("2026-12-08T00:17Z", "2026-12-12T00:00Z"),
        timedelta(days=1),
        "UTC",
        now=_t("2026-12-10T14:25Z"),
    )
    assert (grid.start, grid.widened, grid.cut) == (_t("2026-12-08T00:00Z"), True, True)


def test_interval_wholly_in_the_future_refused() -> None:
    with pytest.raises(ValueError, match=r"^interval:"):
        _grid(
            _iv("2026-12-10T14:00Z", "2026-12-11T00:00Z"),
            timedelta(hours=1),
            "UTC",
            now=_t("2026-12-10T14:25Z"),
        )
