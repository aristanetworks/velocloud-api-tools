from datetime import UTC, datetime, timedelta
from itertools import pairwise

import pytest
from pydantic import MISSING
from pyvelo.analytics._time import (
    ROLLUP_MS,
    AlignedInterval,
    Grid,
    align_interval,
    bucket_steps,
    widen_to,
)
from pyvelo.core import ApiInterval


def test_align_interval_outward() -> None:
    interval = ApiInterval(
        start=datetime(2026, 12, 1, 6, 7, 13, tzinfo=UTC),
        end=datetime(2026, 12, 2, 5, 58, 59, tzinfo=UTC),
    )
    aligned = align_interval(interval)
    assert aligned.start == datetime(2026, 12, 1, 6, 5, tzinfo=UTC)
    assert aligned.end == datetime(2026, 12, 2, 6, 0, tzinfo=UTC)
    assert aligned.changed is True
    assert aligned.steps == 287
    assert aligned.api.start == aligned.start
    assert aligned.api.end == aligned.end


def test_align_interval_leaves_aligned_interval() -> None:
    interval = ApiInterval(
        start=datetime(2026, 12, 1, tzinfo=UTC),
        end=datetime(2026, 12, 2, tzinfo=UTC),
    )
    aligned = align_interval(interval)
    assert isinstance(aligned, AlignedInterval)
    assert aligned.changed is False
    assert aligned.steps == 288


def test_align_interval_refuses_bad_intervals() -> None:
    start = datetime(2026, 12, 1, tzinfo=UTC)
    with pytest.raises(ValueError, match="interval"):
        align_interval(ApiInterval(start=start, end=start))
    with pytest.raises(ValueError, match="interval"):
        align_interval(ApiInterval(start=start, end=start - timedelta(hours=1)))
    with pytest.raises(ValueError, match="interval"):
        align_interval(ApiInterval(start=start), now=start)


def test_align_interval_without_end_reads_to_now() -> None:
    start = datetime(2026, 12, 1, tzinfo=UTC)
    assert ApiInterval(start=start).end is MISSING
    aligned = align_interval(
        ApiInterval(start=start), now=datetime(2026, 12, 1, 6, 7, 13, tzinfo=UTC)
    )
    assert aligned.end == datetime(2026, 12, 1, 6, 10, tzinfo=UTC)
    assert aligned.steps == 74
    assert aligned.changed is True


@pytest.mark.parametrize(
    ("steps", "max_samples", "k", "widened", "samples"),
    [
        (2017, None, 2, 2018, 1009),
        (1153, None, 2, 1154, 577),
        (2016, None, 2, 2016, 1008),
        (288, None, 1, 288, 288),
        (288, 96, 3, 288, 96),
        (288, 100, 3, 288, 96),
        (1031, None, 2, 1032, 516),
        (6624, None, 7, 6629, 947),
        (12, 2000, 1, 12, 12),
    ],
)
def test_bucket_steps_and_widening(
    steps: int, max_samples: int | None, k: int, widened: int, samples: int
) -> None:
    end = datetime(2026, 12, 10, tzinfo=UTC)
    aligned = AlignedInterval(end - steps * timedelta(minutes=5), end, changed=False)
    assert bucket_steps(steps, max_samples) == k
    wide = widen_to(aligned, k)
    assert wide.end == end
    assert wide.steps == widened
    assert wide.steps // k == samples
    assert wide.steps % k == 0
    assert wide.changed is (widened != steps)


def test_widen_keeps_changed() -> None:
    end = datetime(2026, 12, 10, tzinfo=UTC)
    aligned = AlignedInterval(end - timedelta(days=1), end, changed=True)
    assert widen_to(aligned, 3).changed is True


def test_bucket_steps_refuses_zero() -> None:
    with pytest.raises(ValueError, match="max_samples"):
        bucket_steps(288, 0)
    with pytest.raises(ValueError, match="steps"):
        bucket_steps(0, None)
    with pytest.raises(ValueError, match="steps"):
        bucket_steps(0, 10)


def test_grid_bucket_s() -> None:
    start = datetime(2026, 12, 1, tzinfo=UTC)
    assert Grid(start, 600000, 10).bucket_s(2) == 600
    assert Grid(start, 590625, 10).bucket_s(2) is None
    assert Grid(start, 590625, 10).bucket_s(None) is None
    assert Grid(start, 300000, 10).bucket_s(None) == 300
    assert ROLLUP_MS == 300_000


def test_grid_timestamps_are_utc_and_even() -> None:
    start = datetime(2026, 12, 1, tzinfo=UTC)
    grid = Grid(start, 900000, 4)
    stamps = grid.timestamps()
    assert [s.utcoffset() for s in stamps] == [timedelta(0)] * 4
    assert [b - a for a, b in pairwise(stamps)] == [timedelta(minutes=15)] * 3
    assert stamps[0] == start
    assert grid.end == start + timedelta(hours=1)
