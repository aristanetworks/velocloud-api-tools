import random
from datetime import UTC, datetime, timedelta
from itertools import pairwise

import pytest
from pydantic import MISSING
from pyvelo.core import ApiInterval
from pyvelo.frames._time import (
    INTERVAL_ALIGNED,
    INTERVAL_ALIGNED_DAYS,
    INTERVAL_ALIGNED_HOURS,
    STEP_MS,
    AlignedInterval,
    Granularity,
    Grid,
    align_interval,
    bucket_steps,
    ceil_to,
    five_minute_grid,
    floor_to,
    sample_grid,
    widen_to,
)

NOW = datetime(2026, 12, 10, 6, 7, tzinfo=UTC)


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
    assert STEP_MS == 300_000


def test_grid_timestamps_are_utc_and_even() -> None:
    start = datetime(2026, 12, 1, tzinfo=UTC)
    grid = Grid(start, 900000, 4)
    stamps = grid.timestamps()
    assert [s.utcoffset() for s in stamps] == [timedelta(0)] * 4
    assert [b - a for a, b in pairwise(stamps)] == [timedelta(minutes=15)] * 3
    assert stamps[0] == start
    assert grid.end == start + timedelta(hours=1)


def _aligned(start: datetime, end: datetime) -> AlignedInterval:
    return align_interval(ApiInterval(start=start, end=end))


@pytest.mark.parametrize(
    ("start", "max_samples", "expected"),
    [
        ("2026-12-09 06:10", 96, (3, 1, "2026-12-09 06:10", 96)),
        ("2026-12-09 06:10", 24, (24, Granularity.HOUR, "2026-12-09 05:00", 13)),
        ("2026-12-09 06:35", 25, (12, Granularity.HOUR, "2026-12-09 06:00", 25)),
        ("2026-11-20 06:10", 2000, (12, Granularity.HOUR, "2026-11-20 06:00", 481)),
        ("2026-11-26 07:00", 2000, (12, Granularity.HOUR, "2026-11-26 07:00", 336)),
        ("2026-11-26 08:00", 2000, (3, 1, "2026-11-26 07:55", 1337)),
        (
            "2026-08-01 06:10",
            1000,
            (Granularity.DAY, Granularity.DAY, "2026-08-01 00:00", 132),
        ),
    ],
)
def test_sample_grid_choice(
    start: str, max_samples: int, expected: tuple[int, int, str, int]
) -> None:
    steps, granularity, sent_start, samples = expected
    begin = datetime.fromisoformat(start).replace(tzinfo=UTC)
    end = datetime(2026, 12, 10, 6, 10, tzinfo=UTC)
    sent, got = sample_grid(_aligned(begin, end), max_samples, now=NOW)
    assert (got, sent.granularity) == (steps, granularity)
    assert sent.start == datetime.fromisoformat(sent_start).replace(tzinfo=UTC)
    assert sent.steps % steps == 0
    assert sent.steps // steps == samples


def test_sample_grid_hours_raise_the_end_past_now() -> None:
    start = datetime(2026, 12, 9, 6, 10, tzinfo=UTC)
    sent, steps = sample_grid(_aligned(start, NOW), 25, now=NOW)
    assert (sent.start, sent.end) == (
        datetime(2026, 12, 9, 6, tzinfo=UTC),
        datetime(2026, 12, 10, 7, tzinfo=UTC),
    )
    assert steps == Granularity.HOUR
    assert sent.granularity == Granularity.HOUR
    assert sent.changed is True


def test_sample_grid_leaves_whole_hours_unchanged() -> None:
    start = datetime(2026, 12, 9, 6, tzinfo=UTC)
    interval = _aligned(start, start + timedelta(days=1))
    sent, steps = sample_grid(interval, 24, now=NOW)
    assert sent == AlignedInterval(
        interval.start, interval.end, changed=False, granularity=Granularity.HOUR
    )
    assert steps == Granularity.HOUR


def test_sample_grid_rechecks_the_age_of_a_widened_start() -> None:
    start = datetime(2026, 9, 11, 8, tzinfo=UTC)
    end = datetime(2026, 9, 12, 9, tzinfo=UTC)
    sent, steps = sample_grid(_aligned(start, end), 2, now=NOW)
    assert (sent.granularity, steps) == (Granularity.DAY, Granularity.DAY)
    assert (sent.start, sent.steps) == (datetime(2026, 9, 11, tzinfo=UTC), 576)


def test_granularity_notes_and_sizes() -> None:
    assert [r.note for r in Granularity] == [
        INTERVAL_ALIGNED,
        INTERVAL_ALIGNED_HOURS,
        INTERVAL_ALIGNED_DAYS,
    ]
    assert [r.size for r in Granularity] == [
        timedelta(minutes=5),
        timedelta(hours=1),
        timedelta(days=1),
    ]


def test_floor_and_ceil_to_a_grid() -> None:
    moment = datetime(2026, 12, 9, 6, 10, 0, 1, tzinfo=UTC)
    hour = timedelta(hours=1)
    assert floor_to(moment, hour) == datetime(2026, 12, 9, 6, tzinfo=UTC)
    assert ceil_to(moment, hour) == datetime(2026, 12, 9, 7, tzinfo=UTC)
    on = datetime(2026, 12, 9, tzinfo=UTC)
    assert floor_to(on, timedelta(days=1)) == ceil_to(on, timedelta(days=1)) == on


@pytest.mark.parametrize(
    ("start", "end", "max_samples", "expected"),
    [
        ("2026-12-09 06:10", "2026-12-10 06:10", 1, (300, Granularity.HOUR, 1)),
        ("2026-11-01 06:10", "2026-11-02 06:10", 1, (300, Granularity.HOUR, 1)),
        ("2026-08-01 06:10", "2026-08-02 06:10", 1, (576, Granularity.DAY, 1)),
        ("2026-12-09 06:10", "2026-12-09 07:05", 1, (11, Granularity.FIVE_MINUTES, 1)),
        ("2026-11-20 06:10", "2026-12-10 06:10", 10**6, (12, Granularity.HOUR, 481)),
        ("2026-11-20 06:55", "2026-11-20 07:05", 2000, (12, Granularity.HOUR, 2)),
        ("2026-08-01 06:10", "2026-08-01 06:15", 2000, (288, Granularity.DAY, 1)),
        ("2026-09-11 07:00", "2026-09-11 08:00", 2000, (288, Granularity.DAY, 1)),
        ("2026-09-11 08:00", "2026-09-11 09:00", 2000, (12, Granularity.HOUR, 1)),
    ],
)
def test_sample_grid_extremes(
    start: str, end: str, max_samples: int, expected: tuple[int, Granularity, int]
) -> None:
    steps, granularity, samples = expected
    interval = _aligned(_utc(start), _utc(end))
    sent, got = sample_grid(interval, max_samples, now=NOW)
    assert (got, sent.granularity, sent.steps // got) == (steps, granularity, samples)
    assert sent.start <= interval.start
    assert sent.end >= interval.end


def test_sample_grid_reports_a_width_rounded_to_hours() -> None:
    start = datetime(2026, 11, 20, tzinfo=UTC)
    sent, steps = sample_grid(_aligned(start, start + timedelta(days=1)), 48, now=NOW)
    assert (steps, sent.steps, sent.changed) == (12, 288, True)
    assert sent.granularity.note == INTERVAL_ALIGNED_HOURS


def _expected_granularity(start: datetime, steps: int) -> Granularity:
    age = NOW - start
    if age > timedelta(days=90, hours=-1):
        return Granularity.DAY
    if age > timedelta(days=14, hours=-1) or steps >= Granularity.HOUR:
        return Granularity.HOUR
    return Granularity.FIVE_MINUTES


def _random_case(rng: random.Random) -> tuple[datetime, datetime, int]:
    age = rng.choice(
        [
            rng.uniform(0, 200),
            14 + rng.uniform(-1, 1),
            90 + rng.uniform(-1, 1),
        ]
    )
    start = NOW - timedelta(days=age)
    span = timedelta(minutes=10 ** rng.uniform(0, 5.3))
    max_samples = rng.choice([1, 2, 3, 7, 12, 24, 25, 96, 288, 1024, 2000, 10**6])
    return start, start + span, rng.choice([max_samples, rng.randint(1, 3000)])


def test_sample_grid_sends_whole_samples_on_its_grid() -> None:
    rng = random.Random(20261213)
    for _ in range(5000):
        start, end, max_samples = _random_case(rng)
        interval = _aligned(start, end)
        sent, steps = sample_grid(interval, max_samples, now=NOW)
        size = sent.granularity.size
        case = (start, end, max_samples)
        assert sent.granularity == _expected_granularity(sent.start, steps), case
        assert floor_to(sent.start, size) == sent.start, case
        assert floor_to(sent.end, size) == sent.end, case
        assert steps % sent.granularity == 0, case
        assert sent.steps % steps == 0, case
        assert sent.steps // steps <= max_samples, case
        assert sent.start <= interval.start, case
        assert sent.end >= interval.end, case


def _utc(text: str) -> datetime:
    return datetime.fromisoformat(text).replace(tzinfo=UTC)


def test_five_minute_grid_open_interval_ends_after_now_on_whole_steps() -> None:
    grid = five_minute_grid(ApiInterval(start=NOW - timedelta(days=7)), None, now=NOW)

    end = datetime(2026, 12, 10, 6, 10, tzinfo=UTC)
    assert (grid.interval.start, grid.interval.end) == (
        end - timedelta(days=7, minutes=10),
        end,
    )
    assert (grid.steps, grid.max_samples, grid.interval.changed) == (2, 1009, True)
    assert grid.warnings == [INTERVAL_ALIGNED]


def test_five_minute_grid_keeps_an_old_aligned_interval_on_5_minutes() -> None:
    start = NOW - timedelta(days=100, minutes=7)
    interval = ApiInterval(start=start, end=start + timedelta(hours=2))

    grid = five_minute_grid(interval, None, now=NOW)

    assert (grid.interval.granularity, grid.steps, grid.max_samples) == (
        Granularity.FIVE_MINUTES,
        1,
        24,
    )
    assert grid.warnings == []
