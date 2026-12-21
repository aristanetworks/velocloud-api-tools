import asyncio
import json
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

import anyio
import httpx2
import pytest
from event_rows import event_item, event_wire
from pyvelo.client._event_age import (  # pyright: ignore[reportPrivateUsage]
    AgeBracket,
    AgeEstimate,
    EventAgeCache,
    NoBracket,
    estimate_age_bracket,
)
from pyvelo.client.exceptions import VcoOperationError
from pyvelo.client.schemas.event import GetEnterpriseEventsItem
from pyvelo.testing import MockVcoClient, MockVcoClientFactory

_NOW = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)


@dataclass
class _FakeVco:
    retention: timedelta | None
    every: timedelta = timedelta(minutes=30)
    oldest: timedelta = timedelta(days=400)
    youngest: timedelta = timedelta(0)
    now: datetime = _NOW
    windows: list[tuple[datetime, datetime, datetime]] = field(
        default_factory=list[tuple[datetime, datetime, datetime]]
    )

    def clock(self) -> datetime:
        self.now += timedelta(seconds=1)
        return self.now

    async def read_page(
        self, start: datetime, end: datetime
    ) -> Sequence[GetEnterpriseEventsItem]:
        self.windows.append((start, end, self.now))
        rows: list[GetEnterpriseEventsItem] = []
        when = _NOW - (_NOW - end) // self.every * self.every
        while when >= start:
            age = self.now - when
            if self.youngest <= age <= self.oldest:
                recent = self.retention is not None and age < self.retention
                rows.append(
                    event_item(event_time=when, id_=len(rows) + 1 if recent else None)
                )
            when -= self.every
        return rows


async def _estimate(vco: _FakeVco, *, budget: int = 24) -> AgeEstimate:
    return await estimate_age_bracket(vco.read_page, clock=vco.clock, budget=budget)


@pytest.mark.parametrize("retention_days", [30, 28, 41, 200])
async def test_the_bracket_closes_on_the_retention_day(retention_days: int) -> None:
    vco = _FakeVco(timedelta(days=retention_days))
    bracket = await _estimate(vco)
    assert isinstance(bracket, AgeBracket)
    assert bracket.likely_days == retention_days
    assert bracket.upper is not None
    assert bracket.lower < timedelta(days=retention_days) < bracket.upper


@pytest.mark.parametrize(
    ("lower_days", "upper_days", "likely_days"),
    [(29, 31, 30), (29, 30, None), (29.5, 30, None), (30, 30.5, None), (29, 32, None)],
)
async def test_the_bracket_is_open_at_both_ends(
    lower_days: float, upper_days: float, likely_days: int | None
) -> None:
    async def read_page(
        start: datetime, end: datetime
    ) -> Sequence[GetEnterpriseEventsItem]:
        del start, end
        return [
            event_item(event_time=_NOW - timedelta(days=lower_days), id_=1),
            event_item(event_time=_NOW - timedelta(days=upper_days), id_=None),
        ]

    bracket = await estimate_age_bracket(
        read_page, clock=lambda: _NOW, budget=1, margin=timedelta(0)
    )
    assert bracket == AgeBracket(
        timedelta(days=lower_days), timedelta(days=upper_days), likely_days
    )


async def test_the_bracket_needs_one_probe_when_the_first_window_straddles() -> None:
    vco = _FakeVco(timedelta(days=30))
    assert isinstance(await _estimate(vco), AgeBracket)
    assert len(vco.windows) == 1


async def test_every_window_is_one_day_ending_no_later_than_its_send() -> None:
    vco = _FakeVco(timedelta(days=500), oldest=timedelta(-1))
    await _estimate(vco)
    assert len(vco.windows) == 14
    assert all(end - start <= timedelta(days=1) for start, end, _ in vco.windows)
    assert all(end <= sent for _, end, sent in vco.windows)
    assert [end - start for start, end, _ in vco.windows].count(
        timedelta(hours=18)
    ) == 1


async def test_a_sparse_enterprise_leaves_the_day_open() -> None:
    vco = _FakeVco(timedelta(days=30), every=timedelta(days=40))
    bracket = await _estimate(vco)
    assert isinstance(bracket, AgeBracket)
    assert bracket.likely_days is None
    assert bracket.upper is None or bracket.upper - bracket.lower > timedelta(days=1)


async def test_only_recent_rows_give_a_lower_bound_alone() -> None:
    vco = _FakeVco(timedelta(days=500), oldest=timedelta(days=40))
    bracket = await _estimate(vco)
    assert isinstance(bracket, AgeBracket)
    assert (bracket.upper, bracket.likely_days) == (None, None)
    assert timedelta(days=33) < bracket.lower < timedelta(days=34)


async def test_rows_without_a_positive_id_give_unknown() -> None:
    assert await _estimate(_FakeVco(None)) is NoBracket.UNKNOWN


async def test_only_old_archived_rows_give_old_rows_only() -> None:
    vco = _FakeVco(timedelta(days=30), youngest=timedelta(days=40))
    assert await _estimate(vco) is NoBracket.OLD_ROWS_ONLY


async def test_only_archived_rows_younger_than_seven_days_give_unknown() -> None:
    vco = _FakeVco(timedelta(days=1), youngest=timedelta(days=5))
    assert await _estimate(vco) is NoBracket.UNKNOWN


async def test_an_empty_enterprise_gives_no_rows() -> None:
    vco = _FakeVco(timedelta(days=30), oldest=timedelta(-1))
    assert await _estimate(vco) is NoBracket.NO_ROWS


async def test_crossing_bounds_give_unknown() -> None:
    async def read_page(
        start: datetime, end: datetime
    ) -> Sequence[GetEnterpriseEventsItem]:
        del end
        return [
            event_item(event_time=start, id_=None),
            event_item(event_time=start - timedelta(days=5), id_=1),
        ]

    estimate = await estimate_age_bracket(read_page, clock=lambda: _NOW)
    assert estimate is NoBracket.UNKNOWN


@pytest.mark.parametrize("budget", [1, 3, 5])
async def test_the_probe_budget_is_honored(budget: int) -> None:
    vco = _FakeVco(timedelta(days=30), every=timedelta(days=40))
    await _estimate(vco, budget=budget)
    assert len(vco.windows) == budget


async def test_no_age_is_probed_twice_to_the_hour() -> None:
    vco = _FakeVco(timedelta(days=30), every=timedelta(days=40))
    await _estimate(vco, budget=50)
    hour = timedelta(hours=1)
    centers = [round((sent - start) / hour) for start, _, sent in vco.windows]
    assert len(set(centers)) == len(centers)


def _counting(
    outcome: AgeEstimate,
) -> tuple[list[int], Callable[[], Awaitable[AgeEstimate]]]:
    runs: list[int] = []

    async def estimate() -> AgeEstimate:
        runs.append(1)
        await asyncio.sleep(0)
        return outcome

    return runs, estimate


_FOUND = AgeBracket(timedelta(days=29), timedelta(days=31), None)


async def test_concurrent_first_callers_share_one_estimate() -> None:
    cache = EventAgeCache()
    runs, estimate = _counting(_FOUND)
    results = await asyncio.gather(
        *(cache.bracket(estimate, now=_NOW) for _ in range(3))
    )
    assert results == [_FOUND] * 3
    assert len(runs) == 1
    assert await cache.bracket(estimate, now=_NOW) == _FOUND
    assert len(runs) == 1


async def test_unknown_is_kept() -> None:
    cache = EventAgeCache()
    runs, estimate = _counting(NoBracket.UNKNOWN)
    assert await cache.bracket(estimate, now=_NOW) is None
    assert await cache.bracket(estimate, now=_NOW) is None
    assert len(runs) == 1


async def test_no_rows_is_not_kept() -> None:
    cache = EventAgeCache()
    runs, estimate = _counting(NoBracket.NO_ROWS)
    both = await asyncio.gather(
        cache.bracket(estimate, now=_NOW), cache.bracket(estimate, now=_NOW)
    )
    assert both == [None, None]
    assert len(runs) == 1
    assert await cache.bracket(estimate, now=_NOW) is None
    assert len(runs) == 2
    _, found = _counting(_FOUND)
    assert await cache.bracket(found, now=_NOW) == _FOUND


@pytest.mark.parametrize(
    ("outcome", "kept"),
    [
        (NoBracket.UNKNOWN, True),
        (_FOUND, True),
        (NoBracket.NO_ROWS, False),
        (NoBracket.OLD_ROWS_ONLY, False),
    ],
)
async def test_the_estimate_tells_unknown_from_no_evidence(
    outcome: AgeEstimate, *, kept: bool
) -> None:
    cache = EventAgeCache()
    _, estimate = _counting(outcome)
    later = AgeBracket(timedelta(days=9), None, None)
    _, later_estimate = _counting(later)
    assert await cache.estimate(estimate, now=_NOW) is outcome
    again = await cache.estimate(later_estimate, now=_NOW)
    assert again is (outcome if kept else later)


async def test_an_estimate_whose_read_fails_gives_none_and_is_not_kept() -> None:
    cache = EventAgeCache()
    runs: list[int] = []

    async def failing() -> AgeEstimate:
        runs.append(1)
        await asyncio.sleep(0)
        raise VcoOperationError("event/getEnterpriseEvents", "boom")

    both = await asyncio.gather(
        cache.bracket(failing, now=_NOW), cache.bracket(failing, now=_NOW)
    )
    assert both == [None, None]
    assert len(runs) == 1
    shared = await asyncio.gather(
        cache.estimate(failing, now=_NOW),
        cache.estimate(failing, now=_NOW),
        return_exceptions=True,
    )
    assert [type(outcome) for outcome in shared] == [VcoOperationError] * 2
    assert len(runs) == 2
    _, found = _counting(_FOUND)
    assert await cache.bracket(found, now=_NOW) == _FOUND


async def test_the_client_probes_one_page_and_keeps_the_bracket(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    sent: list[dict[str, Any]] = []

    def handler(request: httpx2.Request) -> httpx2.Response:
        params = json.loads(request.content)["params"]
        sent.append(params)
        end = datetime.fromisoformat(params["interval"]["end"])
        data = [
            event_wire(event_time=end - timedelta(hours=1), id_=9),
            event_wire(event_time=end - timedelta(hours=23), id_=None),
        ]
        meta = {"more": True, "nextPageLink": "next"}
        return httpx2.Response(200, json={"result": {"data": data, "metaData": meta}})

    client = await mock_vco_client(handler, read_only=True)

    first = await client.event._event_age_bracket(7)  # pyright: ignore[reportPrivateUsage]
    again = await client.event._event_age_bracket(8)  # pyright: ignore[reportPrivateUsage]

    assert isinstance(first, AgeBracket)
    assert first.likely_days == 30
    assert again is first
    assert len(sent) == 1
    assert sent[0]["enterpriseId"] == 7
    assert sent[0]["filter"] == {"rules": [], "limit": 2048}
    assert "nextPageLink" not in sent[0]


def test_a_mock_client_has_its_own_cache() -> None:
    first, second = MockVcoClient(), MockVcoClient()
    assert isinstance(first.event._event_age, EventAgeCache)  # pyright: ignore[reportPrivateUsage]
    assert first.event._event_age is not second.event._event_age  # pyright: ignore[reportPrivateUsage]


@pytest.mark.parametrize("no_evidence", [NoBracket.NO_ROWS, NoBracket.OLD_ROWS_ONLY])
@pytest.mark.parametrize(("minutes", "runs"), [(14, 1), (15, 2)])
async def test_no_evidence_is_reused_only_for_the_time_asked(
    no_evidence: NoBracket, minutes: int, runs: int
) -> None:
    cache = EventAgeCache()
    counted, estimate = _counting(no_evidence)
    keep = timedelta(minutes=15)
    for now in (_NOW, _NOW + timedelta(minutes=minutes)):
        outcome = await cache.estimate(estimate, now=now, reuse_no_evidence_for=keep)
        assert outcome is no_evidence
    assert len(counted) == runs


async def test_cancelled_scope_does_not_start_or_cache_an_estimate() -> None:
    cache = EventAgeCache()
    runs: list[int] = []

    async def estimate() -> AgeEstimate:
        runs.append(1)
        return _FOUND

    with anyio.CancelScope() as scope:
        scope.cancel()
        _ = await cache.estimate(estimate, now=_NOW)
    assert scope.cancelled_caught
    assert not runs
    assert await cache.estimate(estimate, now=_NOW) is _FOUND
    assert len(runs) == 1
