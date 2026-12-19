import itertools
import json
import operator
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any

import httpx2
from event_rows import newest_first_page
from pyvelo.client import VcoClient
from pyvelo.client.exceptions import VcoOperationError
from pyvelo.client.operations._tagging import vco_method_of
from pyvelo.client.schemas.event import (
    CreatedRule,
    EventTypeRule,
    GetEnterpriseEventPage,
    GetEnterpriseEventsItem,
    IdOperator,
    IdRule,
)
from pyvelo.core import PaginatedResult, missing_or

_AT_ONCE = timedelta(0)
_PER_SECOND = 100_000
_COMPARE: Mapping[str, Callable[[float, float], bool]] = {
    "greaterOrEquals": operator.ge,
    "greaterThan": operator.gt,
    "lesserOrEquals": operator.le,
    "lesserThan": operator.lt,
}


@dataclass(frozen=True)
class _Stored:
    row: GetEnterpriseEventsItem
    shown_at: datetime


def _month(when: datetime) -> tuple[int, int]:
    return when.year, when.month


def _rule[R](request: GetEnterpriseEventPage, kind: type[R]) -> R | None:
    return next((r for r in request.filter.rules if isinstance(r, kind)), None)


@dataclass
class PollVco:
    now: datetime
    retention: timedelta = timedelta(days=30)
    tick: timedelta = timedelta(0)
    tick_per_row: timedelta = timedelta(0)
    zone: timedelta = timedelta(0)
    pages_end_for_wide_reads: bool = False
    reported_limit: int | None = None
    rows_without_ids: bool = False
    rows_out_of_order: bool = False
    ignores_id_rules: bool = False
    failing: dict[IdOperator | None, int] = field(
        default_factory=dict[IdOperator | None, int]
    )
    stored: list[_Stored] = field(default_factory=list[_Stored])
    requests: list[GetEnterpriseEventPage] = field(
        default_factory=list[GetEnterpriseEventPage]
    )
    _sequence: Iterator[int] = field(default_factory=itertools.count)

    def add(
        self,
        *rows: GetEnterpriseEventsItem,
        shown_after: timedelta = _AT_ONCE,
        numbered_at: datetime | None = None,
    ) -> list[GetEnterpriseEventsItem]:
        numbered = [
            row.model_copy(
                update={
                    "id_": int((numbered_at or row.created).timestamp()) * _PER_SECOND
                    + next(self._sequence) % _PER_SECOND
                }
            )
            for row in rows
        ]
        self.stored.extend(_Stored(row, row.created + shown_after) for row in numbered)
        return numbered

    def clock(self) -> datetime:
        return self.now

    def _received(self, row: GetEnterpriseEventsItem, rule: CreatedRule | None) -> bool:
        if rule is None:
            return True
        when = datetime.strptime(f"{rule.values[0]}Z", "%Y-%m-%d %H:%M:%S%z")
        return _COMPARE[rule.op](
            (row.created + self.zone).timestamp(), when.timestamp()
        )

    def _selected(
        self, request: GetEnterpriseEventPage
    ) -> list[GetEnterpriseEventsItem]:
        start = request.interval.start
        end = missing_or(request.interval.end, self.now)
        created = _rule(request, CreatedRule)
        ids = _rule(request, IdRule)
        types = _rule(request, EventTypeRule)
        edges = missing_or(request.edge_id, None)
        edge_set = {edges} if isinstance(edges, int) else edges
        months = _month(start + self.zone), _month(end + self.zone)
        return [
            stored.row
            for stored in self.stored
            if stored.shown_at <= self.now
            and start <= stored.row.event_time <= end
            and months[0] <= _month(stored.row.created + self.zone) <= months[1]
            and self._received(stored.row, created)
            and (
                ids is None
                or self.ignores_id_rules
                or _COMPARE[ids.op](missing_or(stored.row.id_, 0), ids.values[0])
            )
            and (types is None or str(stored.row.event) in types.values)
            and (edge_set is None or stored.row.edge_id in edge_set)
        ]

    def _recent(self, row: GetEnterpriseEventsItem) -> bool:
        return self.now - row.event_time < self.retention

    def _failed(self, request: GetEnterpriseEventPage) -> bool:
        ids = _rule(request, IdRule)
        key = None if ids is None else ids.op
        left = self.failing.get(key, 0)
        if left:
            self.failing[key] = left - 1
        return left > 0

    def _wide(self, request: GetEnterpriseEventPage) -> bool:
        types = _rule(request, EventTypeRule)
        edges = missing_or(request.edge_id, None)
        one_edge = isinstance(edges, int) or (edges is not None and len(edges) == 1)
        return not (one_edge or (types is not None and len(types.values) == 1))

    async def read_page(
        self, request: GetEnterpriseEventPage
    ) -> PaginatedResult[GetEnterpriseEventsItem]:
        return self.page(request)

    def handler(self, request: httpx2.Request) -> httpx2.Response:
        body: dict[str, Any] = json.loads(request.content)
        assert body["method"] == vco_method_of(VcoClient._read_enterprise_event_page)  # pyright: ignore[reportPrivateUsage] (the method a poll sends)
        page = self.page(GetEnterpriseEventPage.model_validate(body["params"]))
        result = page.model_dump(mode="json", by_alias=True, exclude_unset=True)
        return httpx2.Response(200, json={"id": body["id"], "result": result})

    def page(
        self, request: GetEnterpriseEventPage
    ) -> PaginatedResult[GetEnterpriseEventsItem]:
        self.now += self.tick
        self.requests.append(request)
        if self._failed(request):
            raise VcoOperationError("event/getEnterpriseEvents", "boom")
        page = newest_first_page(
            self._selected(request),
            recent=lambda row: self._recent(row) and not self.rows_without_ids,
            limit=request.filter.limit,
            offset=int(missing_or(request.next_page_link, "0")),
        )
        self.now += self.tick_per_row * len(page.data)
        metadata = page.metadata
        if self.reported_limit is not None:
            metadata = metadata.model_copy(update={"limit": self.reported_limit})
        if self.pages_end_for_wide_reads and self._wide(request):
            metadata = metadata.model_copy(update={"next_page_link": None})
        data = page.data[::-1] if self.rows_out_of_order else page.data
        return page.model_copy(update={"metadata": metadata, "data": data})
