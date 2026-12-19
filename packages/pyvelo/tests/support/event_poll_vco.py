import json
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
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
)
from pyvelo.core import PaginatedResult, missing_or

_AT_ONCE = timedelta(0)
_SPAN_OF_PREFIX = {
    len(CreatedRule.within(datetime(2026, 1, 1, tzinfo=UTC), span).values[0]): span
    for span in (10, 60)
}


@dataclass(frozen=True)
class _Stored:
    row: GetEnterpriseEventsItem
    shown_at: datetime


def _month(when: datetime) -> tuple[int, int]:
    return when.year, when.month


@dataclass
class PollVco:
    now: datetime
    retention: timedelta = timedelta(days=30)
    tick: timedelta = timedelta(0)
    zone: timedelta = timedelta(0)
    prefix_reads_drop_archived: bool = True
    paging_cut_wider_than: int | None = None
    reported_limit: int | None = None
    failing: dict[str, int] = field(default_factory=dict[str, int])
    stored: list[_Stored] = field(default_factory=list[_Stored])
    requests: list[GetEnterpriseEventPage] = field(
        default_factory=list[GetEnterpriseEventPage]
    )

    def add(
        self, *rows: GetEnterpriseEventsItem, shown_after: timedelta = _AT_ONCE
    ) -> None:
        self.stored.extend(_Stored(row, row.created + shown_after) for row in rows)

    def clock(self) -> datetime:
        return self.now

    def received_rule(self, request: GetEnterpriseEventPage) -> CreatedRule:
        rule = self._rule(request)
        assert rule is not None
        return rule

    def _rule(self, request: GetEnterpriseEventPage) -> CreatedRule | None:
        rules = [r for r in request.filter.rules if isinstance(r, CreatedRule)]
        return rules[0] if rules else None

    def _received(self, row: GetEnterpriseEventsItem, rule: CreatedRule | None) -> bool:
        if rule is None:
            return True
        [text] = CreatedRule.at("is", row.created + self.zone).values
        [value] = rule.values
        match rule.op:
            case "is":
                return text == value
            case "startsWith":
                return text.startswith(value) and (
                    self._recent(row) or not self.prefix_reads_drop_archived
                )
            case _:
                raise AssertionError(rule.op)

    def _selected(
        self, request: GetEnterpriseEventPage
    ) -> list[GetEnterpriseEventsItem]:
        start = request.interval.start
        end = missing_or(request.interval.end, self.now)
        rule = self._rule(request)
        types = next(
            (r.values for r in request.filter.rules if isinstance(r, EventTypeRule)),
            None,
        )
        edges = missing_or(request.edge_id, None)
        edge_set = {edges} if isinstance(edges, int) else edges
        months = _month(start + self.zone), _month(end + self.zone)
        return [
            stored.row
            for stored in self.stored
            if stored.shown_at <= self.now
            and start <= stored.row.event_time <= end
            and (
                rule is None
                or months[0] <= _month(stored.row.created + self.zone) <= months[1]
            )
            and self._received(stored.row, rule)
            and (types is None or str(stored.row.event) in types)
            and (edge_set is None or stored.row.edge_id in edge_set)
        ]

    def _recent(self, row: GetEnterpriseEventsItem) -> bool:
        return self.now - row.event_time < self.retention

    def _failed(self, request: GetEnterpriseEventPage) -> bool:
        rule = self._rule(request)
        if rule is None:
            return False
        [value] = rule.values
        left = self.failing.get(value, 0)
        if left:
            self.failing[value] = left - 1
        return left > 0

    def _span(self, request: GetEnterpriseEventPage) -> int:
        rule = self._rule(request)
        if rule is None:
            return 0
        [value] = rule.values
        return 1 if rule.op == "is" else _SPAN_OF_PREFIX[len(value)]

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
            recent=self._recent,
            limit=request.filter.limit,
            offset=int(missing_or(request.next_page_link, "0")),
        )
        if self.reported_limit is not None:
            page = page.model_copy(
                update={
                    "metadata": page.metadata.model_copy(
                        update={"limit": self.reported_limit}
                    )
                }
            )
        cut = self.paging_cut_wider_than is not None and (
            self._span(request) > self.paging_cut_wider_than
        )
        if not cut:
            return page
        return page.model_copy(
            update={
                "metadata": page.metadata.model_copy(update={"next_page_link": None})
            }
        )
