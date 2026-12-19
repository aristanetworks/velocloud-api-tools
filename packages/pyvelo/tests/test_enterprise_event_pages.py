import json
from datetime import UTC, datetime
from typing import Any, Literal

import httpx2
import pytest
from event_rows import event_wire
from pydantic import MISSING, ValidationError
from pyvelo.client.enums.event import EventType
from pyvelo.client.method_classes import is_read
from pyvelo.client.schemas.event import (
    CreatedRule,
    EnterpriseEventCount,
    EventPageFilter,
    EventRule,
    EventTypeRule,
    GetEnterpriseEventPage,
    GetEnterpriseEvents,
)
from pyvelo.core import DAY, HOUR, SECOND, ApiInterval, utc_now
from pyvelo.core.filters import F
from pyvelo.testing import MockVcoClientFactory

_START = datetime(2026, 1, 1, tzinfo=UTC)
_INTERVAL = ApiInterval(start=_START, end=datetime(2026, 1, 2, tzinfo=UTC))
_WIRE_INTERVAL = {"start": "2026-01-01T00:00:00Z", "end": "2026-01-02T00:00:00Z"}


def _page(
    created: datetime = _START, *, edge_id: list[int] | int | None = None
) -> GetEnterpriseEventPage:
    return GetEnterpriseEventPage(
        enterprise_id=7,
        interval=_INTERVAL,
        filter=EventPageFilter(
            rules=[
                EventTypeRule.of([EventType.EDGE_DOWN, "OTHER"]),
                CreatedRule.at("greaterOrEquals", created),
            ],
            limit=2048,
        ),
        edge_id=MISSING if edge_id is None else edge_id,
    )


async def _sent_params(
    mock_vco_client: MockVcoClientFactory, request: GetEnterpriseEventPage
) -> dict[str, Any]:
    sent: list[dict[str, Any]] = []

    def handler(http_request: httpx2.Request) -> httpx2.Response:
        sent.append(json.loads(http_request.content))
        return httpx2.Response(
            200, json={"result": {"data": [], "metaData": {"more": False}}}
        )

    client = await mock_vco_client(handler, read_only=True)
    _ = await client._read_enterprise_event_page(request)  # pyright: ignore[reportPrivateUsage]
    assert sent[0]["method"] == "event/getEnterpriseEvents"
    return sent[0]["params"]


def test_the_older_method_is_a_read() -> None:
    assert is_read("event/getEnterpriseEvents")


async def test_page_request_params(mock_vco_client: MockVcoClientFactory) -> None:
    assert await _sent_params(mock_vco_client, _page()) == {"enterpriseId": 7, "interval": _WIRE_INTERVAL, "filter": {"rules": [{"field": "event", "op": "is", "values": ["EDGE_DOWN", "OTHER"]}, {"field": "created", "op": "greaterOrEquals", "values": ["2026-01-01 00:00:00"]}], "limit": 2048}}  # fmt: skip  # noqa: E501


@pytest.mark.parametrize("edge_id", [3, [3, 4]])
async def test_page_request_takes_one_edge_or_a_list(
    mock_vco_client: MockVcoClientFactory, edge_id: list[int] | int
) -> None:
    params = await _sent_params(mock_vco_client, _page(edge_id=edge_id))
    assert params["edgeId"] == edge_id


async def test_page_request_sends_the_cursor(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    request = _page().model_copy(update={"next_page_link": "abc"})
    assert (await _sent_params(mock_vco_client, request))["nextPageLink"] == "abc"


def test_a_page_request_needs_its_limit() -> None:
    with pytest.raises(ValidationError, match="filter"):
        GetEnterpriseEventPage(enterprise_id=7, interval=_INTERVAL)  # pyright: ignore[reportCallIssue]


def test_two_rules_on_one_field_are_refused() -> None:
    rules: list[EventRule] = [EventTypeRule.of(["A"]), EventTypeRule.of(["B"])]
    with pytest.raises(ValidationError, match="one rule per field"):
        EventPageFilter(rules=rules, limit=1)


def test_an_empty_type_set_is_refused() -> None:
    with pytest.raises(ValueError, match="at least one type"):
        EventTypeRule.of([])


def test_an_unknown_created_operator_is_refused() -> None:
    with pytest.raises(ValidationError):
        CreatedRule.model_validate({"op": "between", "values": ["x"]})


def test_created_value_is_utc_to_the_second() -> None:
    plus_two = datetime.fromisoformat("2026-01-01T02:30:05.900+02:00")
    assert CreatedRule.at("greaterThan", plus_two).values == ("2026-01-01 00:30:05",)
    with pytest.raises(ValueError, match="aware"):
        CreatedRule.at("greaterThan", datetime(2026, 1, 1))  # noqa: DTZ001 (the naive time is the case)


@pytest.mark.parametrize(
    ("seconds", "op", "value"),
    [
        (1, "is", "2026-01-01 00:30:20"),
        (10, "startsWith", "2026-01-01 00:30:2"),
        (60, "startsWith", "2026-01-01 00:30"),
    ],
)
def test_a_received_span_is_one_rule(
    seconds: Literal[1, 10, 60], op: str, value: str
) -> None:
    start = datetime(2026, 1, 1, 0, 30, 20 if seconds < 60 else 0, tzinfo=UTC)
    rule = CreatedRule.within(start, seconds)
    assert (rule.op, rule.values) == (op, (value,))


@pytest.mark.parametrize("seconds", [10, 60])
def test_a_received_span_off_its_grid_is_refused(seconds: Literal[10, 60]) -> None:
    with pytest.raises(ValueError, match="on its grid"):
        _ = CreatedRule.within(datetime(2026, 1, 1, 0, 30, 25, tzinfo=UTC), seconds)


async def test_a_page_parses_rows_with_and_without_id(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    def handler(_request: httpx2.Request) -> httpx2.Response:
        meta = {"limit": 2048, "more": True, "nextPageLink": "next"}
        data = [event_wire(id_=5), event_wire(id_=None)]
        return httpx2.Response(200, json={"result": {"data": data, "metaData": meta}})

    client = await mock_vco_client(handler, read_only=True)

    page = await client._read_enterprise_event_page(_page())  # pyright: ignore[reportPrivateUsage]

    assert [item.id_ for item in page.data] == [5, MISSING]
    assert (page.metadata.more, page.metadata.next_page_link) == (True, "next")
    assert page.metadata.limit == 2048


async def test_count_sends_the_request_with_count_and_returns_an_int(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    sent: list[dict[str, Any]] = []

    def handler(request: httpx2.Request) -> httpx2.Response:
        sent.append(json.loads(request.content))
        return httpx2.Response(200, json={"result": {"count": 297}})

    client = await mock_vco_client(handler, read_only=True)
    request = EnterpriseEventCount(enterprise_id=7, interval=_INTERVAL, edge_id=3)

    assert await client._count_enterprise_events(request) == 297  # pyright: ignore[reportPrivateUsage]
    assert sent[0]["method"] == "event/getEnterpriseEventsList"
    assert sent[0]["params"] == {"enterpriseId": 7, "interval": _WIRE_INTERVAL, "edgeId": 3, "_count": True}  # fmt: skip  # noqa: E501


async def test_list_page_sends_the_request_and_returns_its_cursor(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    sent: list[dict[str, Any]] = []

    def handler(request: httpx2.Request) -> httpx2.Response:
        sent.append(json.loads(request.content))
        meta = {"more": True, "nextPageLink": "next"}
        return httpx2.Response(
            200, json={"result": {"data": [event_wire()], "metaData": meta}}
        )

    client = await mock_vco_client(handler, read_only=True)
    request = GetEnterpriseEvents(enterprise_id=7, interval=_INTERVAL, limit=2048)

    page = await client._read_enterprise_event_list_page(request)  # pyright: ignore[reportPrivateUsage]

    assert sent[0]["method"] == "event/getEnterpriseEventsList"
    assert sent[0]["params"] == {"enterpriseId": 7, "interval": _WIRE_INTERVAL, "limit": 2048}  # fmt: skip  # noqa: E501
    assert (len(page.data), page.metadata.next_page_link) == (1, "next")


def _list_reply(params: dict[str, Any]) -> object:
    if params.get("_count"):
        return {"count": 2}
    start = datetime.fromisoformat(params["interval"]["start"])
    first = "nextPageLink" not in params
    data = [event_wire(event_time=start + (HOUR if first else 2 * HOUR))]
    meta = {"more": first, "nextPageLink": "next"} if first else {"more": False}
    return {"data": data, "metaData": meta}


def _older_reply(params: dict[str, Any]) -> object:
    meta = {"limit": params["filter"]["limit"], "more": False}
    if params["filter"]["rules"]:
        return {"data": [], "metaData": meta}
    end = datetime.fromisoformat(params["interval"]["end"])
    data = [
        event_wire(event_time=end - HOUR, id_=9),
        event_wire(event_time=end - 23 * HOUR, id_=None),
    ]
    return {"data": data, "metaData": meta}


async def test_the_count_sends_the_page_request_without_limit_and_a_second_earlier(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    sent: list[dict[str, Any]] = []

    def handler(request: httpx2.Request) -> httpx2.Response:
        body = json.loads(request.content)
        sent.append(body)
        reply = (
            _older_reply
            if body["method"] == "event/getEnterpriseEvents"
            else _list_reply
        )
        return httpx2.Response(200, json={"result": reply(body["params"])})

    client = await mock_vco_client(handler, read_only=True)
    end = utc_now().replace(microsecond=0) - 2 * DAY
    interval = ApiInterval(start=end - DAY, end=end)

    result = await client.read_enterprise_events(
        7, interval, event_types=[EventType.EDGE_DOWN], filters=F.severity == "CRITICAL"
    )

    assert (len(result.rows), result.unresolved) == (2, ())
    listed = [
        b["params"] for b in sent if b["method"] == "event/getEnterpriseEventsList"
    ]
    [page, _, before, after] = sorted(
        listed, key=lambda params: ("_count" in params, "nextPageLink" in params)
    )
    assert {"filters", "sortBy"} <= page.keys()
    earlier = ApiInterval(start=end - DAY, end=end - SECOND)
    count = {name: value for name, value in page.items() if name != "limit"} | {
        "_count": True,
        "interval": earlier.model_dump(mode="json", by_alias=True),
    }
    assert before == after == count
