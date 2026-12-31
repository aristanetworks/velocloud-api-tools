import json
from datetime import UTC, datetime, timedelta
from typing import Any, final

import httpx2
import pytest
from firewall_search import ENTERPRISE_LOGICAL_ID, ROW_REPLY_PAGE
from pyvelo.client import FilterError, Paged, VcoOperationError
from pyvelo.client.exceptions import OtherEnterpriseNamedError, VcoHttpError
from pyvelo.client.groups.firewall import FirewallGroup
from pyvelo.client.schemas.firewall_log import FirewallLogEntry, GetFirewallLogs
from pyvelo.client.schemas.search import ReplyForm
from pyvelo.core import ApiInterval
from pyvelo.core.filters import F
from pyvelo.testing import MockVcoClientFactory

START = datetime(2026, 1, 1, tzinfo=UTC)
HOUR = ApiInterval(start=START, end=START + timedelta(hours=1))
RETENTION = "the VCO keeps about 7 to 14 days of firewall logs"
HIT_NOTES = ("served by hit replies", "rows arrive newest first", RETENTION)
ROW_NOTES = ("served by row replies", "rows arrive oldest first", RETENTION)

built_row_reply_source: dict[str, Any] = ROW_REPLY_PAGE["data"][0]["_source"]
built_row_reply_rows: list[dict[str, Any]] = [
    {"_source": {**built_row_reply_source, "edgeName": "edge-a"}},
    {"_source": {**built_row_reply_source, "edgeName": "edge-b"}},
    {"_source": {**built_row_reply_source, "edgeName": "EDGE-A2"}},
]


def _iso(moment: datetime) -> str:
    return moment.isoformat().replace("+00:00", "Z")


def _hit_row(n: int, moment: datetime) -> dict[str, Any]:
    return {
        "_index": "fw-1",
        "_id": f"id-{n}",
        "_source": {"timestamp": _iso(moment), "sessionId": n},
    }


def _hit_rows(count: int, step: timedelta) -> list[dict[str, Any]]:
    return [_hit_row(n, START + n * step) for n in reversed(range(count))]


def _parse(value: str) -> datetime:
    return datetime.fromisoformat(value)


@final
class FakeSearch:
    def __init__(
        self,
        rows: list[dict[str, Any]],
        *,
        form: ReplyForm = "hit",
        max_limit: int = 2000,
        unstable: bool = False,
    ) -> None:
        self.rows = rows
        self.form = form
        self.max_limit = max_limit
        self.unstable = unstable
        self.calls: list[dict[str, str]] = []
        self.enterprises_asked: list[int | None] = []

    def __call__(self, request: httpx2.Request) -> httpx2.Response:
        if request.method == "POST":
            body = json.loads(request.content)
            assert body["method"] == "enterprise/getEnterprise"
            self.enterprises_asked.append(body["params"].get("enterpriseId"))
            enterprise = {
                "id": 7,
                "created": "2020-01-01T00:00:00.000Z",
                "name": "Ent",
                "logicalId": ENTERPRISE_LOGICAL_ID,
            }
            return httpx2.Response(200, json={"jsonrpc": "2.0", "result": enterprise})
        assert request.url.path == (
            f"/api/search/v1/enterprises/{ENTERPRISE_LOGICAL_ID}/edgeFirewall"
        )
        params = dict(request.url.params)
        self.calls.append(params)
        start, end = _parse(params["startTime"]), _parse(params["endTime"])
        inside = [
            row
            for row in self.rows
            if start <= _parse(row["_source"]["timestamp"]) <= end
        ]
        offset, size = int(params["from"]), int(params["size"])
        if self.unstable and offset == size < len(inside):
            inside[size - 1], inside[size] = inside[size], inside[size - 1]
        if self.form == "row":
            size = min(size, self.max_limit)
        meta: dict[str, Any] = {"limit": size, "more": offset + size < len(inside)}
        if self.form == "row":
            meta["maxLimit"] = self.max_limit
        page = inside[offset : offset + size]
        return httpx2.Response(
            200, json={"count": len(inside), "data": page, "metaData": meta}
        )


def _request(**kwargs: Any) -> GetFirewallLogs:
    return GetFirewallLogs(enterprise_id=7, interval=HOUR, **kwargs)


async def test_a_read_without_filters_pages_by_offset_and_reports_late(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    server = FakeSearch(_hit_rows(3, timedelta(minutes=1)))
    client = await mock_vco_client(server)
    paged = client.firewall.get_firewall_logs(_request(limit=2))

    assert isinstance(paged, Paged)
    assert paged.filter_report is None
    entries = await paged

    assert [type(e) for e in entries] == [FirewallLogEntry] * 3
    assert [e.session_id for e in entries] == [2, 1, 0]
    assert [(c["from"], c["size"]) for c in server.calls] == [("0", "2"), ("2", "2")]
    assert server.calls[0]["startTime"] == "2026-01-01T00:00:00.000Z"
    assert server.calls[0]["endTime"] == "2026-01-01T01:00:00.000Z"
    report = paged.filter_report
    assert report is not None
    assert report.sent == report.local == ()
    assert report.notes == HIT_NOTES


async def test_the_read_looks_up_the_enterprise_its_request_names(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    server = FakeSearch(_hit_rows(1, timedelta(minutes=1)))
    client = await mock_vco_client(server)

    _ = await client.firewall.get_firewall_logs(_request())

    assert server.enterprises_asked == [7]


async def test_a_read_that_names_no_enterprise_looks_up_the_session_s_own(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    server = FakeSearch(_hit_rows(1, timedelta(minutes=1)))
    client = await mock_vco_client(server)

    _ = await client.firewall.get_firewall_logs(GetFirewallLogs(interval=HOUR))

    assert server.enterprises_asked == [None]


async def test_a_read_that_names_no_enterprise_looks_up_the_one_of_its_group(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    server = FakeSearch(_hit_rows(1, timedelta(minutes=1)))
    group = FirewallGroup(await mock_vco_client(server), enterprise_id=42)

    _ = await group.get_firewall_logs(GetFirewallLogs(interval=HOUR))

    assert server.enterprises_asked == [42]


async def test_firewall_logs_of_another_enterprise_are_refused(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    server = FakeSearch(_hit_rows(1, timedelta(minutes=1)))
    group = FirewallGroup(await mock_vco_client(server), enterprise_id=42)

    with pytest.raises(OtherEnterpriseNamedError) as refused:
        _ = group.get_firewall_logs(_request())

    assert (refused.value.own, refused.value.named) == (42, 7)
    assert server.enterprises_asked == []
    assert server.calls == []


async def test_firewall_logs_are_read_for_the_enterprise_that_was_checked(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    server = FakeSearch(_hit_rows(1, timedelta(minutes=1)))
    group = FirewallGroup(await mock_vco_client(server), enterprise_id=7)
    request = _request()
    read = group.get_firewall_logs(request)
    request.enterprise_id = 9

    _ = await read

    assert server.enterprises_asked == [7]


async def test_a_filtered_read_asks_for_one_row_first_then_sends_the_filter(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    server = FakeSearch(_hit_rows(2, timedelta(minutes=1)))
    client = await mock_vco_client(server)

    entries = await client.firewall.get_firewall_logs(
        _request(), filters=F.session_id == 1
    )

    probe, page = server.calls
    assert (probe["from"], probe["size"]) == ("0", "1")
    assert "SESSION_ID" not in probe
    assert page["SESSION_ID"] == '{"IS":1}'
    assert (page["from"], page["size"]) == ("0", "1000")
    assert [e.session_id for e in entries] == [1, 0]


async def test_a_text_condition_on_hit_replies_is_sent_and_tested_again(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    server = FakeSearch(_hit_rows(2, timedelta(minutes=1)))
    client = await mock_vco_client(server)
    paged = client.firewall.get_firewall_logs(
        _request(), filters=F.edge_name == "edge-a"
    )

    assert await paged == []
    assert server.calls[-1]["EDGE_NAME"] == '{"IS":"edge-a"}'
    report = paged.filter_report
    assert report is not None
    assert report.sent == report.local == (F.edge_name == "edge-a",)


async def test_row_replies_test_free_text_in_pyvelo(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    server = FakeSearch(built_row_reply_rows, form="row")
    client = await mock_vco_client(server)
    paged = client.firewall.get_firewall_logs(
        _request(), filters=F.edge_name.contains("edge-a")
    )

    entries = await paged

    assert [e.edge_name for e in entries] == ["edge-a", "EDGE-A2"]
    assert all("EDGE_NAME" not in call for call in server.calls)
    report = paged.filter_report
    assert report is not None
    assert report.sent == ()
    assert report.local == (F.edge_name.contains("edge-a"),)
    assert report.notes == ROW_NOTES


async def test_a_deep_hit_interval_is_split_into_windows_reading_every_row_once(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    server = FakeSearch(_hit_rows(25_000, timedelta(milliseconds=100)))
    client = await mock_vco_client(server)
    paged = client.firewall.get_firewall_logs(_request())

    entries = await paged

    assert len(entries) == 25_000
    assert len({e.search_id for e in entries}) == 25_000
    assert [e.session_id for e in entries] == list(reversed(range(25_000)))
    assert all(int(c["from"]) + int(c["size"]) <= 10_000 for c in server.calls)
    report = paged.filter_report
    assert report is not None
    assert report.notes == HIT_NOTES


async def test_a_deep_hit_read_the_search_api_filters_is_not_held_to_a_scan_budget(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    rows = _hit_rows(25_000, timedelta(milliseconds=100))
    for row in rows:
        row["_source"]["edgeName"] = "edge-a"
    client = await mock_vco_client(FakeSearch(rows))
    paged = client.firewall.get_firewall_logs(
        _request(), filters=F.edge_name == "edge-a"
    )

    entries = await paged

    assert len(entries) == 25_000
    assert not paged.truncated


async def test_a_filter_no_reply_form_takes_is_refused_before_any_call(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    server = FakeSearch([])
    client = await mock_vco_client(server)

    with pytest.raises(FilterError, match="no_such_field"):
        _ = client.firewall.get_firewall_logs(_request(), filters=F.no_such_field == 1)
    assert server.calls == []


async def test_an_empty_hit_page_short_of_the_count_raises(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    def handler(request: httpx2.Request) -> httpx2.Response:
        if request.method == "POST":
            return FakeSearch([])(request)
        meta = {"limit": 1000, "more": True}
        return httpx2.Response(200, json={"count": 5, "data": [], "metaData": meta})

    client = await mock_vco_client(handler)

    with pytest.raises(VcoOperationError, match=r"offset 0 is empty .* 5 entries"):
        await client.firewall.get_firewall_logs(_request())


async def test_more_rows_at_one_timestamp_than_the_window_raises(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    server = FakeSearch([_hit_row(n, START) for n in range(10_001)])
    client = await mock_vco_client(server)

    with pytest.raises(VcoOperationError, match="narrower filter"):
        await client.firewall.get_firewall_logs(_request())


async def test_an_empty_interval_reads_nothing_and_reports(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    client = await mock_vco_client(FakeSearch([]))
    paged = client.firewall.get_firewall_logs(_request())

    assert await paged == []
    assert paged.filter_report is not None


async def test_the_report_is_kept_by_a_second_read(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    client = await mock_vco_client(FakeSearch(_hit_rows(2, timedelta(minutes=1))))
    paged = client.firewall.get_firewall_logs(_request())

    _ = await paged
    report = paged.filter_report
    _ = await paged

    assert paged.filter_report is report


async def test_a_refused_search_surfaces_unchanged(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    def handler(request: httpx2.Request) -> httpx2.Response:
        if request.method == "POST":
            return FakeSearch([])(request)
        return httpx2.Response(400, text="unknown parameter")

    client = await mock_vco_client(handler)

    with pytest.raises(VcoHttpError, match="unknown parameter"):
        await client.firewall.get_firewall_logs(_request())


async def test_forbidden_firewall_search_names_the_privilege(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    def handler(request: httpx2.Request) -> httpx2.Response:
        if request.method == "POST":
            return FakeSearch([])(request)
        return httpx2.Response(403, text="Forbidden")

    client = await mock_vco_client(handler)

    with pytest.raises(VcoHttpError) as caught:
        await client.firewall.get_firewall_logs(_request())

    assert caught.value.status_code == 403
    assert str(caught.value) == (
        "HTTP 403: needs the READ_FIREWALL_LOGS_SEARCH_SERVICE privilege: Forbidden"
    )


async def test_collect_on_a_read_tested_in_pyvelo_asks_for_full_pages(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    server = FakeSearch(built_row_reply_rows * 5, form="row")
    client = await mock_vco_client(server)
    paged = client.firewall.get_firewall_logs(
        _request(), filters=F.edge_name.contains("a")
    )

    got = await paged.collect(2)

    assert [e.edge_name for e in got.items] == ["edge-a", "EDGE-A2"]
    assert [call["size"] for call in server.calls] == ["1", "1000"]


async def test_row_reply_pages_keep_within_the_max_limit(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    server = FakeSearch(built_row_reply_rows, form="row", max_limit=2)
    client = await mock_vco_client(server)

    entries = await client.firewall.get_firewall_logs(_request())

    assert len(entries) == 3
    assert [(c["from"], c["size"]) for c in server.calls] == [("0", "1000"), ("2", "2")]


async def test_a_filtered_read_of_an_empty_interval_stops_after_one_row_call(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    server = FakeSearch([])
    client = await mock_vco_client(server)
    paged = client.firewall.get_firewall_logs(_request(), filters=F.session_id == 1)

    assert await paged == []
    assert [call["size"] for call in server.calls] == ["1"]
    assert paged.filter_report is not None


async def test_a_window_whose_pages_repeat_one_row_and_skip_another_is_read_again(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    server = FakeSearch(_hit_rows(5, timedelta(minutes=1)), unstable=True)
    client = await mock_vco_client(server)
    paged = client.firewall.get_firewall_logs(_request(limit=2))

    entries = await paged

    assert [e.session_id for e in entries] == [4, 3, 1, 0, 2]
    assert not paged.truncated
    assert paged.missing == 0


async def test_a_millisecond_still_short_of_its_count_is_reported_as_missing_rows(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    server = FakeSearch([_hit_row(n, START) for n in range(5)], unstable=True)
    client = await mock_vco_client(server)
    paged = client.firewall.get_firewall_logs(_request(limit=2))

    entries = await paged

    assert [e.session_id for e in entries] == [0, 1, 3, 4]
    assert (paged.truncated, paged.truncated_reason) == (True, "short_of_count")
    assert paged.missing == 1
    last = server.calls[-1]
    assert last["startTime"] == last["endTime"] == "2026-01-01T00:00:00.000Z"


async def test_a_row_repeated_within_one_page_is_returned_once(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    rows = _hit_rows(3, timedelta(minutes=1))
    client = await mock_vco_client(FakeSearch([*rows[:2], rows[1], rows[2]]))

    entries = await client.firewall.get_firewall_logs(_request())

    assert [e.session_id for e in entries] == [2, 1, 0]


async def test_a_row_reply_ending_on_an_empty_page_short_of_its_count_is_missing_rows(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    def handler(request: httpx2.Request) -> httpx2.Response:
        if request.method == "POST":
            return FakeSearch([])(request)
        offset = int(request.url.params["from"])
        page = built_row_reply_rows if offset == 0 else []
        meta = {"limit": 3, "more": True, "maxLimit": 3}
        return httpx2.Response(200, json={"count": 5, "data": page, "metaData": meta})

    client = await mock_vco_client(handler)
    paged = client.firewall.get_firewall_logs(_request())

    assert len(await paged) == 3
    assert (paged.truncated_reason, paged.missing) == ("short_of_count", 2)
