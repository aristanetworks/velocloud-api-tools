from typing import Any, cast

import httpx2
import pytest
from pydantic import MISSING, ValidationError
from pyvelo.client import FilterError
from pyvelo.client.enums.event import EventCategory
from pyvelo.client.filters.translate import split
from pyvelo.client.schemas.event import GetEnterpriseEvents
from pyvelo.client.vco_client import VcoClient
from pyvelo.core.filters import F, S

from ._type_support import JsonObject, MockVcoClientFactory, parse_json_object

_MAX_CALLS = 5


def _row(id_: int, **overrides: Any) -> dict[str, Any]:
    row = {
        "id": id_,
        "logicalId": f"0000000{id_}-0000-0000-0000-00000000000{id_}",
        "enterpriseName": "ent",
        "created": "2026-12-01T00:00:00.000Z",
        "eventTime": "2026-12-01T00:00:00.000Z",
        "event": "EDGE_DOWN",
        "severity": "WARNING",
        "detail": "{}",
        "edgeName": "edge-a",
    }
    return {**row, **overrides}


@pytest.fixture
def sent() -> list[dict[str, Any]]:
    return []


@pytest.fixture
def rows() -> list[dict[str, Any]]:
    return [
        _row(1, edgeId=7, category="SYSTEM", message="wan_1 down"),
        _row(
            2,
            edgeId=8,
            category="NETWORK",
            message="wanx1 down",
            eventTime="2026-12-02T00:00:00.000Z",
        ),
        _row(
            3,
            edgeId=9,
            category="SYSTEM",
            message="Link up",
            edgeName="",
            eventTime="2026-12-03T00:00:00.000Z",
        ),
    ]


@pytest.fixture
async def client(
    mock_vco_client: MockVcoClientFactory,
    sent: list[dict[str, Any]],
    rows: list[dict[str, Any]],
) -> VcoClient:
    def handler(request: httpx2.Request) -> httpx2.Response:
        body: JsonObject = parse_json_object(request.content)
        assert len(sent) < _MAX_CALLS
        sent.append(cast("dict[str, Any]", body["params"]))
        result = {"data": rows, "metaData": {"more": False}}
        return httpx2.Response(
            200, json={"jsonrpc": "2.0", "id": body["id"], "result": result}
        )

    return await mock_vco_client(handler)


async def test_a_single_condition_is_sent_under_an_and_root(
    client: VcoClient, sent: list[dict[str, Any]]
) -> None:
    _ = await client.get_enterprise_events(
        GetEnterpriseEvents(), filters=F.severity.in_(["WARNING", "ERROR"])
    ).collect(10)
    assert sent[0]["filters"] == {
        "and": [{"field": "severity", "operator": "in", "value": ["WARNING", "ERROR"]}]
    }


async def test_no_sort_sends_newest_first(
    client: VcoClient, sent: list[dict[str, Any]]
) -> None:
    _ = await client.get_enterprise_events(GetEnterpriseEvents()).collect(10)
    assert sent[0]["sortBy"] == [{"attribute": "eventTime", "type": "DESC"}]
    assert "filters" not in sent[0]


async def test_a_filtered_read_reports_the_newest_first_it_sends(
    client: VcoClient,
) -> None:
    paged = client.get_enterprise_events(
        GetEnterpriseEvents(), filters=F.severity == "WARNING"
    )
    _ = await paged.collect(10)
    assert paged.filter_report is not None
    assert paged.filter_report.sort_sent == (S.event_time.desc(),)
    assert paged.filter_report.sort_local == ()


async def test_no_sort_reports_the_newest_first_it_sends(client: VcoClient) -> None:
    paged = client.get_enterprise_events(GetEnterpriseEvents())
    _ = await paged
    assert paged.filter_report is not None
    assert paged.filter_report.sort_sent == (S.event_time.desc(),)


async def test_a_one_key_sort_also_sends_newest_first(
    client: VcoClient, sent: list[dict[str, Any]]
) -> None:
    paged = client.get_enterprise_events(GetEnterpriseEvents(), sort=[S.severity.asc()])
    _ = await paged
    assert sent[0]["sortBy"] == [
        {"attribute": "severity", "type": "ASC"},
        {"attribute": "eventTime", "type": "DESC"},
    ]
    assert paged.filter_report is not None
    assert [k.field for k in paged.filter_report.sort_sent] == [
        "severity",
        "event_time",
    ]


async def test_a_sort_naming_event_time_gets_no_second_key(
    client: VcoClient, sent: list[dict[str, Any]]
) -> None:
    _ = await client.get_enterprise_events(
        GetEnterpriseEvents(), sort=[S.severity.asc(), S.event_time.asc()]
    )
    assert sent[0]["sortBy"] == [
        {"attribute": "severity", "type": "ASC"},
        {"attribute": "eventTime", "type": "ASC"},
    ]


async def test_a_second_key_without_event_time_is_sorted_here(
    client: VcoClient, sent: list[dict[str, Any]]
) -> None:
    paged = client.get_enterprise_events(
        GetEnterpriseEvents(), sort=[S.severity.asc(), S.message.asc()]
    )
    _ = await paged
    assert [k["attribute"] for k in sent[0]["sortBy"]] == ["severity", "eventTime"]
    assert paged.filter_report is not None
    assert [k.field for k in paged.filter_report.sort_sent] == [
        "severity",
        "event_time",
    ]
    assert [k.field for k in paged.filter_report.sort_local] == ["message"]


async def test_a_given_sort_replaces_the_default_and_is_reported(
    client: VcoClient, sent: list[dict[str, Any]]
) -> None:
    paged = client.get_enterprise_events(
        GetEnterpriseEvents(), sort=[S.severity.asc(), S.event_time.desc()]
    )
    _ = await paged.collect(10)
    assert sent[0]["sortBy"] == [
        {"attribute": "severity", "type": "ASC"},
        {"attribute": "eventTime", "type": "DESC"},
    ]
    assert paged.filter_report is not None
    assert paged.filter_report.sort_sent == (S.severity.asc(), S.event_time.desc())


async def test_keys_after_the_first_are_applied_here_without_event_time(
    client: VcoClient, sent: list[dict[str, Any]]
) -> None:
    paged = client.get_enterprise_events(
        GetEnterpriseEvents(),
        sort=[S.severity.asc(), S.event.asc(), S.message.asc()],
    )
    collected = await paged.collect(10)
    assert [key["attribute"] for key in sent[0]["sortBy"]] == [
        "severity",
        "eventTime",
    ]
    assert paged.filter_report is not None
    assert paged.filter_report.sort_local == (S.event.asc(), S.message.asc())
    assert [e.id_ for e in collected.items] == [3, 2, 1]


async def test_edge_id_goes_to_the_request_field(
    client: VcoClient, sent: list[dict[str, Any]]
) -> None:
    _ = await client.get_enterprise_events(
        GetEnterpriseEvents(), filters=F.edge_id.in_([7, 8])
    ).collect(10)
    assert sent[0]["edgeId"] == [7, 8]
    assert "filters" not in sent[0]


async def test_edge_id_not_in_is_applied_here(
    client: VcoClient, sent: list[dict[str, Any]]
) -> None:
    paged = client.get_enterprise_events(
        GetEnterpriseEvents(), filters=F.edge_id.not_in([7])
    )
    collected = await paged.collect(10)
    assert "edgeId" not in sent[0]
    assert [e.edge_id for e in collected.items] == [8, 9]
    assert paged.filter_report is not None
    assert paged.filter_report.local == (F.edge_id.not_in([7]),)


async def test_category_is_applied_here(client: VcoClient) -> None:
    paged = client.get_enterprise_events(
        GetEnterpriseEvents(), filters=F.category == "SYSTEM"
    )
    items = (await paged.collect(10)).items
    assert len(items) == 2
    assert all(i.category == EventCategory.SYSTEM for i in items)
    assert paged.filter_report is not None
    assert paged.filter_report.local == (F.category == "SYSTEM",)


async def test_event_time_is_applied_here(client: VcoClient) -> None:
    paged = client.get_enterprise_events(
        GetEnterpriseEvents(), filters=F.event_time >= "2026-12-02T00:00:00Z"
    )
    assert [e.id_ for e in await paged] == [2, 3]


async def test_a_like_wildcard_in_message_is_matched_here(
    client: VcoClient, sent: list[dict[str, Any]]
) -> None:
    paged = client.get_enterprise_events(
        GetEnterpriseEvents(), filters=F.message.contains("wan_1")
    )
    collected = await paged.collect(10)
    assert "filters" not in sent[0]
    assert [e.id_ for e in collected.items] == [1]
    assert paged.filter_report is not None
    assert paged.filter_report.local == (F.message.contains("wan_1"),)


async def test_message_text_is_matched_without_case_here(client: VcoClient) -> None:
    paged = client.get_enterprise_events(
        GetEnterpriseEvents(),
        filters=F.message.contains("LINK") | F.message.contains("wan_1"),
    )
    assert [e.id_ for e in await paged] == [1, 3]


async def test_edge_name_is_sent_as_the_vco_name(
    client: VcoClient, sent: list[dict[str, Any]]
) -> None:
    _ = await client.get_enterprise_events(
        GetEnterpriseEvents(), filters=F.edge_name == "edge-a"
    ).collect(10)
    assert sent[0]["filters"] == {
        "and": [{"field": "edgeName", "operator": "is", "value": "edge-a"}]
    }


async def test_a_negation_applied_here_keeps_null_segments(
    client: VcoClient, rows: list[dict[str, Any]]
) -> None:
    rows.append(
        _row(4, edgeId=7, category="SYSTEM", message="m", segmentName="seg-a_b")
    )
    items = await client.get_enterprise_events(
        GetEnterpriseEvents(), filters=F.segment_name.not_contains("a_b")
    )
    assert [e.id_ for e in items] == [1, 2, 3]
    assert all(e.segment_name is MISSING for e in items)


async def test_a_negation_applied_here_keeps_null_usernames(
    client: VcoClient, rows: list[dict[str, Any]]
) -> None:
    rows.append(
        _row(4, edgeId=7, category="SYSTEM", message="m", enterpriseUsername="a_b@x")
    )
    items = await client.get_enterprise_events(
        GetEnterpriseEvents(), filters=F.enterprise_username.not_contains("a_b")
    )
    assert [e.id_ for e in items] == [1, 2, 3]


async def test_a_negation_applied_here_drops_null_edges(client: VcoClient) -> None:
    items = await client.get_enterprise_events(
        GetEnterpriseEvents(), filters=F.edge_name.not_contains("a_b")
    )
    assert [e.id_ for e in items] == [1, 2]
    assert all(e.edge_name is not MISSING for e in items)


async def test_a_null_test_in_a_group_applied_here_matches_blank_rows(
    client: VcoClient, rows: list[dict[str, Any]]
) -> None:
    rows.append(_row(4, edgeId=7, category="SECURITY", message="m", segmentName="seg"))
    rows.append(_row(5, edgeId=7, category="NETWORK", message="m", segmentName="seg"))
    rows.append(_row(6, edgeId=7, category="NETWORK", message="m", segmentName=""))
    items = await client.get_enterprise_events(
        GetEnterpriseEvents(),
        filters=F.segment_name.is_null() | (F.category == "SECURITY"),
    )
    assert [e.id_ for e in items] == [1, 2, 3, 4, 6]


@pytest.mark.parametrize("field", ["edge_name", "segment_name", "enterprise_username"])
def test_a_blanked_text_field_takes_a_null_test(field: str) -> None:
    plan = split(getattr(F, field).is_null(), GetEnterpriseEvents.filterable, None)
    assert plan.server is not None


def test_message_still_takes_a_null_test() -> None:
    plan = split(F.message.is_null(), GetEnterpriseEvents.filterable, None)
    assert plan.server is not None


def test_a_raw_filter_on_the_request_is_refused() -> None:
    with pytest.raises(ValidationError, match="filters="):
        _ = GetEnterpriseEvents.model_validate(
            {
                "filters": {
                    "and": [{"field": "severity", "operator": "is", "value": "INFO"}]
                }
            }
        )


def test_a_raw_sort_on_the_request_is_refused() -> None:
    with pytest.raises(ValidationError, match="sort="):
        _ = GetEnterpriseEvents.model_validate(
            {"sortBy": [{"attribute": "eventTime", "type": "ASC"}]}
        )


def test_severity_takes_no_contains() -> None:
    with pytest.raises(FilterError, match="does not take 'contains'"):
        _ = split(F.severity.contains("WARN"), GetEnterpriseEvents.filterable, None)


async def test_an_edge_id_the_request_already_sets_is_not_replaced(
    client: VcoClient,
) -> None:
    with pytest.raises(FilterError, match="already sets 'edge_id'"):
        _ = client.get_enterprise_events(
            GetEnterpriseEvents(edge_id=1), filters=F.edge_id == 7
        )


def test_an_event_type_the_enum_lacks_is_refused() -> None:
    with pytest.raises(FilterError, match="'event'"):
        _ = split(F.event == "NOT_AN_EVENT", GetEnterpriseEvents.filterable, None)


async def test_a_row_with_an_unknown_event_type_is_still_read(
    client: VcoClient, rows: list[dict[str, Any]]
) -> None:
    rows.append(_row(4, event="NOT_AN_EVENT", edgeId=7, category="SYSTEM", message="m"))
    collected = await client.get_enterprise_events(GetEnterpriseEvents()).collect(10)
    assert [item.event for item in collected.items][-1] == "NOT_AN_EVENT"


async def test_newest_first_is_sent_and_reported_when_every_caller_key_is_local(
    client: VcoClient, sent: list[dict[str, Any]]
) -> None:
    paged = client.get_enterprise_events(GetEnterpriseEvents(), sort=[S.category.asc()])
    collected = await paged.collect(10)
    assert sent[0]["sortBy"] == [{"attribute": "eventTime", "type": "DESC"}]
    assert paged.filter_report is not None
    assert paged.filter_report.sort_sent == (S.event_time.desc(),)
    assert paged.filter_report.sort_local == (S.category.asc(),)
    assert [e.id_ for e in collected.items] == [2, 1, 3]


async def test_newest_first_follows_the_callers_key_that_reaches_the_vco(
    client: VcoClient, sent: list[dict[str, Any]]
) -> None:
    paged = client.get_enterprise_events(
        GetEnterpriseEvents(), sort=[S.severity.asc(), S.category.asc()]
    )
    _ = await paged.collect(10)
    assert sent[0]["sortBy"] == [
        {"attribute": "severity", "type": "ASC"},
        {"attribute": "eventTime", "type": "DESC"},
    ]
    assert paged.filter_report is not None
    assert paged.filter_report.sort_sent == (S.severity.asc(), S.event_time.desc())
    assert paged.filter_report.sort_local == (S.category.asc(),)


async def test_event_time_named_past_the_wire_takes_the_second_keys_place(
    client: VcoClient, sent: list[dict[str, Any]]
) -> None:
    paged = client.get_enterprise_events(
        GetEnterpriseEvents(),
        sort=[S.severity.asc(), S.event.asc(), S.event_time.asc()],
    )
    collected = await paged.collect(10)
    assert sent[0]["sortBy"] == [
        {"attribute": "severity", "type": "ASC"},
        {"attribute": "eventTime", "type": "DESC"},
    ]
    assert paged.filter_report is not None
    assert paged.filter_report.sort_sent == (S.severity.asc(), S.event_time.desc())
    assert paged.filter_report.sort_local == (S.event.asc(), S.event_time.asc())
    assert [e.id_ for e in collected.items] == [1, 2, 3]
