import pytest
from pydantic import MISSING, ValidationError
from pyvelo.client import FilterError
from pyvelo.client.enums.event import EventCategory
from pyvelo.client.filters.report import QuickSearchReport
from pyvelo.client.filters.translate import split
from pyvelo.client.schemas.event import GetEnterpriseEvents
from pyvelo.client.vco_client import VcoClient
from pyvelo.core.filters import F, S
from pyvelo.testing import MockVcoClientFactory

from ._type_support import JsonObject, JsonValue, paged_rows_handler


def _row(id_: int, **overrides: JsonValue) -> JsonObject:
    row: JsonObject = {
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
def rows() -> list[JsonObject]:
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
    sent: list[JsonObject],
    rows: list[JsonObject],
) -> VcoClient:
    return await mock_vco_client(paged_rows_handler(sent, rows))


async def test_a_single_condition_is_sent_under_an_and_root(
    client: VcoClient, sent: list[JsonObject]
) -> None:
    _ = (
        await client.event.get_enterprise_events.where(
            filters=F.severity.in_(["WARNING", "ERROR"])
        )
        .send(GetEnterpriseEvents())
        .collect(10)
    )
    assert sent[0]["filters"] == {
        "and": [{"field": "severity", "operator": "in", "value": ["WARNING", "ERROR"]}]
    }


async def test_no_sort_sends_newest_first(
    client: VcoClient, sent: list[JsonObject]
) -> None:
    _ = await client.event.get_enterprise_events.send(GetEnterpriseEvents()).collect(10)
    assert sent[0]["sortBy"] == [{"attribute": "eventTime", "type": "DESC"}]
    assert "filters" not in sent[0]


async def test_a_filtered_read_reports_the_newest_first_it_sends(
    client: VcoClient,
) -> None:
    paged = client.event.get_enterprise_events.where(
        filters=F.severity == "WARNING"
    ).send(GetEnterpriseEvents())
    _ = await paged.collect(10)
    assert paged.filter_report is not None
    assert paged.filter_report.sort_sent == (S.event_time.desc(),)
    assert paged.filter_report.sort_local == ()


async def test_no_sort_reports_the_newest_first_it_sends(client: VcoClient) -> None:
    paged = client.event.get_enterprise_events.send(GetEnterpriseEvents())
    _ = await paged
    assert paged.filter_report is not None
    assert paged.filter_report.sort_sent == (S.event_time.desc(),)


async def test_an_event_time_sort_is_sent_alone(
    client: VcoClient, sent: list[JsonObject]
) -> None:
    paged = client.event.get_enterprise_events.where(sort=[S.event_time.asc()]).send(
        GetEnterpriseEvents()
    )
    _ = await paged
    assert sent[0]["sortBy"] == [{"attribute": "eventTime", "type": "ASC"}]
    assert paged.filter_report is not None
    assert paged.filter_report.sort_sent == (S.event_time.asc(),)
    assert paged.filter_report.sort_local == ()


@pytest.mark.parametrize(
    "field", ["severity", "event", "category", "edge_id", "edge_name", "message"]
)
def test_a_sort_on_another_field_is_refused_naming_event_time(field: str) -> None:
    with pytest.raises(FilterError, match=r"not sortable.*event_time"):
        _ = split(
            None, GetEnterpriseEvents.filterable, None, sort=[getattr(S, field).asc()]
        )


def test_a_second_sort_key_is_refused() -> None:
    sort = [S.event_time.desc(), S.severity.asc()]
    with pytest.raises(FilterError, match=r"'severity' is not sortable"):
        _ = split(None, GetEnterpriseEvents.filterable, None, sort=sort)


async def test_edge_id_goes_to_the_request_field(
    client: VcoClient, sent: list[JsonObject]
) -> None:
    _ = (
        await client.event.get_enterprise_events.where(filters=F.edge_id.in_([7, 8]))
        .send(GetEnterpriseEvents())
        .collect(10)
    )
    assert sent[0]["edgeId"] == [7, 8]
    assert "filters" not in sent[0]


async def test_edge_id_not_in_is_applied_here(
    client: VcoClient, sent: list[JsonObject]
) -> None:
    paged = client.event.get_enterprise_events.where(
        filters=F.edge_id.not_in([7])
    ).send(GetEnterpriseEvents())
    collected = await paged.collect(10)
    assert "edgeId" not in sent[0]
    assert [e.edge_id for e in collected.items] == [8, 9]
    assert paged.filter_report is not None
    assert paged.filter_report.local == (F.edge_id.not_in([7]),)


async def test_category_is_applied_here(client: VcoClient) -> None:
    paged = client.event.get_enterprise_events.where(
        filters=F.category == "SYSTEM"
    ).send(GetEnterpriseEvents())
    items = (await paged.collect(10)).items
    assert len(items) == 2
    assert all(i.category == EventCategory.SYSTEM for i in items)
    assert paged.filter_report is not None
    assert paged.filter_report.local == (F.category == "SYSTEM",)


async def test_event_time_is_applied_here(client: VcoClient) -> None:
    paged = client.event.get_enterprise_events.where(
        filters=F.event_time >= "2026-12-02T00:00:00Z"
    ).send(GetEnterpriseEvents())
    assert [e.id_ for e in await paged] == [2, 3]


async def test_a_like_wildcard_in_message_is_matched_here(
    client: VcoClient, sent: list[JsonObject]
) -> None:
    paged = client.event.get_enterprise_events.where(
        filters=F.message.contains("wan_1")
    ).send(GetEnterpriseEvents())
    collected = await paged.collect(10)
    assert "filters" not in sent[0]
    assert [e.id_ for e in collected.items] == [1]
    assert paged.filter_report is not None
    assert paged.filter_report.local == (F.message.contains("wan_1"),)


async def test_message_text_is_matched_without_case_here(client: VcoClient) -> None:
    paged = client.event.get_enterprise_events.where(
        filters=F.message.contains("LINK") | F.message.contains("wan_1")
    ).send(GetEnterpriseEvents())
    assert [e.id_ for e in await paged] == [1, 3]


async def test_edge_name_is_sent_as_the_vco_name(
    client: VcoClient, sent: list[JsonObject]
) -> None:
    _ = (
        await client.event.get_enterprise_events.where(filters=F.edge_name == "edge-a")
        .send(GetEnterpriseEvents())
        .collect(10)
    )
    assert sent[0]["filters"] == {
        "and": [{"field": "edgeName", "operator": "is", "value": "edge-a"}]
    }


async def test_a_negation_applied_here_keeps_null_segments(
    client: VcoClient, rows: list[JsonObject]
) -> None:
    rows.append(
        _row(4, edgeId=7, category="SYSTEM", message="m", segmentName="seg-a_b")
    )
    items = await client.event.get_enterprise_events.where(
        filters=F.segment_name.not_contains("a_b")
    ).send(GetEnterpriseEvents())
    assert [e.id_ for e in items] == [1, 2, 3]
    assert all(e.segment_name is MISSING for e in items)


async def test_a_negation_applied_here_keeps_null_usernames(
    client: VcoClient, rows: list[JsonObject]
) -> None:
    rows.append(
        _row(4, edgeId=7, category="SYSTEM", message="m", enterpriseUsername="a_b@x")
    )
    items = await client.event.get_enterprise_events.where(
        filters=F.enterprise_username.not_contains("a_b")
    ).send(GetEnterpriseEvents())
    assert [e.id_ for e in items] == [1, 2, 3]


async def test_a_negation_applied_here_drops_null_edges(client: VcoClient) -> None:
    items = await client.event.get_enterprise_events.where(
        filters=F.edge_name.not_contains("a_b")
    ).send(GetEnterpriseEvents())
    assert [e.id_ for e in items] == [1, 2]
    assert all(e.edge_name is not MISSING for e in items)


async def test_a_null_test_in_a_group_applied_here_matches_blank_rows(
    client: VcoClient, rows: list[JsonObject]
) -> None:
    rows.append(_row(4, edgeId=7, category="SECURITY", message="m", segmentName="seg"))
    rows.append(_row(5, edgeId=7, category="NETWORK", message="m", segmentName="seg"))
    rows.append(_row(6, edgeId=7, category="NETWORK", message="m", segmentName=""))
    items = await client.event.get_enterprise_events.where(
        filters=F.segment_name.is_null() | (F.category == "SECURITY")
    ).send(GetEnterpriseEvents())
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
        _ = client.event.get_enterprise_events.where(filters=F.edge_id == 7).send(
            GetEnterpriseEvents(edge_id=1)
        )


def test_an_event_type_the_enum_lacks_is_refused() -> None:
    with pytest.raises(FilterError, match="'event'"):
        _ = split(F.event == "NOT_AN_EVENT", GetEnterpriseEvents.filterable, None)


async def test_a_row_with_an_unknown_event_type_is_still_read(
    client: VcoClient, rows: list[JsonObject]
) -> None:
    rows.append(_row(4, event="NOT_AN_EVENT", edgeId=7, category="SYSTEM", message="m"))
    collected = await client.event.get_enterprise_events.send(
        GetEnterpriseEvents()
    ).collect(10)
    assert [item.event for item in collected.items][-1] == "NOT_AN_EVENT"


async def test_quick_search_is_sent_and_reported(
    client: VcoClient, sent: list[JsonObject]
) -> None:
    paged = client.event.get_enterprise_events.where(quick_search="wan").send(
        GetEnterpriseEvents()
    )
    _ = await paged
    assert sent[0]["quickSearch"] == "wan"
    assert paged.filter_report is not None
    quick = GetEnterpriseEvents.filterable.quick_search
    assert quick is not None
    assert paged.filter_report.quick_search == QuickSearchReport("wan", quick.fields)
