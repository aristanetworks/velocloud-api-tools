from datetime import UTC, datetime

import pytest
from pydantic import ValidationError
from pyvelo.client import FilterError, VcoScanBudgetError
from pyvelo.client.enums import AlertState
from pyvelo.client.filters.spec import Server
from pyvelo.client.filters.translate import split
from pyvelo.client.filters.wire import ALERTS_WIRE
from pyvelo.client.schemas.alert_filter_spec import EVERY_ALERT
from pyvelo.client.schemas.event import GetEnterpriseAlertsList
from pyvelo.client.vco_client import VcoClient
from pyvelo.core import ApiInterval
from pyvelo.core.filters import All, Condition, F, Op, S, Scalar
from pyvelo.testing import MockVcoClientFactory

from ._type_support import (
    JsonObject,
    JsonValue,
    json_list,
    json_object,
    paged_rows_handler,
)

INTERVAL = ApiInterval(
    start=datetime(2026, 12, 1, tzinfo=UTC), end=datetime(2026, 12, 10, tzinfo=UTC)
)
EVERY_CONFIG_OR = {
    "or": [
        {"field": "enterpriseAlertConfigurationId", "operator": "isNull"},
        {"field": "enterpriseAlertConfigurationId", "operator": "isNotNull"},
    ]
}
SPEC = GetEnterpriseAlertsList.filterable


def _row(id_: int, alert_type: str, **overrides: JsonValue) -> JsonObject:
    row: JsonObject = {
        "id": id_,
        "type": alert_type,
        "name": alert_type,
        "state": "NO_RECIPIENTS",
        "triggerTime": f"2026-12-0{id_}T00:00:00.000Z",
        "enterpriseId": 1,
        "edgeId": 7,
        "edgeName": "Edge-A",
        "linkName": None,
        "enterpriseAlertConfigurationId": None,
    }
    return {**row, **overrides}


@pytest.fixture
def rows() -> list[JsonObject]:
    return [
        _row(1, "EDGE_DOWN"),
        _row(2, "EDGE_BFD_NEIGHBOR_DOWN", enterpriseAlertConfigurationId=4),
        _row(3, "LINK_DOWN", edgeId=8, linkName="WAN-1", state="PENDING"),
        _row(4, "LINK_UP", edgeId=9, edgeName="edge-b", linkName="lte_x"),
    ]


@pytest.fixture
async def client(
    mock_vco_client: MockVcoClientFactory,
    sent: list[JsonObject],
    rows: list[JsonObject],
) -> VcoClient:
    return await mock_vco_client(paged_rows_handler(sent, rows))


def _request() -> GetEnterpriseAlertsList:
    return GetEnterpriseAlertsList(enterprise_id=1, interval=INTERVAL)


async def test_no_filter_sends_no_filters_and_newest_first(
    client: VcoClient, sent: list[JsonObject]
) -> None:
    paged = client.enterprise.get_enterprise_alerts.send(_request())
    _ = await paged
    assert "filters" not in sent[0]
    assert sent[0]["sortBy"] == [{"attribute": "triggerTime", "type": "DESC"}]
    assert sent[0]["enterpriseId"] == 1
    assert paged.filter_report is not None
    assert paged.filter_report.sort_sent == (S.trigger_time.desc(),)


async def test_a_state_filter_is_sent_with_the_widening(
    client: VcoClient, sent: list[JsonObject]
) -> None:
    paged = client.enterprise.get_enterprise_alerts.where(
        filters=F.state == "PENDING"
    ).send(_request())
    _ = await paged
    assert sent[0]["filters"] == {
        "and": [
            {"field": "state", "operator": "is", "value": "PENDING"},
            EVERY_CONFIG_OR,
        ]
    }
    assert paged.filter_report is not None
    assert paged.filter_report.sent == (F.state == "PENDING",)
    assert paged.filter_report.local == ()
    assert paged.filter_report.widened == (EVERY_ALERT.every,)


async def test_a_state_list_the_vco_takes_is_sent(
    client: VcoClient, sent: list[JsonObject]
) -> None:
    states = F.state.in_(["NO_RECIPIENTS", "PENDING"])
    _ = await client.enterprise.get_enterprise_alerts.where(filters=states).send(
        _request()
    )
    assert json_list(json_object(sent[0]["filters"])["and"])[0] == {
        "field": "state",
        "operator": "in",
        "value": ["NO_RECIPIENTS", "PENDING"],
    }


async def test_a_state_the_vco_refuses_is_matched_here(
    client: VcoClient, sent: list[JsonObject], rows: list[JsonObject]
) -> None:
    rows.append(_row(5, "EDGE_UP", state="CLEARED"))
    paged = client.enterprise.get_enterprise_alerts.where(
        filters=F.state == "CLEARED"
    ).send(_request())
    assert [a.id_ for a in await paged] == [5]
    assert "filters" not in sent[0]
    assert paged.filter_report is not None
    assert paged.filter_report.local == (F.state == "CLEARED",)


async def test_a_configuration_filter_is_sent_without_the_widening(
    client: VcoClient, sent: list[JsonObject]
) -> None:
    paged = client.enterprise.get_enterprise_alerts.where(
        filters=F.alert_configuration_id.is_not_null()
    ).send(_request())
    _ = await paged
    assert sent[0]["filters"] == {
        "field": "enterpriseAlertConfigurationId",
        "operator": "isNotNull",
    }
    assert paged.filter_report is not None
    assert paged.filter_report.widened == ()


async def test_a_configuration_test_inside_an_or_is_sent_with_the_widening(
    client: VcoClient, sent: list[JsonObject]
) -> None:
    either = F.alert_configuration_id.is_not_null() | (F.alert_type == "EDGE_DOWN")
    _ = await client.enterprise.get_enterprise_alerts.where(filters=either).send(
        _request()
    )
    assert sent[0]["filters"] == {
        "and": [
            {
                "or": [
                    {
                        "field": "enterpriseAlertConfigurationId",
                        "operator": "isNotNull",
                    },
                    {"field": "type", "operator": "is", "value": "EDGE_DOWN"},
                ]
            },
            EVERY_CONFIG_OR,
        ]
    }


async def test_an_or_on_the_configuration_alone_is_sent_without_the_widening(
    client: VcoClient, sent: list[JsonObject]
) -> None:
    paged = client.enterprise.get_enterprise_alerts.where(
        filters=EVERY_ALERT.every
    ).send(_request())
    _ = await paged
    assert sent[0]["filters"] == EVERY_CONFIG_OR
    assert paged.filter_report is not None
    assert paged.filter_report.sent == (EVERY_ALERT.every,)
    assert paged.filter_report.widened == ()


async def test_a_row_with_a_null_edge_name_is_read_and_kept_by_a_negation(
    client: VcoClient, sent: list[JsonObject], rows: list[JsonObject]
) -> None:
    rows.append(_row(5, "EDGE_UP", edgeName=None))
    got = await client.enterprise.get_enterprise_alerts.where(
        filters=F.edge_name != "x"
    ).send(_request())
    assert [a.id_ for a in got] == [1, 2, 3, 4, 5]
    assert got[-1].edge_name is None
    assert "filters" not in sent[0]


async def test_a_built_in_type_is_sent_as_type(
    client: VcoClient, sent: list[JsonObject]
) -> None:
    paged = client.enterprise.get_enterprise_alerts.where(
        filters=F.alert_type == "EDGE_DOWN"
    ).send(_request())
    _ = await paged
    assert sent[0]["filters"] == {
        "and": [
            {"field": "type", "operator": "is", "value": "EDGE_DOWN"},
            EVERY_CONFIG_OR,
        ]
    }
    assert paged.filter_report is not None
    assert paged.filter_report.sent == (F.alert_type == "EDGE_DOWN",)


async def test_a_custom_type_is_matched_here_and_nothing_is_sent(
    client: VcoClient, sent: list[JsonObject]
) -> None:
    custom = F.alert_type == "EDGE_BFD_NEIGHBOR_DOWN"
    paged = client.enterprise.get_enterprise_alerts.where(filters=custom).send(
        _request()
    )
    assert [a.id_ for a in await paged] == [2]
    assert "filters" not in sent[0]
    assert paged.filter_report is not None
    assert paged.filter_report.local == (custom,)
    assert paged.filter_report.sent == ()


async def test_collect_stops_early_on_a_custom_type(
    client: VcoClient, sent: list[JsonObject], rows: list[JsonObject]
) -> None:
    rows.append(_row(5, "EDGE_BFD_NEIGHBOR_DOWN"))
    got = (
        await client.enterprise.get_enterprise_alerts.where(
            filters=F.alert_type == "EDGE_BFD_NEIGHBOR_DOWN"
        )
        .send(_request())
        .collect(1)
    )
    assert [a.id_ for a in got.items] == [2]
    assert got.truncated
    assert got.reason == "max_items"
    assert len(sent) == 1


async def test_a_custom_type_read_stops_at_the_scan_budget(
    mock_vco_client: MockVcoClientFactory,
    sent: list[JsonObject],
    rows: list[JsonObject],
) -> None:
    busy = await mock_vco_client(paged_rows_handler(sent, rows, more=True))
    paged = (
        busy.enterprise.get_enterprise_alerts.where(
            filters=F.alert_type == "EDGE_BFD_NEIGHBOR_DOWN"
        )
        .send(_request())
        .within(len(rows))
    )
    with pytest.raises(VcoScanBudgetError):
        _ = await paged
    assert len(sent) == 1
    assert paged.scanned == len(rows)


async def test_a_type_list_with_one_custom_value_is_matched_here_whole(
    client: VcoClient, sent: list[JsonObject]
) -> None:
    types = F.alert_type.in_(["EDGE_DOWN", "EDGE_BFD_NEIGHBOR_DOWN"])
    paged = client.enterprise.get_enterprise_alerts.where(filters=types).send(
        _request()
    )
    assert [a.id_ for a in await paged] == [1, 2]
    assert "filters" not in sent[0]
    assert paged.filter_report is not None
    assert paged.filter_report.local == (types,)


async def test_an_any_group_with_a_custom_type_is_matched_here_whole(
    client: VcoClient, sent: list[JsonObject]
) -> None:
    either = (F.alert_type == "EDGE_BFD_NEIGHBOR_DOWN") | (F.state == "PENDING")
    paged = client.enterprise.get_enterprise_alerts.where(filters=either).send(
        _request()
    )
    assert [a.id_ for a in await paged] == [2, 3]
    assert "filters" not in sent[0]
    assert paged.filter_report is not None
    assert paged.filter_report.local == (either,)


async def test_a_caller_sort_is_sent_alone(
    client: VcoClient, sent: list[JsonObject]
) -> None:
    paged = client.enterprise.get_enterprise_alerts.where(sort=[S.state.asc()]).send(
        _request()
    )
    _ = await paged
    assert sent[0]["sortBy"] == [{"attribute": "state", "type": "ASC"}]
    assert paged.filter_report is not None
    assert paged.filter_report.sort_sent == (S.state.asc(),)


async def test_edge_id_is_applied_here(
    client: VcoClient, sent: list[JsonObject]
) -> None:
    paged = client.enterprise.get_enterprise_alerts.where(
        filters=F.edge_id.in_([8, 9])
    ).send(_request())
    assert [a.id_ for a in await paged] == [3, 4]
    assert "filters" not in sent[0]
    assert paged.filter_report is not None
    assert paged.filter_report.local == (F.edge_id.in_([8, 9]),)


async def test_trigger_time_is_applied_here(
    client: VcoClient, sent: list[JsonObject]
) -> None:
    paged = client.enterprise.get_enterprise_alerts.where(
        filters=F.trigger_time >= "2026-12-03T00:00:00Z"
    ).send(_request())
    assert [a.id_ for a in await paged] == [3, 4]
    assert "filters" not in sent[0]


async def test_an_edge_name_contains_is_sent(
    client: VcoClient, sent: list[JsonObject]
) -> None:
    paged = client.enterprise.get_enterprise_alerts.where(
        filters=F.edge_name.contains("edge")
    ).send(_request())
    _ = await paged
    assert sent[0]["filters"] == {
        "and": [
            {"field": "edgeName", "operator": "contains", "value": "edge"},
            EVERY_CONFIG_OR,
        ]
    }
    assert paged.filter_report is not None
    assert paged.filter_report.sent == (F.edge_name.contains("edge"),)


async def test_a_link_name_not_contains_is_sent(
    client: VcoClient, sent: list[JsonObject]
) -> None:
    _ = await client.enterprise.get_enterprise_alerts.where(
        filters=F.link_name.not_contains("wan")
    ).send(_request())
    assert json_list(json_object(sent[0]["filters"])["and"])[0] == {
        "field": "linkName",
        "operator": "notContains",
        "value": "wan",
    }


async def test_an_edge_name_equality_is_matched_here_ignoring_case(
    client: VcoClient, sent: list[JsonObject]
) -> None:
    paged = client.enterprise.get_enterprise_alerts.where(
        filters=F.edge_name == "edge-a"
    ).send(_request())
    assert [a.id_ for a in await paged] == [1, 2, 3]
    assert "filters" not in sent[0]
    assert paged.filter_report is not None
    assert paged.filter_report.local == (F.edge_name == "edge-a",)


async def test_a_link_name_list_is_matched_here_ignoring_case(
    client: VcoClient, sent: list[JsonObject]
) -> None:
    paged = client.enterprise.get_enterprise_alerts.where(
        filters=F.link_name.in_(["wan-1", "LTE_X"])
    ).send(_request())
    assert [a.id_ for a in await paged] == [3, 4]
    assert "filters" not in sent[0]


async def test_a_link_name_inequality_applied_here_keeps_null_names(
    client: VcoClient,
) -> None:
    paged = client.enterprise.get_enterprise_alerts.where(
        filters=F.link_name != "WAN-1"
    ).send(_request())
    assert [a.id_ for a in await paged] == [1, 2, 4]


async def test_a_link_name_null_test_is_matched_here(
    client: VcoClient, sent: list[JsonObject]
) -> None:
    nulls = client.enterprise.get_enterprise_alerts.where(
        filters=F.link_name.is_null()
    ).send(_request())
    assert [a.id_ for a in await nulls] == [1, 2]
    named = client.enterprise.get_enterprise_alerts.where(
        filters=F.link_name.is_not_null()
    ).send(_request())
    assert [a.id_ for a in await named] == [3, 4]
    assert all("filters" not in params for params in sent)


async def test_a_like_wildcard_in_a_link_name_is_matched_here(
    client: VcoClient, sent: list[JsonObject]
) -> None:
    paged = client.enterprise.get_enterprise_alerts.where(
        filters=F.link_name.contains("e_x")
    ).send(_request())
    assert [a.id_ for a in await paged] == [4]
    assert "filters" not in sent[0]
    assert paged.filter_report is not None
    assert paged.filter_report.local == (F.link_name.contains("e_x"),)


async def test_a_negation_applied_here_keeps_null_link_names(
    client: VcoClient,
) -> None:
    paged = client.enterprise.get_enterprise_alerts.where(
        filters=F.link_name.not_contains("e_x")
    ).send(_request())
    assert [a.id_ for a in await paged] == [1, 2, 3]


async def test_a_null_link_name_is_none_on_the_item(client: VcoClient) -> None:
    items = await client.enterprise.get_enterprise_alerts.send(_request())
    assert [a.link_name for a in items] == [None, None, "WAN-1", "lte_x"]
    assert [a.enterprise_alert_configuration_id for a in items] == [
        None,
        4,
        None,
        None,
    ]


def test_severity_is_not_a_filter_field() -> None:
    with pytest.raises(FilterError, match="'severity'"):
        _ = split(F.severity == "WARNING", SPEC, None)


async def test_a_state_member_is_sent(
    client: VcoClient, sent: list[JsonObject]
) -> None:
    _ = await client.enterprise.get_enterprise_alerts.where(
        filters=F.state == AlertState.PENDING
    ).send(_request())
    assert sent[0]["filters"] == {
        "and": [
            {"field": "state", "operator": "is", "value": "PENDING"},
            EVERY_CONFIG_OR,
        ]
    }


def test_a_raw_filter_on_the_request_is_refused() -> None:
    with pytest.raises(ValidationError, match="filters="):
        _ = GetEnterpriseAlertsList.model_validate(
            {
                "interval": {"start": "2026-12-01T00:00:00Z"},
                "filters": {"field": "type", "operator": "is", "value": "EDGE_DOWN"},
            }
        )


def test_a_raw_sort_on_the_request_is_refused() -> None:
    with pytest.raises(ValidationError, match="sort="):
        _ = GetEnterpriseAlertsList.model_validate(
            {
                "interval": {"start": "2026-12-01T00:00:00Z"},
                "sortBy": [{"attribute": "triggerTime", "type": "ASC"}],
            }
        )


def test_the_interval_is_required() -> None:
    with pytest.raises(ValidationError, match="interval"):
        _ = GetEnterpriseAlertsList.model_validate({"enterpriseId": 1})


def _value(field: str, op: Op) -> Scalar | list[Scalar] | None:
    if op in {"is_null", "is_not_null"}:
        return None
    sample = {"alert_type": "EDGE_DOWN", "state": "PENDING"}.get(field, "x")
    return [sample] if op in {"in", "not_in"} else sample


def test_every_server_field_and_operator_encodes() -> None:
    for field_ in SPEC.fields:
        if not isinstance(field_.where, Server):
            continue
        for op in field_.server_ops or field_.effective_ops:
            condition = Condition(
                field=field_.where.vco_name, op=op, value=_value(field_.name, op)
            )
            _ = ALERTS_WIRE.encode(All(all=[condition]))


def test_alerts_have_no_quick_search(client: VcoClient) -> None:
    with pytest.raises(FilterError, match="no quick search"):
        _ = client.enterprise.get_enterprise_alerts.where(quick_search="x").send(
            _request()
        )
