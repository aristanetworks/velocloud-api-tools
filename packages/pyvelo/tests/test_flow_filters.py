from typing import Any, Literal, cast

import httpx2
import pytest
from pyvelo.client.enums.metrics import BasicMetricViewBy
from pyvelo.client.filters.spec import FilterError
from pyvelo.client.filters.translate import split
from pyvelo.client.schemas.metrics import (
    FlowVisibilityItem,
    GetEdgeAppMetrics,
    GetEdgeFlowVisibilityMetrics,
    GetEnterpriseFlowMetrics,
)
from pyvelo.core.filters import F, FieldRef, Filter, S
from pyvelo.frames import FlowGroupBy, FrameReader

from ._type_support import JsonObject, MockVcoClientFactory, parse_json_object
from .test_edge_flow_visibility import INTERVAL, SUMMARY_ROW, flow_row
from .test_link_insights_filters import IDS, LINK_INTERNAL


async def test_flow_selector_flat_filter_and_descending_rank(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    sent: list[JsonObject] = []

    def handler(request: httpx2.Request) -> httpx2.Response:
        body = parse_json_object(request.content)
        sent.append(cast("JsonObject", body["params"]))
        return httpx2.Response(200, json={"result": [{"name": 4, "application": 4}]})

    filters = (
        F.app_id.in_([4, 7])
        & (F.dest_port == 0)
        & F.dest_domain.in_(["a.test", "b.test"])
    )
    sort = [S.total_bytes.desc()]
    client = await mock_vco_client(handler)
    rows = await client.get_edge_app_metrics(
        GetEdgeAppMetrics(edge_id=7, interval=INTERVAL), filters=filters, sort=sort
    )

    assert [row.application for row in rows] == [4]
    assert sent[0]["applications"] == ["4", "7"]
    assert sent[0]["filters"] == [
        {"field": "destPort", "op": "is", "values": [0]},
        {"field": "destDomain", "op": "is", "values": ["a.test", "b.test"]},
    ]
    assert sent[0]["sort"] == "totalBytes"
    assert rows.filter_report is not None
    assert rows.filter_report.sent == tuple(filters.all)
    assert rows.filter_report.sort_sent == tuple(sort)


def test_enterprise_membership_uses_repeated_scalar_leaves() -> None:
    filters = (F.app_id == 4) | (F.app_id == 7)
    spec = GetEnterpriseFlowMetrics.filterable
    request = GetEnterpriseFlowMetrics(
        interval=INTERVAL, view_by=BasicMetricViewBy.APPLICATION
    )
    wire = split(filters, spec, None).request(request).model_dump(by_alias=True)
    assert wire["filters"] == [
        {"field": "application", "op": "is", "value": 4},
        {"field": "application", "op": "is", "value": 7},
    ]


@pytest.mark.parametrize(
    "filters",
    [
        (F.dest_port == 80) | (F.source_ip == "192.0.2.1"),
        (F.dest_port == 80) & (F.dest_port == 443),
        F.dest_domain.contains("a_b"),
    ],
)
def test_ranked_read_refuses_filters_that_would_change_top_rows(
    filters: Filter,
) -> None:
    with pytest.raises(FilterError, match="ranked by the VCO"):
        _ = split(filters, GetEdgeAppMetrics.filterable, None)


def test_ranked_read_refuses_ascending_and_extra_keys() -> None:
    spec = GetEdgeAppMetrics.filterable
    with pytest.raises(FilterError, match="ascending ranking"):
        _ = split(None, spec, None, sort=[S.total_bytes.asc()])
    with pytest.raises(FilterError, match="one server ranking key"):
        _ = split(None, spec, None, sort=[S.total_bytes.desc(), S.flow_count.desc()])


def test_ranked_filter_schema_only_offers_supported_selector_operators() -> None:
    spec = GetEdgeAppMetrics.filterable
    schema: dict[str, Any] = spec.json_schema()
    selector = next(
        condition["properties"]
        for condition in schema["oneOf"]
        if condition["properties"].get("field", {}).get("enum") == ["app_id"]
    )
    assert selector["op"]["enum"] == ["==", "in"]
    for filters in (F.app_id != 4, F.app_id.not_in([4])):
        with pytest.raises(FilterError, match="ranked by the VCO"):
            _ = split(filters, spec, None)


@pytest.mark.parametrize("result", [None, []], ids=["null", "list"])
@pytest.mark.parametrize("read", ["edge_totals", "edge_series", "enterprise_totals"])
async def test_empty_flow_frames_keep_filter_and_rank_report(
    mock_vco_client: MockVcoClientFactory,
    result: list[object] | None,
    read: Literal["edge_totals", "edge_series", "enterprise_totals"],
) -> None:
    def handler(request: httpx2.Request) -> httpx2.Response:
        params = cast("JsonObject", parse_json_object(request.content)["params"])
        assert params["filters"] == [{"field": "destPort", "op": "is", "value": 443}]
        assert params["sort"] == "totalBytes"
        return httpx2.Response(200, json={"result": result})

    reader = FrameReader(await mock_vco_client(handler))
    filters, sort = F.dest_port == 443, [S.total_bytes.desc()]
    match read:
        case "edge_totals":
            frame = await reader.get_edge_flow_metrics(
                7, INTERVAL, FlowGroupBy.DEST_IP, filters=filters, sort=sort
            )
        case "edge_series":
            frame = await reader.get_edge_flow_series(
                7, INTERVAL, FlowGroupBy.DEST_IP, filters=filters, sort=sort
            )
        case "enterprise_totals":
            frame = await reader.get_enterprise_flow_metrics(
                INTERVAL, BasicMetricViewBy.DEST_IP, filters=filters, sort=sort
            )

    assert len(frame) == 0
    assert frame.meta is not None
    report = frame.meta.filters
    assert report is not None
    assert report.sent == [filters]
    assert report.sort_sent == sort
    assert report.local == report.sort_local == []


async def test_flow_visibility_sends_only_flat_leaves_and_budgets_local_or(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    sent: list[JsonObject] = []

    def handler(request: httpx2.Request) -> httpx2.Response:
        body = parse_json_object(request.content)
        sent.append(cast("JsonObject", body["params"]))
        assert len(sent) == 1
        return httpx2.Response(
            200,
            json={
                "result": {
                    "data": [SUMMARY_ROW, flow_row(1), flow_row(2), flow_row(3)],
                    "metaData": {"more": True, "nextPageLink": "next"},
                }
            },
        )

    app = F.app_id.in_([292, 293])
    local = (F.dest_fqdn == "host2.example.com") | (F.transport == 17)
    sort = [S.dest_port.desc()]
    client = await mock_vco_client(handler)
    paged = client.get_edge_flow_visibility_metrics(
        GetEdgeFlowVisibilityMetrics(edge_id=7, interval=INTERVAL),
        filters=app & local,
        sort=sort,
        scan_budget=2,
    )
    rows = await paged.collect(5)

    assert sent[0]["filters"] == {
        "and": [{"field": "application", "operator": "is", "value": [292, 293]}]
    }
    assert sent[0]["sortBy"] == [{"attribute": "destPort", "type": "DESC"}]
    assert [row.dest_fqdn for row in rows.items] == ["host2.example.com"]
    assert (rows.reason, rows.scanned, rows.matched) == ("scan_budget", 4, 1)
    assert paged.filter_report is not None
    assert paged.filter_report.sent == (app,)
    assert paged.filter_report.local == (local,)


@pytest.mark.parametrize("field", [F.app_id, F.app_category_id])
def test_flow_visibility_numeric_id_fallback_accepts_numeric_strings(
    field: FieldRef,
) -> None:
    spec = GetEdgeFlowVisibilityMetrics.filterable
    plan = split((field == 292) | (F.transport == 17), spec, None)
    assert plan.client is not None
    assert plan.client(FlowVisibilityItem(application="292", category="292"))
    assert not plan.client(FlowVisibilityItem(application="label", category="label"))
    assert not plan.client(FlowVisibilityItem(application="2_92", category="2_92"))
    ordered = split((field > 200) | (F.transport == 17), spec, None)
    assert ordered.client is not None
    assert ordered.client(FlowVisibilityItem(application="292", category="292"))
    assert not ordered.client(FlowVisibilityItem(application="label", category="label"))


async def test_flow_visibility_sorts_mixed_numeric_ids_and_preserves_labels(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    def handler(_request: httpx2.Request) -> httpx2.Response:
        data = [
            flow_row(1) | {"application": "label", "category": "label"},
            flow_row(2) | {"application": "10", "category": 5},
            flow_row(3) | {"application": 2, "category": "label"},
            flow_row(4) | {"application": "2", "category": "10"},
            flow_row(5) | {"application": 2, "category": 9},
        ]
        return httpx2.Response(
            200, json={"result": {"data": data, "metaData": {"more": False}}}
        )

    client = await mock_vco_client(handler)
    sort = [S.app_id.asc(), S.app_category_id.desc()]
    paged = client.get_edge_flow_visibility_metrics(
        GetEdgeFlowVisibilityMetrics(edge_id=7, interval=INTERVAL),
        sort=sort,
    )
    rows = await paged
    assert paged.filter_report is not None
    assert paged.filter_report.sort_sent == tuple(sort[:1])
    assert paged.filter_report.sort_local == tuple(sort[1:])
    assert [(row.application, row.category) for row in rows] == [
        ("2", "10"),
        (2, 9),
        (2, "label"),
        ("10", 5),
        ("label", "label"),
    ]


def test_flow_visibility_keeps_conflicting_equalities_out_of_same_wire_group() -> None:
    first = F.app_id == 4
    second = F.app_id == 7
    plan = split(first & second, GetEdgeFlowVisibilityMetrics.filterable, None)

    assert plan.report.sent == (first,)
    assert plan.report.local == (second,)


def test_flow_visibility_refuses_local_filter_on_unreturned_internal_id() -> None:
    selector = (F.link_internal_id == "example-id") | (F.dest_port == 443)
    with pytest.raises(FilterError, match="omits 'link_internal_id'"):
        _ = split(selector, GetEdgeFlowVisibilityMetrics.filterable, None)


@pytest.mark.parametrize("native_first", [False, True])
def test_flow_visibility_pushes_native_id_when_numeric_id_needs_local_fallback(
    native_first: bool,  # noqa: FBT001 (parametrized flag)
) -> None:
    spec = GetEdgeFlowVisibilityMetrics.filterable
    native, numeric = F.link_internal_id == str(LINK_INTERNAL), F.link_id == 9
    port = F.dest_port == 443
    link = native & numeric if native_first else numeric & native
    plan = split(port & link, spec, IDS)
    assert plan.report.sent == (port, native)
    assert plan.report.local == (numeric,)
    assert plan.server is not None
    assert [
        (str(condition.field), condition.value) for condition in plan.server.conditions
    ] == [("destPort", 443), ("linkLogicalId", str(LINK_INTERNAL))]
    assert plan.client is not None
    assert plan.client(FlowVisibilityItem(link_id=9))
    assert not plan.client(FlowVisibilityItem(link_id=8))


def test_flow_visibility_resolves_link_id_for_wire_and_uses_row_id_locally() -> None:
    spec = GetEdgeFlowVisibilityMetrics.filterable
    link = F.link_id == 9
    with pytest.raises(FilterError, match="need ids="):
        _ = split(link, spec, None)
    pushed = split(link, spec, IDS)
    assert pushed.server is not None
    assert pushed.server.model_dump(by_alias=True) == {
        "and": [
            {"field": "linkLogicalId", "operator": "is", "value": str(LINK_INTERNAL)}
        ]
    }

    local = split(link | (F.dest_port == 80), spec, IDS)
    assert local.client is not None
    assert local.client(FlowVisibilityItem(link_id=9, dest_port=443))
    assert not local.client(FlowVisibilityItem(link_id=8, dest_port=443))
