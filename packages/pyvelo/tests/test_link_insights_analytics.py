import asyncio
from datetime import UTC, datetime
from typing import Any, cast

import httpx2
import pytest
from pyvelo.analytics import analytics as analytics_module
from pyvelo.analytics._collect import truncated_warning
from pyvelo.analytics._insights_ids import (
    ID_FILTER_FIELDS,
    ResolvedIds,
    load_ids,
    needs_ids,
    vco_filters,
)
from pyvelo.analytics._link_insights import (
    DEGRADATION_COLUMNS,
    InsightsContext,
    overview_frame,
)
from pyvelo.analytics.analytics import Analytics
from pyvelo.analytics.frame import MetricFrame
from pyvelo.analytics.meta import FrameMeta, Source
from pyvelo.client.enums.monitoring import DegradationViewBy, DegradationWith
from pyvelo.client.schemas.monitoring import (
    GetLinkDegradationDetails,
    GetLinkInsightsOverviewResult,
)
from pyvelo.core.base import (
    ApiFilter,
    ApiFilters,
    ApiFiltersAnd,
    ApiFiltersOr,
    ApiInterval,
)

from ._replay import Replay, recording
from ._type_support import MockVcoClientFactory

EDGE_ID = 101
EDGE_LOGICAL = "e0000004-0004-4000-8000-000000000004"
LINK_ID = 501
LINK_INTERNAL = "00000003-0004-4000-8000-000000000004"
ZERO_UUID = "00000000-0000-0000-0000-000000000000"
T0 = datetime(2026, 12, 1, tzinfo=UTC)
T1 = datetime(2026, 12, 8, tzinfo=UTC)
IV = ApiInterval(start=T0, end=T1)
OVERVIEW = "monitoring/getLinkInsightsOverviewInfo"
SUMMARY = "monitoring/getLinkDegradationSummary"
FLAPS = "monitoring/getLinkFlapSummary"
DETAILS = "monitoring/getLinkDegradationDetails"
EDGES = "enterprise/getEnterpriseEdges"


def _cond(field: str, operator: str, value: object) -> ApiFilter:
    return ApiFilter.model_validate(
        {"field": field, "operator": operator, "value": value}
    )


def _flat(filters: ApiFilters | None) -> list[tuple[str, str, object]]:
    assert isinstance(filters, ApiFiltersAnd | ApiFiltersOr)
    items = filters.and_ if isinstance(filters, ApiFiltersAnd) else filters.or_
    return [(f.field, f.operator, f.value) for f in items]


async def _ids(mock_vco_client: MockVcoClientFactory) -> ResolvedIds:
    replay = Replay({"enterprise/getEnterpriseEdges": "edges"})
    client = await mock_vco_client(replay.handler)
    return await load_ids(client, None)


async def test_load_ids_once_per_analytics(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    replay = Replay({"enterprise/getEnterpriseEdges": "edges"})
    analytics = Analytics(await mock_vco_client(replay.handler))
    first = await analytics._ids()  # pyright: ignore[reportPrivateUsage]
    second = await analytics._ids()  # pyright: ignore[reportPrivateUsage]
    assert first is second
    methods = [body["method"] for body in replay.requests]
    assert methods == ["enterprise/getEnterpriseEdges"] * 2


async def test_vco_filters_translate_ids(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    ids = await _ids(mock_vco_client)
    filters = ApiFiltersAnd(
        and_=[
            _cond("edgeId", "is", [float(EDGE_ID)]),
            _cond("linkId", "in", [float(LINK_ID)]),
            _cond("isp", "is", ["isp-a"]),
            _cond("trafficType", "is", "VOICE"),
        ]
    )
    assert _flat(vco_filters(filters, ids)) == [
        ("edgeLogicalId", "in", [EDGE_LOGICAL]),
        ("linkLogicalId", "in", [LINK_INTERNAL]),
        ("isp", "in", ["isp-a"]),
        ("trafficType", "is", "VOICE"),
    ]


async def test_vco_filters_scalar_ids_and_not(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    ids = await _ids(mock_vco_client)
    filters = ApiFiltersAnd(
        and_=[
            _cond("edgeId", "isNot", float(EDGE_ID)),
            _cond("linkId", "isNot", [LINK_ID, LINK_ID]),
        ]
    )
    assert _flat(vco_filters(filters, ids)) == [
        ("edgeLogicalId", "isNot", EDGE_LOGICAL),
        ("linkLogicalId", "notIn", [LINK_INTERNAL, LINK_INTERNAL]),
    ]


async def test_vco_filters_inside_or(mock_vco_client: MockVcoClientFactory) -> None:
    ids = await _ids(mock_vco_client)
    filters = ApiFiltersOr(
        or_=[_cond("edgeId", "is", float(EDGE_ID)), _cond("isp", "is", "isp-a")]
    )
    result = vco_filters(filters, ids)
    assert isinstance(result, ApiFiltersOr)
    assert _flat(result) == [
        ("edgeLogicalId", "is", EDGE_LOGICAL),
        ("isp", "is", "isp-a"),
    ]


async def test_vco_filters_bare(mock_vco_client: MockVcoClientFactory) -> None:
    ids = await _ids(mock_vco_client)
    result = vco_filters(_cond("edgeId", "is", EDGE_ID), ids)
    assert isinstance(result, ApiFilter)
    assert (result.field, result.operator, result.value) == (
        "edgeLogicalId",
        "is",
        EDGE_LOGICAL,
    )


def test_vco_filters_list_rewrite_needs_no_ids() -> None:
    filters = ApiFiltersAnd(
        and_=[_cond("isp", "isNot", ["a", "b"]), _cond("trafficType", "is", "VOICE")]
    )
    assert _flat(vco_filters(filters, None)) == [
        ("isp", "notIn", ["a", "b"]),
        ("trafficType", "is", "VOICE"),
    ]
    assert vco_filters(None, None) is None


def test_vco_filters_leave_the_caller_filter_alone() -> None:
    filters = ApiFiltersAnd(and_=[_cond("isp", "is", ["a"])])
    _ = vco_filters(filters, None)
    assert _flat(filters) == [("isp", "is", ["a"])]


async def test_vco_filters_refusals(mock_vco_client: MockVcoClientFactory) -> None:
    ids = await _ids(mock_vco_client)
    cases = [
        (
            _cond("edgeId", "is", 1.5),
            "filters: edgeId 1.5 is not an integer ID",
        ),
        (
            _cond("linkId", "in", [float(LINK_ID), 2.5]),
            "filters: linkId 2.5 is not an integer ID",
        ),
        (
            _cond("edgeId", "is", 999),
            "filters: no edge has id 999 in this enterprise",
        ),
        (
            _cond("linkId", "is", 999),
            "filters: no link has id 999 in this enterprise",
        ),
        (
            _cond("edgeId", "contains", 1),
            "filters: edgeId and linkId take is, isNot, in or notIn, not contains",
        ),
    ]
    for condition, message in cases:
        with pytest.raises(ValueError, match=r"^filters: ") as raised:
            _ = vco_filters(condition, ids)
        assert str(raised.value) == message


def test_vco_filters_id_without_ids_is_refused() -> None:
    with pytest.raises(ValueError, match="edgeId"):
        _ = vco_filters(_cond("edgeId", "is", 1), None)


def test_needs_ids() -> None:
    assert {"edgeId", "linkId"} == ID_FILTER_FIELDS
    assert not needs_ids(None)
    assert not needs_ids(_cond("isp", "is", "a"))
    assert needs_ids(_cond("linkId", "is", 1))
    assert needs_ids(
        ApiFiltersAnd(and_=[_cond("isp", "is", "a"), _cond("edgeId", "is", 1)])
    )
    assert needs_ids(ApiFiltersOr(or_=[_cond("edgeId", "is", 1)]))
    assert not needs_ids(ApiFiltersAnd(and_=[_cond("isp", "is", "a")]))


async def test_resolved_ids_answer_none_for_unknown_and_zero_uuid(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    ids = await _ids(mock_vco_client)
    edge = ids.edge(EDGE_LOGICAL)
    assert edge is not None
    assert edge.id == EDGE_ID
    link = ids.link(LINK_INTERNAL)
    assert link is not None
    assert link.id == LINK_ID
    unknown = "ffffffff-ffff-4fff-8fff-ffffffffffff"
    for text in (unknown, ZERO_UUID, "not-a-uuid", ""):
        assert ids.edge(text) is None
        assert ids.link(text) is None


async def _analytics(
    mock_vco_client: MockVcoClientFactory, routes: dict[str, Any]
) -> tuple[Analytics, Replay]:
    replay = Replay(routes)
    client = await mock_vco_client(replay.handler)
    return Analytics(client, enterprise_id=1), replay


def _methods(replay: Replay) -> list[str]:
    return [body["method"] for body in replay.requests]


def _meta(frame: MetricFrame) -> FrameMeta:
    assert frame.meta is not None
    return frame.meta


def _sourceless(frame: MetricFrame) -> dict[str, Any]:
    return _meta(frame).model_dump(exclude={"source"})


async def test_overview_makes_one_call(mock_vco_client: MockVcoClientFactory) -> None:
    analytics, replay = await _analytics(mock_vco_client, {OVERVIEW: "overview"})
    frame = await analytics.get_link_insights_overview(IV)
    assert _methods(replay) == [OVERVIEW]
    params = replay.requests[0]["params"]
    assert params["enterpriseId"] == 1
    assert set(params["interval"]) == {"start", "end"}
    expected = overview_frame(
        GetLinkInsightsOverviewResult.model_validate(recording("overview")),
        InsightsContext(
            enterprise_id=1,
            interval_start=T0,
            interval_end=T1,
            source=Source(method="x", params={}),
            ids=None,
        ),
    )
    assert frame.rows == expected.rows
    assert _sourceless(frame) == _sourceless(expected)
    source = _meta(frame).source
    assert source.method == "get_link_insights_overview"
    assert source.params["filters"] is None


async def test_isp_view_loads_no_inventory(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    analytics, replay = await _analytics(mock_vco_client, {SUMMARY: "deg_isp"})
    frame = await analytics.get_link_degradation_summary(IV, DegradationViewBy.ISP)
    assert _methods(replay) == [SUMMARY]
    assert "with" not in replay.requests[0]["params"]
    assert replay.requests[0]["params"]["viewBy"] == "isp"
    assert len(frame.rows) == len(recording("deg_isp")["data"])


async def test_link_view_resolves(mock_vco_client: MockVcoClientFactory) -> None:
    analytics, replay = await _analytics(
        mock_vco_client, {SUMMARY: "deg_link", EDGES: "edges"}
    )
    frame = await analytics.get_link_degradation_summary(
        IV, DegradationViewBy.LINK, limit=10
    )
    assert sorted(_methods(replay)) == [EDGES, EDGES, SUMMARY]
    assert any(row["link_id"] is not None for row in frame.rows)
    assert any(row["edge_id"] is not None for row in frame.rows)
    summary = next(b for b in replay.requests if b["method"] == SUMMARY)
    assert summary["params"]["limit"] == 10
    assert _meta(frame).source.params["limit"] == 10


async def test_flap_summary_view_resolves(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    analytics, replay = await _analytics(
        mock_vco_client, {FLAPS: "flap_link", EDGES: "edges"}
    )
    frame = await analytics.get_link_flap_summary(IV, DegradationViewBy.LINK)
    assert sorted(_methods(replay)) == [EDGES, EDGES, FLAPS]
    assert "total_flaps" in frame.columns
    assert _meta(frame).source.method == "get_link_flap_summary"


async def test_with_is_recorded(mock_vco_client: MockVcoClientFactory) -> None:
    analytics, replay = await _analytics(mock_vco_client, {SUMMARY: "deg_isp_both"})
    with_ = [DegradationWith.BEFORE, DegradationWith.AFTER]
    frame = await analytics.get_link_degradation_summary(
        IV, DegradationViewBy.ISP, with_=with_
    )
    assert replay.requests[0]["params"]["with"] == ["before", "after"]
    assert _meta(frame).source.params["with_"] == ["before", "after"]
    degradation = {c.meta.name for stage in DEGRADATION_COLUMNS.values() for c in stage}
    assert len(degradation & set(frame.columns)) == 6


@pytest.mark.parametrize(
    ("with_", "stages"),
    [
        (None, ["before"]),
        ([], ["before"]),
        ([DegradationWith.BEFORE], ["before"]),
        ([DegradationWith.AFTER], ["after"]),
    ],
)
async def test_with_picks_stages(
    mock_vco_client: MockVcoClientFactory,
    with_: list[DegradationWith] | None,
    stages: list[str],
) -> None:
    name = "deg_isp_after" if stages == ["after"] else "deg_isp"
    analytics, replay = await _analytics(mock_vco_client, {SUMMARY: name})
    frame = await analytics.get_link_degradation_summary(
        IV, DegradationViewBy.ISP, with_=with_
    )
    params = replay.requests[0]["params"]
    assert ("with" in params) == bool(with_)
    found = {c.split("_")[2] for c in frame.columns if c.startswith("degradation_min")}
    assert sorted(found) == stages


async def test_details_read_across_pages_equals_one_page(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    paged, paged_replay = await _analytics(
        mock_vco_client,
        {DETAILS: ["det_page1", "det_page2", "det_page3"], EDGES: "edges"},
    )
    whole, _ = await _analytics(mock_vco_client, {DETAILS: "det_full", EDGES: "edges"})
    max_items = GetLinkDegradationDetails.max_page_size
    frame = await paged.collect_link_degradation_details(IV, max_items=max_items)
    expected = await whole.collect_link_degradation_details(IV, max_items=max_items)
    assert _methods(paged_replay).count(DETAILS) == 3
    for body in paged_replay.requests:
        if body["method"] == DETAILS:
            assert set(body["params"]["interval"]) == {"start", "end"}
            assert body["params"]["limit"] == GetLinkDegradationDetails.page_size_for(
                max_items
            )
    assert len(frame.rows) == 15
    assert frame.rows == expected.rows
    assert _sourceless(frame) == _sourceless(expected)
    assert truncated_warning(max_items) not in _meta(frame).warnings


async def test_details_max_items_at_last_page_end_no_warning(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    pages = ["det_page1", "det_page2", "det_page3"]
    exact, exact_replay = await _analytics(
        mock_vco_client, {DETAILS: pages, EDGES: "edges"}
    )
    frame = await exact.collect_link_degradation_details(IV, max_items=15)
    assert len(frame.rows) == 15
    assert truncated_warning(15) not in _meta(frame).warnings
    first = next(b for b in exact_replay.requests if b["method"] == DETAILS)
    assert first["params"]["limit"] == 15
    cut, cut_replay = await _analytics(
        mock_vco_client, {DETAILS: pages, EDGES: "edges"}
    )
    frame = await cut.collect_link_degradation_details(IV, max_items=12)
    assert len(frame.rows) == 12
    assert _meta(frame).warnings.count(truncated_warning(12)) == 1
    assert _methods(cut_replay).count(DETAILS) == 2
    assert _meta(frame).source.params["max_items"] == 12


async def test_id_filter_sent(mock_vco_client: MockVcoClientFactory) -> None:
    analytics, replay = await _analytics(
        mock_vco_client, {OVERVIEW: "overview", EDGES: "edges"}
    )
    filters = ApiFiltersAnd(
        and_=[ApiFilter(field="edgeId", operator="is", value=[float(EDGE_ID)])]
    )
    frame = await analytics.get_link_insights_overview(IV, filters=filters)
    assert sorted(_methods(replay)) == [EDGES, EDGES, OVERVIEW]
    overview = next(b for b in replay.requests if b["method"] == OVERVIEW)
    assert overview["params"]["filters"] == {
        "and": [{"field": "edgeLogicalId", "operator": "in", "value": [EDGE_LOGICAL]}]
    }
    assert _meta(frame).source.params["filters"] == {
        "and": [{"field": "edgeId", "operator": "is", "value": [float(EDGE_ID)]}]
    }


async def test_missing_interval_end_refused(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    analytics, replay = await _analytics(mock_vco_client, {})
    open_ended = ApiInterval(start=T0)
    message = r"^interval: link insights need an end; give interval\.end$"
    with pytest.raises(ValueError, match=message):
        _ = await analytics.get_link_insights_overview(open_ended)
    with pytest.raises(ValueError, match=message):
        _ = await analytics.get_link_degradation_summary(
            open_ended, DegradationViewBy.LINK
        )
    with pytest.raises(ValueError, match=message):
        _ = await analytics.get_link_flap_summary(open_ended, DegradationViewBy.ISP)
    with pytest.raises(ValueError, match=message):
        _ = await analytics.collect_link_degradation_details(open_ended)
    assert replay.requests == []


async def test_limit_out_of_range_refused_before_any_call(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    analytics, replay = await _analytics(mock_vco_client, {})
    with pytest.raises(ValueError, match="limit"):
        _ = await analytics.get_link_degradation_summary(
            IV, DegradationViewBy.LINK, limit=101
        )
    assert replay.requests == []


async def test_unsupported_filter_field_refused_before_any_call(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    analytics, replay = await _analytics(mock_vco_client, {})
    filters = ApiFiltersAnd(
        and_=[_cond("edgeId", "is", EDGE_ID), _cond("bogusField", "is", "x")]
    )
    with pytest.raises(
        ValueError, match="unsupported Link Insights filter fields: bogusField"
    ):
        _ = await analytics.collect_link_degradation_details(IV, filters=filters)
    assert replay.requests == []


async def test_non_integer_id_refused_before_any_call(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    analytics, replay = await _analytics(mock_vco_client, {})
    with pytest.raises(
        ValueError, match=r"^filters: edgeId 1\.5 is not an integer ID$"
    ):
        _ = await analytics.get_link_insights_overview(
            IV, filters=_cond("edgeId", "is", 1.5)
        )
    with pytest.raises(ValueError, match="not contains"):
        _ = await analytics.get_link_insights_overview(
            IV, filters=_cond("linkId", "contains", 1)
        )
    assert replay.requests == []


async def test_unknown_id_refused_after_the_load(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    analytics, replay = await _analytics(mock_vco_client, {EDGES: "edges"})
    with pytest.raises(ValueError, match="no edge has id 999"):
        _ = await analytics.get_link_insights_overview(
            IV, filters=_cond("edgeId", "is", 999)
        )
    assert _methods(replay) == [EDGES, EDGES]


@pytest.mark.parametrize(
    ("text", "view", "recorded", "reads"),
    [
        ("link", DegradationViewBy.LINK, "deg_link", 2),
        ("isp", DegradationViewBy.ISP, "deg_isp", 0),
    ],
)
async def test_plain_string_view_by_matches_the_enum(
    mock_vco_client: MockVcoClientFactory,
    text: str,
    view: DegradationViewBy,
    recorded: str,
    reads: int,
) -> None:
    routes = {SUMMARY: recorded, FLAPS: recorded.replace("deg", "flap"), EDGES: "edges"}
    by_text, text_replay = await _analytics(mock_vco_client, routes)
    by_enum, _ = await _analytics(mock_vco_client, routes)
    from_text = await by_text.get_link_degradation_summary(IV, cast("Any", text))
    from_enum = await by_enum.get_link_degradation_summary(IV, view)
    assert from_text.rows == from_enum.rows
    assert _methods(text_replay).count(EDGES) == reads
    flaps_text = await by_text.get_link_flap_summary(IV, cast("Any", text))
    flaps_enum = await by_enum.get_link_flap_summary(IV, view)
    assert flaps_text.rows == flaps_enum.rows


async def test_concurrent_link_views_load_the_ids_once(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    analytics, replay = await _analytics(
        mock_vco_client, {SUMMARY: "deg_link", FLAPS: "flap_link", EDGES: "edges"}
    )
    _ = await asyncio.gather(
        analytics.get_link_degradation_summary(IV, DegradationViewBy.LINK),
        analytics.get_link_flap_summary(IV, DegradationViewBy.LINK),
    )
    assert _methods(replay).count(EDGES) == 2


async def test_failed_ids_load_is_not_cached(
    mock_vco_client: MockVcoClientFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    analytics, _ = await _analytics(mock_vco_client, {EDGES: "edges"})
    real = load_ids
    calls: list[int] = []

    async def flaky(client: Any, enterprise_id: int | None) -> ResolvedIds:
        calls.append(1)
        if len(calls) == 1:
            raise RuntimeError("first load fails")
        return await real(client, enterprise_id)

    monkeypatch.setattr(analytics_module, "load_ids", flaky)
    with pytest.raises(RuntimeError, match="first load fails"):
        await analytics._ids()  # pyright: ignore[reportPrivateUsage]
    ids = await analytics._ids()  # pyright: ignore[reportPrivateUsage]
    assert ids is await analytics._ids()  # pyright: ignore[reportPrivateUsage]
    assert ids is await analytics._ids_cache.get()  # pyright: ignore[reportPrivateUsage]
    assert len(calls) == 2


def test_replay_names_an_unrouted_method() -> None:
    request = httpx2.Request("POST", "http://vco", json={"method": "x/unrouted"})
    with pytest.raises(AssertionError, match="x/unrouted"):
        Replay({}).handler(request)
