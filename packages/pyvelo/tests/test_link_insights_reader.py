import asyncio
from datetime import UTC, datetime
from typing import Any, cast

import httpx2
import pytest
from frame_helpers import meta_of
from pyvelo.client import FilterError
from pyvelo.client.enums.monitoring import DegradationViewBy, DegradationWith
from pyvelo.client.schemas.monitoring import (
    GetLinkDegradationDetails,
    GetLinkInsightsOverviewResult,
)
from pyvelo.core.envelopes import ApiInterval
from pyvelo.core.filters import F, S
from pyvelo.core.identity import EdgeId, LinkId
from pyvelo.frames import reader as reader_module
from pyvelo.frames._collect import truncated_warning
from pyvelo.frames._link_insights import (
    DEGRADATION_COLUMNS,
    InsightsContext,
    overview_frame,
)
from pyvelo.frames._names import edge_by_logical_id, link_by_internal_id, load_ids
from pyvelo.frames.frame import Frame
from pyvelo.frames.meta import Source
from pyvelo.frames.reader import FrameReader
from pyvelo.resolvers.base import ResolverRegistry
from pyvelo.testing import MockVcoClientFactory

from ._display import check_golden, display_names
from ._replay import Replay, recording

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


async def _ids(mock_vco_client: MockVcoClientFactory) -> ResolverRegistry:
    replay = Replay({"enterprise/getEnterpriseEdges": "edges"})
    client = await mock_vco_client(replay.handler)
    return await load_ids(client, None)


async def test_load_ids_once_per_reader(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    replay = Replay({"enterprise/getEnterpriseEdges": "edges"})
    reader = FrameReader(await mock_vco_client(replay.handler))
    first = await reader._ids()  # pyright: ignore[reportPrivateUsage]
    second = await reader._ids()  # pyright: ignore[reportPrivateUsage]
    assert first is second
    methods = [body["method"] for body in replay.requests]
    assert methods == ["enterprise/getEnterpriseEdges"] * 2


async def test_load_ids_registers_edges_and_links(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    registry = await _ids(mock_vco_client)
    edge = edge_by_logical_id(registry, EDGE_LOGICAL)
    assert edge is not None
    assert edge.id == EDGE_ID
    link = link_by_internal_id(registry, LINK_INTERNAL)
    assert link is not None
    assert link.id == LINK_ID
    assert edge_by_logical_id(registry, "not-a-uuid") is None


async def test_registry_finds_edges_and_links_by_pyvelo_id(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    ids = await _ids(mock_vco_client)
    edge = ids.find(EdgeId(EDGE_ID))
    assert edge is not None
    assert str(edge.logical_id) == EDGE_LOGICAL
    link = ids.find(LinkId(LINK_ID))
    assert link is not None
    assert str(link.internal_id) == LINK_INTERNAL


async def test_registry_finds_by_logical_id_and_answers_none_for_unknown_and_zero_uuid(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    ids = await _ids(mock_vco_client)
    edge = edge_by_logical_id(ids, EDGE_LOGICAL)
    assert edge is not None
    assert edge.id == EDGE_ID
    link = link_by_internal_id(ids, LINK_INTERNAL)
    assert link is not None
    assert link.id == LINK_ID
    unknown = "ffffffff-ffff-4fff-8fff-ffffffffffff"
    for text in (unknown, ZERO_UUID, "not-a-uuid", ""):
        assert edge_by_logical_id(ids, text) is None
        assert link_by_internal_id(ids, text) is None


async def _reader(
    mock_vco_client: MockVcoClientFactory, routes: dict[str, Any]
) -> tuple[FrameReader, Replay]:
    replay = Replay(routes)
    client = await mock_vco_client(replay.handler)
    return FrameReader(client, enterprise_id=1), replay


def _methods(replay: Replay) -> list[str]:
    return [body["method"] for body in replay.requests]


def _sourceless(frame: Frame) -> dict[str, Any]:
    return meta_of(frame).model_dump(exclude={"source"})


async def test_overview_makes_one_call(mock_vco_client: MockVcoClientFactory) -> None:
    reader, replay = await _reader(mock_vco_client, {OVERVIEW: "overview"})
    frame = await reader.get_link_insights_overview(IV)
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
    source = meta_of(frame).source
    assert source.method == "get_link_insights_overview"
    assert source.params["filters"] is None


async def test_isp_view_loads_no_inventory(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    reader, replay = await _reader(mock_vco_client, {SUMMARY: "deg_isp"})
    frame = await reader.get_link_degradation_summary(IV, DegradationViewBy.ISP)
    assert _methods(replay) == [SUMMARY]
    assert "with" not in replay.requests[0]["params"]
    assert replay.requests[0]["params"]["viewBy"] == "isp"
    assert len(frame.rows) == len(recording("deg_isp")["data"])


async def test_link_view_resolves(mock_vco_client: MockVcoClientFactory) -> None:
    reader, replay = await _reader(
        mock_vco_client, {SUMMARY: "deg_link", EDGES: "edges"}
    )
    frame = await reader.get_link_degradation_summary(
        IV, DegradationViewBy.LINK, limit=10
    )
    assert sorted(_methods(replay)) == [EDGES, EDGES, SUMMARY]
    assert any(row["link_id"] is not None for row in frame.rows)
    assert any(row["edge_id"] is not None for row in frame.rows)
    summary = next(b for b in replay.requests if b["method"] == SUMMARY)
    assert summary["params"]["limit"] == 10
    assert meta_of(frame).source.params["limit"] == 10


async def test_flap_summary_view_resolves(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    reader, replay = await _reader(
        mock_vco_client, {FLAPS: "flap_link", EDGES: "edges"}
    )
    frame = await reader.get_link_flap_summary(IV, DegradationViewBy.LINK)
    assert sorted(_methods(replay)) == [EDGES, EDGES, FLAPS]
    assert "total_flaps" in frame.columns
    assert meta_of(frame).source.method == "get_link_flap_summary"


async def test_with_is_recorded(mock_vco_client: MockVcoClientFactory) -> None:
    reader, replay = await _reader(mock_vco_client, {SUMMARY: "deg_isp_both"})
    with_ = [DegradationWith.BEFORE, DegradationWith.AFTER]
    frame = await reader.get_link_degradation_summary(
        IV, DegradationViewBy.ISP, with_=with_
    )
    assert replay.requests[0]["params"]["with"] == ["before", "after"]
    assert meta_of(frame).source.params["with_"] == ["before", "after"]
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
    reader, replay = await _reader(mock_vco_client, {SUMMARY: name})
    frame = await reader.get_link_degradation_summary(
        IV, DegradationViewBy.ISP, with_=with_
    )
    params = replay.requests[0]["params"]
    assert ("with" in params) == bool(with_)
    found = {c.split("_")[2] for c in frame.columns if c.startswith("degradation_min")}
    assert sorted(found) == stages


async def test_details_read_across_pages_equals_one_page(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    paged, paged_replay = await _reader(
        mock_vco_client,
        {DETAILS: ["det_page1", "det_page2", "det_page3"], EDGES: "edges"},
    )
    whole, _ = await _reader(mock_vco_client, {DETAILS: "det_full", EDGES: "edges"})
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
    assert truncated_warning(max_items) not in meta_of(frame).warnings


async def test_details_max_items_at_last_page_end_no_warning(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    pages = ["det_page1", "det_page2", "det_page3"]
    exact, exact_replay = await _reader(
        mock_vco_client, {DETAILS: pages, EDGES: "edges"}
    )
    frame = await exact.collect_link_degradation_details(IV, max_items=15)
    assert len(frame.rows) == 15
    assert truncated_warning(15) not in meta_of(frame).warnings
    first = next(b for b in exact_replay.requests if b["method"] == DETAILS)
    assert first["params"]["limit"] == 15
    cut, cut_replay = await _reader(mock_vco_client, {DETAILS: pages, EDGES: "edges"})
    frame = await cut.collect_link_degradation_details(IV, max_items=12)
    assert len(frame.rows) == 12
    assert meta_of(frame).warnings.count(truncated_warning(12)) == 1
    assert _methods(cut_replay).count(DETAILS) == 2
    assert meta_of(frame).source.params["max_items"] == 12


async def test_id_filter_sent(mock_vco_client: MockVcoClientFactory) -> None:
    reader, replay = await _reader(
        mock_vco_client, {OVERVIEW: "overview", EDGES: "edges"}
    )
    filters = F.edge_id.in_([EDGE_ID]) & (F.isp == "isp-a")
    frame = await reader.get_link_insights_overview(IV, filters=filters)
    assert sorted(_methods(replay)) == [EDGES, EDGES, OVERVIEW]
    overview = next(b for b in replay.requests if b["method"] == OVERVIEW)
    assert overview["params"]["filters"] == {
        "and": [
            {"field": "edgeLogicalId", "operator": "in", "value": [EDGE_LOGICAL]},
            {"field": "isp", "operator": "is", "value": "isp-a"},
        ]
    }
    assert meta_of(frame).source.params["filters"] == {
        "all": [
            {"field": "edge_id", "op": "in", "value": [EDGE_ID]},
            {"field": "isp", "op": "==", "value": "isp-a"},
        ]
    }


async def test_id_filter_inside_any_sent_as_logical_ids(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    reader, replay = await _reader(mock_vco_client, {FLAPS: "flap_isp", EDGES: "edges"})
    filters = (F.link_id == LINK_ID) | (F.isp == "isp-a")
    _ = await reader.get_link_flap_summary(IV, DegradationViewBy.ISP, filters=filters)
    flaps = next(b for b in replay.requests if b["method"] == FLAPS)
    assert flaps["params"]["filters"] == {
        "or": [
            {"field": "linkLogicalId", "operator": "is", "value": LINK_INTERNAL},
            {"field": "isp", "operator": "is", "value": "isp-a"},
        ]
    }


async def test_filter_without_ids_loads_no_inventory(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    reader, replay = await _reader(mock_vco_client, {SUMMARY: "deg_isp"})
    _ = await reader.get_link_degradation_summary(
        IV, DegradationViewBy.ISP, filters=F.edge_logical_id == EDGE_LOGICAL
    )
    assert _methods(replay) == [SUMMARY]


async def test_link_insights_frame_records_filter_split(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    reader, _ = await _reader(
        mock_vco_client,
        {
            DETAILS: ["det_page1", "det_page2", "det_page3"],
            FLAPS: "flap_isp",
            EDGES: "edges",
        },
    )
    server = F.isp == "isp-b"
    local = F.current_state == "STABLE"
    details = await reader.collect_link_degradation_details(
        IV, filters=server & local, max_items=100
    )
    assert details.meta is not None
    assert details.meta.filters is not None
    assert meta_of(details).filters == details.meta.filters
    assert details.meta.model_dump(mode="json")["filters"] == {
        "sent": [server.model_dump()],
        "local": [local.model_dump()],
        "scanned": 15,
        "matched": 6,
        "truncated_reason": None,
        "sort_sent": [],
        "sort_local": [],
    }
    assert {row["current_state"] for row in details.rows} == {"STABLE"}
    flaps = await reader.get_link_flap_summary(
        IV, DegradationViewBy.ISP, filters=server
    )
    assert flaps.meta is not None
    assert flaps.meta.model_dump(mode="json")["filters"] == {
        "sent": [server.model_dump()],
        "local": [],
        "sort_sent": [],
        "sort_local": [],
    }
    unfiltered = await reader.get_link_flap_summary(IV, DegradationViewBy.ISP)
    assert unfiltered.meta is not None
    assert unfiltered.meta.filters is None


async def test_frame_meta_keeps_a_sent_any_whole(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    reader, _ = await _reader(mock_vco_client, {FLAPS: "flap_isp"})
    either = (F.isp == "isp-a") | (F.isp == "isp-b")
    flaps = await reader.get_link_flap_summary(
        IV, DegradationViewBy.ISP, filters=either
    )
    assert flaps.meta is not None
    assert flaps.meta.model_dump(mode="json")["filters"] == {
        "sent": [
            {"any": [(F.isp == "isp-a").model_dump(), (F.isp == "isp-b").model_dump()]}
        ],
        "local": [],
        "sort_sent": [],
        "sort_local": [],
    }
    assert meta_of(flaps).filters == flaps.meta.filters


async def test_details_frame_client_filter_budget_stop_is_truncation(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    reader, replay = await _reader(
        mock_vco_client,
        {DETAILS: ["det_page1", "det_page2", "det_page3"], EDGES: "edges"},
    )
    frame = await reader.collect_link_degradation_details(
        IV, filters=F.current_state == "DEAD", max_items=1
    )
    assert frame.rows == []
    assert _methods(replay).count(DETAILS) == 2
    filters = meta_of(frame).model_dump(mode="json")["filters"]
    assert filters["scanned"] == 12
    assert filters["matched"] == 0
    assert filters["truncated_reason"] == "scan_budget"
    assert any("scan budget" in w for w in meta_of(frame).warnings)
    assert truncated_warning(1) not in meta_of(frame).warnings


async def test_details_sort_sent_to_the_vco(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    reader, replay = await _reader(
        mock_vco_client, {DETAILS: "det_full", EDGES: "edges"}
    )
    frame = await reader.collect_link_degradation_details(
        IV, sort=[S.isp.desc()], max_items=100
    )
    details = next(b for b in replay.requests if b["method"] == DETAILS)
    assert details["params"]["sortBy"] == [{"attribute": "isp", "type": "DESC"}]
    assert meta_of(frame).source.params["sort"] == [{"field": "isp", "dir": "desc"}]
    applied = meta_of(frame).filters
    assert applied is not None
    assert applied.sent == []
    assert applied.sort_sent == [S.isp.desc()]
    assert applied.sort_local == []


async def test_details_frame_records_sort_pyvelo_applies(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    reader, _ = await _reader(mock_vco_client, {DETAILS: "det_full", EDGES: "edges"})
    frame = await reader.collect_link_degradation_details(
        IV, sort=[S.isp.desc(), S.current_state.asc()], max_items=100
    )
    assert frame.meta is not None
    applied = frame.meta.filters
    assert applied is not None
    assert applied.sort_sent == [S.isp.desc()]
    assert applied.sort_local == [S.current_state.asc()]
    assert meta_of(frame).filters == applied


async def test_missing_interval_end_refused(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    reader, replay = await _reader(mock_vco_client, {})
    open_ended = ApiInterval(start=T0)
    message = r"^interval: link insights need an end; give interval\.end$"
    with pytest.raises(ValueError, match=message):
        _ = await reader.get_link_insights_overview(open_ended)
    with pytest.raises(ValueError, match=message):
        _ = await reader.get_link_degradation_summary(
            open_ended, DegradationViewBy.LINK
        )
    with pytest.raises(ValueError, match=message):
        _ = await reader.get_link_flap_summary(open_ended, DegradationViewBy.ISP)
    with pytest.raises(ValueError, match=message):
        _ = await reader.collect_link_degradation_details(open_ended)
    assert replay.requests == []


async def test_limit_out_of_range_refused_before_any_call(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    reader, replay = await _reader(mock_vco_client, {})
    with pytest.raises(ValueError, match="limit"):
        _ = await reader.get_link_degradation_summary(
            IV, DegradationViewBy.LINK, limit=101
        )
    assert replay.requests == []


async def test_unsupported_filter_field_refused_before_any_call(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    reader, replay = await _reader(mock_vco_client, {})
    filters = (F.edge_id == EDGE_ID) & (F.bogus_field == "x")
    with pytest.raises(FilterError, match="no filter field 'bogus_field'"):
        _ = await reader.collect_link_degradation_details(IV, filters=filters)
    assert replay.requests == []


async def test_bad_id_value_refused_before_the_insights_call(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    reader, replay = await _reader(mock_vco_client, {EDGES: "edges"})
    with pytest.raises(FilterError, match="an integer pyvelo ID"):
        _ = await reader.get_link_insights_overview(IV, filters=F.edge_id == 1.5)
    with pytest.raises(FilterError, match="'contains'"):
        _ = await reader.get_link_insights_overview(IV, filters=F.link_id.contains(1))
    assert OVERVIEW not in _methods(replay)


async def test_unknown_id_refused_after_the_load(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    reader, replay = await _reader(mock_vco_client, {EDGES: "edges"})
    with pytest.raises(FilterError, match="has ID 999"):
        _ = await reader.get_link_insights_overview(IV, filters=F.edge_id == 999)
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
    by_text, text_replay = await _reader(mock_vco_client, routes)
    by_enum, _ = await _reader(mock_vco_client, routes)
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
    reader, replay = await _reader(
        mock_vco_client, {SUMMARY: "deg_link", FLAPS: "flap_link", EDGES: "edges"}
    )
    _ = await asyncio.gather(
        reader.get_link_degradation_summary(IV, DegradationViewBy.LINK),
        reader.get_link_flap_summary(IV, DegradationViewBy.LINK),
    )
    assert _methods(replay).count(EDGES) == 2


async def test_failed_ids_load_is_not_cached(
    mock_vco_client: MockVcoClientFactory, monkeypatch: pytest.MonkeyPatch
) -> None:
    reader, _ = await _reader(mock_vco_client, {EDGES: "edges"})
    real = load_ids
    calls: list[int] = []

    async def flaky(client: Any, enterprise_id: int | None) -> ResolverRegistry:
        calls.append(1)
        if len(calls) == 1:
            raise RuntimeError("first load fails")
        return await real(client, enterprise_id)

    monkeypatch.setattr(reader_module, "load_ids", flaky)
    with pytest.raises(RuntimeError, match="first load fails"):
        await reader._ids()  # pyright: ignore[reportPrivateUsage]
    ids = await reader._ids()  # pyright: ignore[reportPrivateUsage]
    assert ids is await reader._ids()  # pyright: ignore[reportPrivateUsage]
    assert ids is await reader._ids_cache.get()  # pyright: ignore[reportPrivateUsage]
    assert len(calls) == 2


def test_replay_names_an_unrouted_method() -> None:
    request = httpx2.Request("POST", "http://vco", json={"method": "x/unrouted"})
    with pytest.raises(AssertionError, match="x/unrouted"):
        Replay({}).handler(request)


async def test_overview_display_names(mock_vco_client: MockVcoClientFactory) -> None:
    reader, _ = await _reader(mock_vco_client, {OVERVIEW: "overview"})
    check_golden(
        "get_link_insights_overview", await reader.get_link_insights_overview(IV)
    )


@pytest.mark.parametrize(
    ("view", "summary", "flaps"),
    [
        (DegradationViewBy.LINK, "deg_link", "flap_link"),
        (DegradationViewBy.EDGE, "deg_edge", "flap_edge"),
        (DegradationViewBy.ISP, "deg_isp", "flap_isp"),
    ],
)
async def test_summary_display_names(
    mock_vco_client: MockVcoClientFactory,
    view: DegradationViewBy,
    summary: str,
    flaps: str,
) -> None:
    reader, _ = await _reader(
        mock_vco_client, {SUMMARY: summary, FLAPS: flaps, EDGES: "edges"}
    )
    degradation = await reader.get_link_degradation_summary(IV, view)
    flapping = await reader.get_link_flap_summary(IV, view)
    if view is DegradationViewBy.LINK:
        check_golden("get_link_degradation_summary", degradation)
        check_golden("get_link_flap_summary", flapping)
    else:
        _ = display_names(degradation)
        _ = display_names(flapping)


async def test_details_display_names(mock_vco_client: MockVcoClientFactory) -> None:
    reader, _ = await _reader(mock_vco_client, {DETAILS: "det_full", EDGES: "edges"})
    check_golden(
        "collect_link_degradation_details",
        await reader.collect_link_degradation_details(IV),
    )


async def test_details_quick_search_is_sent_unescaped(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    reader, replay = await _reader(
        mock_vco_client, {DETAILS: "det_full", EDGES: "edges"}
    )
    _ = await reader.collect_link_degradation_details(IV, quick_search="50%_x")
    details = next(b for b in replay.requests if b["method"] == DETAILS)
    assert details["params"]["quickSearch"] == "50%_x"


async def test_details_frame_records_the_quick_search(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    reader, _ = await _reader(mock_vco_client, {DETAILS: "det_full", EDGES: "edges"})
    frame = await reader.collect_link_degradation_details(IV, quick_search="x")
    assert frame.meta is not None
    assert frame.meta.filters is not None
    search = frame.meta.filters.quick_search
    assert search is not None
    assert search.text == "x"
    assert search.fields
