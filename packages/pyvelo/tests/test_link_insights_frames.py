import uuid
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any

import polars as pl
import pytest
from pyvelo.analytics._link_insights import (
    DEGRADATION_COLUMNS,
    INTERVAL_AS_REQUESTED,
    OTHERS_NAME,
    ZERO_UUID,
    InsightsContext,
    degradation_summary_frame,
    flap_summary_frame,
    overview_frame,
)
from pyvelo.analytics.frame import MetricFrame
from pyvelo.analytics.meta import FrameMeta, Source, Stage
from pyvelo.client.enums.monitoring import DegradationViewBy
from pyvelo.client.schemas.monitoring import (
    GetLinkDegradationSummaryResult,
    GetLinkFlapSummaryResult,
    GetLinkInsightsOverviewResult,
)
from pyvelo.core.identity import EdgeIdentity, LinkIdentity

from ._link_insights_replay import recording

T0 = datetime(2026, 12, 1, tzinfo=UTC)
T1 = datetime(2026, 12, 8, tzinfo=UTC)
SOURCE = Source(method="link_insights", params={})
LINK, EDGE, ISP = DegradationViewBy.LINK, DegradationViewBy.EDGE, DegradationViewBy.ISP
SPLIT_LINK = "00000003-0001-4000-8000-000000000001"


class DictIds:
    def __init__(
        self, edges: dict[str, EdgeIdentity], links: dict[str, LinkIdentity]
    ) -> None:
        self.edges: dict[str, EdgeIdentity] = edges
        self.links: dict[str, LinkIdentity] = links

    def edge(self, logical_id: str) -> EdgeIdentity | None:
        return self.edges.get(logical_id)

    def link(self, internal_id: str) -> LinkIdentity | None:
        return self.links.get(internal_id)


def _recorded_ids() -> DictIds:
    edges: dict[str, EdgeIdentity] = {}
    links: dict[str, LinkIdentity] = {}
    for item in recording("edges")["data"]:
        edges[item["logicalId"]] = EdgeIdentity(
            item["name"], item["id"], uuid.UUID(item["logicalId"])
        )
        for link in item.get("links") or []:
            links[link["internalId"]] = LinkIdentity(
                link["displayName"],
                link["id"],
                link["logicalId"],
                uuid.UUID(link["internalId"]),
                item["id"],
            )
    return DictIds(edges, links)


def _ctx(
    ids: DictIds | None = None, *, enterprise_id: int | None = 1
) -> InsightsContext:
    return InsightsContext(
        enterprise_id=enterprise_id,
        interval_start=T0,
        interval_end=T1,
        source=SOURCE,
        ids=ids,
    )


def _deg(name: str) -> GetLinkDegradationSummaryResult:
    return GetLinkDegradationSummaryResult.model_validate(recording(name))


def _flap(name: str) -> GetLinkFlapSummaryResult:
    return GetLinkFlapSummaryResult.model_validate(recording(name))


def _view(name: str) -> DegradationViewBy:
    return DegradationViewBy(name.split("_")[1])


def _deg_frame(name: str, stages: Sequence[Stage] = ("before",)) -> MetricFrame:
    view = _view(name)
    ids = None if view is ISP else _recorded_ids()
    return degradation_summary_frame(_deg(name), view, stages, _ctx(ids))


def _flap_frame(name: str) -> MetricFrame:
    view = _view(name)
    ids = None if view is ISP else _recorded_ids()
    return flap_summary_frame(_flap(name), view, _ctx(ids))


def _meta(frame: MetricFrame) -> FrameMeta:
    assert frame.meta is not None
    return frame.meta


def _name_field(view: DegradationViewBy) -> str:
    return {LINK: "link_name", EDGE: "edge_name", ISP: "isp"}[view]


def test_overview_frame() -> None:
    raw = recording("overview")
    frame = overview_frame(
        GetLinkInsightsOverviewResult.model_validate(raw), _ctx(None)
    )
    meta = _meta(frame)
    rows = frame.rows
    assert len(rows) == 1
    row = rows[0]
    assert row["enterprise_id"] == 1
    assert row["total_links"] == 17
    assert row["flapping_links"] == raw["linkFlapping"]["affectedLinks"]
    assert row["degraded_isps"] == raw["linkDegradation"]["degradedIsps"]
    for stage, key in (("before", "degradationBefore"), ("after", "degradationAfter")):
        for severity in ("fair", "critical", "total"):
            expected = raw[key][f"{severity}Minutes"]
            assert row[f"degradation_min_{stage}_{severity}"] == expected
    assert meta.kind == "totals"
    assert meta.entity == "enterprise"
    assert meta.grain == ["enterprise_id"]
    assert INTERVAL_AS_REQUESTED in meta.warnings
    assert (meta.interval_start, meta.interval_end) == (T0, T1)


def test_degradation_link_view_keeps_split_rows() -> None:
    frame = _deg_frame("deg_link")
    meta = _meta(frame)
    df = frame.to_polars()
    assert df.height == 8
    assert df["rank"].to_list() == list(range(1, 9))
    assert not df.select(meta.grain).is_duplicated().any()
    split = [w for w in meta.warnings if " rows: " in w]
    assert split == [
        (
            f"link {SPLIT_LINK} is on 3 rows: its recorded name, address or ISP "
            "changed within the interval"
        ),
        (
            "link 00000004-0001-4000-8000-000000000001 is on 2 rows: its recorded "
            "name, address or ISP changed within the interval"
        ),
    ]


def test_degradation_edge_view_warns_on_split_edges() -> None:
    meta = _meta(_deg_frame("deg_edge"))
    split = [w for w in meta.warnings if " rows: " in w]
    assert split == [
        (
            "edge e0000001-0001-4000-8000-000000000001 is on 2 rows: its recorded "
            "name changed within the interval"
        )
    ]


def test_degradation_link_view_resolves_ids() -> None:
    ids = _recorded_ids()
    frame = _deg_frame("deg_link")
    raw = recording("deg_link")["data"]
    for row, item in zip(frame.rows, raw, strict=True):
        link = ids.links[item["linkLogicalId"]]
        assert row["edge_id"] == ids.edges[item["edgeLogicalId"]].id
        assert row["link_id"] == link.id
        assert row["link_logical_id"] == link.logical_id
        assert row["link_logical_id"].startswith("02:00:")
        assert row["link_internal_id"] == item["linkLogicalId"]
        assert row["edge_logical_id"] == item["edgeLogicalId"]
        assert row["edge_name"] == item["edgeName"]
        assert row["interface"] == item["interface"]
    assert not any("not found" in w for w in _meta(frame).warnings)


def test_unresolved_ids_keep_the_row() -> None:
    frame = degradation_summary_frame(
        _deg("deg_link"), LINK, ["before"], _ctx(DictIds({}, {}))
    )
    df = frame.to_polars()
    assert df.height == 8
    assert df["edge_id"].null_count() == 8
    assert df["link_id"].null_count() == 8
    assert df["link_logical_id"].null_count() == 8
    raw = recording("deg_link")["data"]
    edges = dict.fromkeys(i["edgeLogicalId"] for i in raw)
    links = dict.fromkeys(i["linkLogicalId"] for i in raw)
    unresolved = [w for w in _meta(frame).warnings if "not found" in w]
    assert unresolved == [
        *(f"edge logical ID {e} not found; edge_id left null" for e in edges),
        *(f"link internal ID {k} not found; link_id left null" for k in links),
    ]


def test_unresolved_rows_with_equal_labels_stay_unique() -> None:
    item = recording("deg_link")["data"][0]
    other = {**item, "linkLogicalId": str(uuid.UUID(int=7))}
    result = GetLinkDegradationSummaryResult.model_validate({"data": [item, other]})
    frame = degradation_summary_frame(result, LINK, ["before"], _ctx(DictIds({}, {})))
    meta = _meta(frame)
    df = frame.to_polars()
    assert df.height == 2
    assert not df.select(meta.grain).is_duplicated().any()


@pytest.mark.parametrize(
    "name",
    [
        "deg_link_limit1",
        "deg_edge_limit1",
        "deg_isp_limit1",
        "flap_link_limit1",
        "flap_isp_limit1",
    ],
)
def test_others_goes_to_meta(name: str) -> None:
    frame = _deg_frame(name) if name.startswith("deg_") else _flap_frame(name)
    meta = _meta(frame)
    raw_other = recording(name)["data"][-1]
    names = frame.to_polars()[_name_field(_view(name))].to_list()
    assert OTHERS_NAME not in names
    assert len(names) == len(recording(name)["data"]) - 1
    assert meta.others is not None
    assert meta.others["label"] == "Others Avg"
    assert meta.others["stat"] == "mean"
    if name.startswith("deg_"):
        expected = raw_other["degradation"]["totalMinutes"]
        assert meta.others["degradation_min_before_total"] == expected
    else:
        assert meta.others["total_flaps"] == raw_other["totalFlaps"]
    assert meta.others["num_links"] == raw_other["detail"]["numLinks"]
    assert not any(ZERO_UUID in w for w in meta.warnings)


def test_a_real_entity_named_like_others_not_last_stays() -> None:
    data = recording("deg_isp")["data"]
    renamed = [{**data[0], "isp": OTHERS_NAME}, *data[1:]]
    result = GetLinkDegradationSummaryResult.model_validate({"data": renamed})
    frame = degradation_summary_frame(result, ISP, ["before"], _ctx(None))
    assert frame.to_polars()["isp"].to_list()[0] == OTHERS_NAME
    assert len(frame) == len(data)
    assert _meta(frame).others is None


def test_flap_others_flag_false_keeps_a_last_row_named_others() -> None:
    data = recording("flap_isp_limit1")["data"]
    items = [data[0], {**data[1], "isOther": False}]
    result = GetLinkFlapSummaryResult.model_validate({"data": items})
    frame = flap_summary_frame(result, ISP, _ctx(None))
    assert frame.to_polars()["isp"].to_list() == ["isp-a", OTHERS_NAME]
    assert _meta(frame).others is None


def _measures(meta: FrameMeta) -> list[str]:
    return [c.name for c in meta.columns if c.metric == "degradation_min"]


def test_degradation_stages() -> None:
    both = _deg_frame("deg_link_both", ["before", "after"])
    assert _measures(_meta(both)) == [
        c.name for s in ("before", "after") for c in DEGRADATION_COLUMNS[s]
    ]
    raw_both = recording("deg_link_both")["data"][0]["degradation"]
    first = both.rows[0]
    assert first["degradation_min_after_total"] == raw_both["after"]["totalMinutes"]
    assert first["degradation_min_before_fair"] == raw_both["before"]["fairMinutes"]

    after = _deg_frame("deg_link_after", ["after"])
    meta = _meta(after)
    assert _measures(meta) == [c.name for c in DEGRADATION_COLUMNS["after"]]
    raw_after = recording("deg_link_after")["data"]
    assert after.to_polars()["degradation_min_after_critical"].to_list() == [
        i["degradation"]["criticalMinutes"] for i in raw_after
    ]
    for stage in ("before", "after"):
        cols = [c.meta for c in DEGRADATION_COLUMNS[stage]]
        assert {c.metric for c in cols} == {"degradation_min"}
        assert {c.facets.stage for c in cols} == {stage}
        assert sorted(str(c.facets.severity) for c in cols) == [
            "critical",
            "fair",
            "total",
        ]
        assert all(c.unit == "min" and c.agg == "sum" for c in cols)


def test_flap_views() -> None:
    frame = _flap_frame("flap_edge")
    names = frame.columns
    assert {"num_links", "num_flapping_links", "total_flaps"} <= set(names)
    assert names.index("rank") < names.index("num_links") < names.index("total_flaps")
    raw = recording("flap_edge")["data"]
    assert frame.to_polars()["total_flaps"].to_list() == [i["totalFlaps"] for i in raw]
    assert frame.to_polars()["rank"].to_list() == list(range(1, len(raw) + 1))
    assert frame.rows[0]["edge_id"] == 107
    meta = _meta(frame)
    assert meta.entity == "edge"
    assert meta.grain == ["enterprise_id", "edge_id", "edge_logical_id", "edge_name"]
    isp = _flap_frame("flap_isp")
    assert isp.columns[:3] == ["enterprise_id", "isp", "rank"]
    assert {"num_edges", "num_flapping_edges"} <= set(isp.columns)


def _all_frames() -> list[MetricFrame]:
    overview = GetLinkInsightsOverviewResult.model_validate(recording("overview"))
    return [
        overview_frame(overview, _ctx(None)),
        _deg_frame("deg_link"),
        _deg_frame("deg_edge"),
        _deg_frame("deg_isp"),
        _deg_frame("deg_link_both", ["before", "after"]),
        _deg_frame("deg_isp_after", ["after"]),
        _deg_frame("deg_link_limit1"),
        _flap_frame("flap_link"),
        _flap_frame("flap_edge"),
        _flap_frame("flap_isp"),
        _flap_frame("flap_link_limit1"),
    ]


def test_every_column_has_meta_and_arrow_round_trips() -> None:
    for frame in _all_frames():
        meta = _meta(frame)
        assert [c.name for c in meta.columns] == frame.columns
        assert meta.interval_start == T0
        assert INTERVAL_AS_REQUESTED in meta.warnings
        back = MetricFrame.from_arrow(frame.to_arrow())
        assert back.to_polars().equals(frame.to_polars())
        assert back.meta == frame.meta


@pytest.mark.parametrize("view", [LINK, EDGE, ISP])
def test_empty_result_has_the_full_schema(view: DegradationViewBy) -> None:
    ctx = _ctx(None if view is ISP else _recorded_ids())
    empty: dict[str, Any] = {"data": []}
    stage_sets: tuple[list[Stage], ...] = (["before"], ["after"], ["before", "after"])
    for stages in stage_sets:
        name = {LINK: "deg_link", EDGE: "deg_edge", ISP: "deg_isp"}[view]
        if len(stages) == 2:
            name += "_both"
        elif stages == ["after"]:
            name += "_after"
        full = degradation_summary_frame(_deg(name), view, stages, ctx)
        none = degradation_summary_frame(
            GetLinkDegradationSummaryResult.model_validate(empty), view, stages, ctx
        )
        assert len(none) == 0
        assert none.to_arrow().schema.equals(
            full.to_arrow().schema, check_metadata=False
        )
    full = flap_summary_frame(_flap(f"flap_{view.value}"), view, ctx)
    none = flap_summary_frame(GetLinkFlapSummaryResult.model_validate(empty), view, ctx)
    assert none.to_arrow().schema.equals(full.to_arrow().schema, check_metadata=False)
    assert not any(pl.Null == t for t in none.to_polars().schema.dtypes())
