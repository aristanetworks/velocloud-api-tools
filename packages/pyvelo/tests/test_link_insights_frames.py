import uuid
from collections.abc import Callable, Iterable, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, cast, get_args

import polars as pl
import pytest
from pyvelo.client.enums.monitoring import DegradationViewBy
from pyvelo.client.schemas.monitoring import (
    GetLinkDegradationDetailsResult,
    GetLinkDegradationSummaryResult,
    GetLinkFlapSummaryResult,
    GetLinkInsightsOverviewResult,
)
from pyvelo.core.identity import EdgeIdentity, LinkIdentity
from pyvelo.frames._link_insights import (
    COUNT_COLUMNS,
    DEGRADATION_COLUMNS,
    OTHERS_NAME,
    VIEWS,
    ZERO_UUID,
    InsightsContext,
    ResolvedView,
    SummaryRows,
    degradation_summary_frame,
    degradation_summary_rows,
    details_frame,
    flap_summary_frame,
    flap_summary_rows,
    overview_frame,
)
from pyvelo.frames.frame import Frame
from pyvelo.frames.meta import INTERVAL_AS_REQUESTED, FrameMeta, Source, Stage, Vantage
from pyvelo.resolvers.base import ResolverRegistry
from pyvelo.resolvers.edge import EdgeResolver
from pyvelo.resolvers.link import LinkResolver

from ._replay import recording

T0 = datetime(2026, 12, 1, tzinfo=UTC)
T1 = datetime(2026, 12, 8, tzinfo=UTC)
SOURCE = Source(method="link_insights", params={})
LINK, EDGE, ISP = DegradationViewBy.LINK, DegradationViewBy.EDGE, DegradationViewBy.ISP
SPLIT_LINK = "00000003-0001-4000-8000-000000000001"


class RegistryRows:
    def __init__(
        self, edges: dict[str, EdgeIdentity], links: dict[str, LinkIdentity]
    ) -> None:
        self.edges: dict[str, EdgeIdentity] = edges
        self.links: dict[str, LinkIdentity] = links


class _FilledEdges(EdgeResolver):
    def fill(self, edges: Iterable[EdgeIdentity]) -> None:
        for edge in edges:
            self._register(edge.name, edge, id=edge.id, logical_id=edge.logical_id)
        self._loaded: bool = True


class _FilledLinks(LinkResolver):
    def fill(self, links: Iterable[LinkIdentity]) -> None:
        for link in links:
            self._register(link.name, link, id=link.id, internal_id=link.internal_id)
        self._loaded: bool = True


def _registry(ids: RegistryRows) -> ResolverRegistry:
    client = cast("Any", None)
    edges, links = _FilledEdges(client), _FilledLinks(client)
    edges.fill(ids.edges.values())
    links.fill(ids.links.values())
    registry = ResolverRegistry()
    registry.register(edges)
    registry.register(links)
    return registry


def _recorded_ids() -> RegistryRows:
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
    return RegistryRows(edges, links)


def _ctx(
    ids: RegistryRows | None = None, *, enterprise_id: int | None = 1
) -> InsightsContext:
    return InsightsContext(
        enterprise_id=enterprise_id,
        interval_start=T0,
        interval_end=T1,
        source=SOURCE,
        ids=None if ids is None else _registry(ids),
    )


def _deg(name: str) -> GetLinkDegradationSummaryResult:
    return GetLinkDegradationSummaryResult.model_validate(recording(name))


def _flap(name: str) -> GetLinkFlapSummaryResult:
    return GetLinkFlapSummaryResult.model_validate(recording(name))


def _view(name: str) -> DegradationViewBy:
    return DegradationViewBy(name.split("_")[1])


def _deg_frame(name: str, stages: Sequence[Stage] = ("before",)) -> Frame:
    view = _view(name)
    ids = None if view is ISP else _recorded_ids()
    return degradation_summary_frame(_deg(name), view, stages, _ctx(ids))


def _flap_frame(name: str) -> Frame:
    view = _view(name)
    ids = None if view is ISP else _recorded_ids()
    return flap_summary_frame(_flap(name), view, _ctx(ids))


type _Summary = tuple[
    Callable[[InsightsContext], SummaryRows], Callable[[InsightsContext], Frame]
]
_DEG_EDGE: _Summary = (
    lambda ctx: degradation_summary_rows(
        _deg("deg_edge_limit1"), EDGE, ["before"], ctx
    ),
    lambda ctx: degradation_summary_frame(
        _deg("deg_edge_limit1"), EDGE, ["before"], ctx
    ),
)
_FLAP_LINK: _Summary = (
    lambda ctx: flap_summary_rows(_flap("flap_link_limit1"), LINK, ctx),
    lambda ctx: flap_summary_frame(_flap("flap_link_limit1"), LINK, ctx),
)


@pytest.mark.parametrize(
    "summary", [_DEG_EDGE, _FLAP_LINK], ids=["degradation", "flaps"]
)
def test_summary_rows_match_the_summary_frame(summary: _Summary) -> None:
    rows_of, frame_of = summary
    ctx = _ctx(_recorded_ids())
    rows, frame = rows_of(ctx), frame_of(ctx)
    assert [c.name for c in rows.output.columns] == frame.columns
    assert [{n: r.get(n) for n in frame.columns} for r in rows.rows] == frame.rows
    assert rows.others == _meta(frame).others
    assert rows.others is not None
    assert list(rows.grain) == _meta(frame).grain
    assert [INTERVAL_AS_REQUESTED, *rows.warnings] == _meta(frame).warnings


def test_view_keys_and_count_columns() -> None:
    assert {v: facts.key_column for v, facts in VIEWS.items()} == {
        LINK: "link_internal_id",
        EDGE: "edge_logical_id",
        ISP: "isp",
    }
    assert {
        "num_links", "num_edges", "num_degraded_links", "num_degraded_edges",
        "num_flapping_links", "num_flapping_edges", "total_links", "total_edges",
        "total_isps", "flapping_links", "flapping_edges", "flapping_isps",
        "degraded_links", "degraded_edges", "degraded_isps",
    } == COUNT_COLUMNS  # fmt: skip


def _meta(frame: Frame) -> FrameMeta:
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


def test_views_that_resolve_ids_are_the_resolved_view_type() -> None:
    flagged = {view for view, record in VIEWS.items() if record.resolves_ids}
    assert flagged == set(get_args(ResolvedView.__value__))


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
        _deg("deg_link"), LINK, ["before"], _ctx(RegistryRows({}, {}))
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
    frame = degradation_summary_frame(
        result, LINK, ["before"], _ctx(RegistryRows({}, {}))
    )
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

    before_only = _deg_frame("deg_link_both", ["before"])
    assert _measures(_meta(before_only)) == [
        c.name for c in DEGRADATION_COLUMNS["before"]
    ]
    assert (
        before_only.rows[0]["degradation_min_before_fair"]
        == (raw_both["before"]["fairMinutes"])
    )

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


def _all_frames() -> list[Frame]:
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
        _details_frame("det_full"),
    ]


def test_every_column_has_meta_and_arrow_round_trips() -> None:
    for frame in _all_frames():
        meta = _meta(frame)
        assert [c.name for c in meta.columns] == frame.columns
        assert meta.interval_start == T0
        assert INTERVAL_AS_REQUESTED in meta.warnings
        back = Frame.from_arrow(frame.to_arrow())
        assert back.to_polars().equals(frame.to_polars())
        assert back.meta == frame.meta


def test_every_frame_has_a_unique_grain_and_round_trips_through_parquet(
    tmp_path: Path,
) -> None:
    for index, frame in enumerate(_all_frames()):
        meta = _meta(frame)
        assert not frame.to_polars().select(meta.grain).is_duplicated().any()
        path = tmp_path / f"{index}.parquet"
        frame.write_parquet(path)
        back = Frame.read_parquet(path)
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


DETAIL_DEFINED_AT = [
    "uptime_pct",
    "seconds_up",
    "seconds_down",
    "seconds_unknown",
    "total_flaps",
    "current_state",
    "current_state_since",
]


def _details(name: str = "det_full") -> GetLinkDegradationDetailsResult:
    return GetLinkDegradationDetailsResult.model_validate(recording(name))


def _details_frame(name: str = "det_full", ids: RegistryRows | None = None) -> Frame:
    items = _details(name).data
    assert isinstance(items, list)
    return details_frame(items, _ctx(_recorded_ids() if ids is None else ids))


def test_details_frame_on_recording() -> None:
    frame = _details_frame()
    meta = _meta(frame)
    df = frame.to_polars()
    assert df.height == 15
    assert meta.kind == "totals"
    assert meta.entity == "link"
    assert meta.grain == [
        "enterprise_id",
        "edge_id",
        "link_id",
        "link_internal_id",
        "traffic_type",
    ]
    assert not df.select(meta.grain).is_duplicated().any()
    assert df["edge_id"].null_count() == 0
    assert df["link_id"].null_count() == 0
    assert meta.vantage == Vantage(entity="edge", column="edge_id")
    directed: dict[str, set[str]] = {}
    for column in meta.columns:
        if column.facets.direction:
            directed.setdefault(str(column.metric), set()).add(column.facets.direction)
    assert directed.keys() == {"packet_loss_pct", "jitter_ms", "latency_ms"}
    assert all(v == {"rx", "tx"} for v in directed.values())
    assert [c.name for c in meta.columns if c.metric == "degradation_min"] == [
        c.name for s in ("before", "after") for c in DEGRADATION_COLUMNS[s]
    ]
    raw = recording("det_full")["data"][0]
    row = frame.rows[0]
    assert row["traffic_type"] == "VIDEO"
    assert (
        row["degradation_min_after_critical"]
        == raw["degradation"]["after"]["criticalMinutes"]
    )
    assert row["packet_loss_pct_rx"] == raw["packetLossRx"]
    assert row["jitter_ms_tx"] == raw["jitterTx"]
    assert row["latency_ms_rx"] == raw["latencyRx"]
    assert row["current_state"] == "DISCONNECTED"
    assert row["seconds_up"] == raw["secondsUp"]
    cols = {c.name: c for c in meta.columns}
    assert cols["jitter_ms_rx"].stat == "p95"
    assert cols["jitter_ms_rx"].unit == "ms"
    assert cols["packet_loss_pct_tx"].unit == "pct"
    assert cols["traffic_type"].role == "dimension"
    assert [c.name for c in meta.columns] == frame.columns
    assert INTERVAL_AS_REQUESTED in meta.warnings


def test_details_defined_at_columns_constant_per_link() -> None:
    frame = _details_frame()
    meta = _meta(frame)
    df = frame.to_polars()
    declared = [c.name for c in meta.columns if c.defined_at is not None]
    assert declared == DETAIL_DEFINED_AT
    assert all(
        c.defined_at == ["enterprise_id", "edge_id", "link_id"]
        for c in meta.columns
        if c.name in DETAIL_DEFINED_AT
    )
    for name in DETAIL_DEFINED_AT:
        per_link = df.group_by("edge_id", "link_id").agg(pl.col(name).n_unique())
        assert per_link[name].to_list() == [1] * per_link.height


def test_details_timestamps_are_utc() -> None:
    frame = _details_frame()
    schema = frame.to_polars().schema
    for name in ("current_state_since", "last_updated"):
        assert schema[name] == pl.Datetime("us", "UTC")
    assert frame.rows[0]["last_updated"] == datetime(2026, 12, 8, 20, tzinfo=UTC)


def test_details_empty() -> None:
    full = _details_frame()
    none = details_frame([], _ctx(_recorded_ids()))
    assert len(none) == 0
    assert none.to_arrow().schema.equals(full.to_arrow().schema, check_metadata=False)
    assert not any(pl.Null == t for t in none.to_polars().schema.dtypes())


def test_details_unresolved_ids_keep_the_row() -> None:
    frame = _details_frame(ids=RegistryRows({}, {}))
    df = frame.to_polars()
    assert df.height == 15
    assert df["edge_id"].null_count() == 15
    assert df["link_id"].null_count() == 15
    assert not df.select(_meta(frame).grain).is_duplicated().any()
    unresolved = [w for w in _meta(frame).warnings if "not found" in w]
    raw = recording("det_full")["data"]
    edges = dict.fromkeys(i["edgeLogicalId"] for i in raw)
    links = dict.fromkeys(i["linkLogicalId"] for i in raw)
    assert unresolved == [
        *(f"edge logical ID {e} not found; edge_id left null" for e in edges),
        *(f"link internal ID {k} not found; link_id left null" for k in links),
    ]


def test_details_others_row_never_reaches_the_resolver() -> None:
    raw = recording("det_full")["data"]
    other = {**raw[0], "linkLogicalId": ZERO_UUID, "edgeLogicalId": ZERO_UUID}
    result = GetLinkDegradationDetailsResult.model_validate({"data": [other]})
    assert isinstance(result.data, list)
    frame = details_frame(result.data, _ctx(RegistryRows({}, {})))
    assert not any("not found" in w for w in _meta(frame).warnings)


def test_edge_id_comes_from_the_resolved_link_when_the_edge_is_unknown() -> None:
    ids = _recorded_ids()
    ids.edges.clear()
    raw = recording("deg_link")["data"]
    frame = degradation_summary_frame(_deg("deg_link"), LINK, ["before"], _ctx(ids))
    for row, item in zip(frame.rows, raw, strict=True):
        assert row["edge_id"] == ids.links[item["linkLogicalId"]].edge_id
        assert row["link_id"] == ids.links[item["linkLogicalId"]].id
    first_link: dict[str, str] = {}
    for item in raw:
        first_link.setdefault(item["edgeLogicalId"], item["linkLogicalId"])
    unresolved = [w for w in _meta(frame).warnings if "edge logical ID" in w]
    assert unresolved == [
        f"edge logical ID {e} not found; edge_id taken from link {k}"
        for e, k in first_link.items()
    ]
    details = _details_frame(ids=ids)
    assert details.to_polars()["edge_id"].null_count() == 0
    assert [w for w in _meta(details).warnings if "edge logical ID" in w] == [
        f"edge logical ID {e} not found; edge_id taken from link {k}"
        for e, k in first_link.items()
    ]


def test_edge_warning_says_left_null_when_any_row_of_the_edge_stays_null() -> None:
    ids = _recorded_ids()
    ids.edges.clear()
    item = recording("deg_link")["data"][0]
    orphan = {**item, "linkLogicalId": str(uuid.UUID(int=7))}
    result = GetLinkDegradationSummaryResult.model_validate({"data": [item, orphan]})
    frame = degradation_summary_frame(result, LINK, ["before"], _ctx(ids))
    assert frame.to_polars()["edge_id"].null_count() == 1
    edge_warnings = [w for w in _meta(frame).warnings if "edge logical ID" in w]
    assert edge_warnings == [
        f"edge logical ID {item['edgeLogicalId']} not found; edge_id left null"
    ]


def test_a_link_without_a_logical_id_gives_a_null_cell() -> None:
    recorded = _recorded_ids()
    ids = RegistryRows(
        recorded.edges,
        {
            key: LinkIdentity(link.name, link.id, "", link.internal_id, link.edge_id)
            for key, link in recorded.links.items()
        },
    )
    frame = degradation_summary_frame(_deg("deg_link"), LINK, ["before"], _ctx(ids))
    df = frame.to_polars()
    assert df["link_id"].null_count() == 0
    assert df["link_logical_id"].null_count() == df.height


def test_details_warn_on_a_link_split_across_rows_of_one_traffic_type() -> None:
    raw = recording("det_full")["data"]
    result = GetLinkDegradationDetailsResult.model_validate({"data": [*raw, raw[0]]})
    assert isinstance(result.data, list)
    frame = details_frame(result.data, _ctx(_recorded_ids()))
    split = [w for w in _meta(frame).warnings if " rows: " in w]
    assert split == [
        (
            f"link {raw[0]['linkLogicalId']} for traffic type {raw[0]['trafficType']} "
            "is on 2 rows: its recorded name, address or ISP changed "
            "within the interval"
        )
    ]


def test_details_recording_has_no_split_warning() -> None:
    assert not [w for w in _meta(_details_frame()).warnings if " rows: " in w]
