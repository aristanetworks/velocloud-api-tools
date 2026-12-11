import json
from collections import Counter
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from typing import Any

import httpx2
import polars as pl
import pytest
from pyvelo.client.enums.metrics import BasicMetricViewBy
from pyvelo.core import ApiInterval
from pyvelo.frames.enums import FlowGroupBy
from pyvelo.frames.frame import Frame
from pyvelo.frames.reader import FrameReader

from ._display import check_golden, display_names
from ._replay import Replay, recording_document, recording_names
from ._type_support import MockVcoClientFactory

FOLDER = "flows_events"
EDGES = "enterprise/getEnterpriseEdges"
APPS = "configuration/getApplications"
SEGMENTS = "enterprise/getEnterpriseNetworkSegments"
QOE = "linkQualityEvent/getLinkQualityEvents"
ENTERPRISE_FLOWS = "metrics/getEnterpriseFlowMetrics"
EVENTS = "event/getEnterpriseEventsList"
EVENT_PAGES = ["events_page1", "events_page2"]
LAST_CURSOR = recording_document(EVENT_PAGES[1], FOLDER)["result"]["metaData"][
    "nextPageLink"
]
VIEWS = {v.value for v in BasicMetricViewBy}
GROUPS = {
    "App": FlowGroupBy.APP,
    "Device": FlowGroupBy.SOURCE,
    "Category": FlowGroupBy.CATEGORY,
    "Segment": FlowGroupBy.SEGMENT,
    "AppLink": FlowGroupBy.APP_LINK,
}
DESTS = {
    "destIp": FlowGroupBy.DEST_IP,
    "destFQDN": FlowGroupBy.DEST_FQDN,
    "destDomain": FlowGroupBy.DEST_DOMAIN,
}
EDGE_FLOW_RECORDINGS = [
    name
    for name in recording_names(FOLDER)
    if name.startswith(("e1_m_", "e2_m_", "e3_m_", "e1_s_", "e2_s_"))
    and name != "e1_s_app_resolve"
]
ENTERPRISE_RECORDINGS = [
    name
    for name in recording_names(FOLDER)
    if name.startswith("ent_")
    and recording_document(name, FOLDER)["params"]["viewBy"] in VIEWS
]
QOE_RECORDINGS = [name for name in recording_names(FOLDER) if "_qoe" in name]
FRAME_NAMES = [
    *EDGE_FLOW_RECORDINGS,
    *ENTERPRISE_RECORDINGS,
    *QOE_RECORDINGS,
    "events",
]
EDGE_FRAME_NAMES = [*EDGE_FLOW_RECORDINGS, *QOE_RECORDINGS]
FRAME_TIME_TYPE = pl.Datetime("us", "UTC")


def _doc(name: str) -> dict[str, Any]:
    return recording_document(name, FOLDER)


def _interval(name: str) -> ApiInterval:
    raw = _doc(name)["params"]["interval"]
    return ApiInterval(
        start=datetime.fromtimestamp(raw["start"] / 1000, tz=UTC),
        end=datetime.fromtimestamp(raw["end"] / 1000, tz=UTC),
    )


def _edge_flow_group(doc: dict[str, Any]) -> FlowGroupBy:
    kind = doc["method"].removeprefix("metrics/getEdge")
    kind = kind.removesuffix("Metrics").removesuffix("Series")
    if kind == "Dest":
        return DESTS[doc["params"]["attribute"]]
    return GROUPS[kind]


def _last_page_empty(replay: Replay) -> Callable[[httpx2.Request], httpx2.Response]:
    def handler(request: httpx2.Request) -> httpx2.Response:
        body = json.loads(request.content)
        if body["params"].get("nextPageLink") != LAST_CURSOR:
            return replay.handler(request)
        result = {"data": [], "metaData": {"limit": 50, "more": False}}
        return httpx2.Response(
            200, json={"jsonrpc": "2.0", "id": body["id"], "result": result}
        )

    return handler


async def _edge_flow(mock_vco_client: MockVcoClientFactory, name: str) -> Frame:
    doc = _doc(name)
    params = doc["params"]
    replay = Replay(
        {doc["method"]: name, APPS: "applications", SEGMENTS: "segments"}
        | {EDGES: "edges"},
        folder=FOLDER,
    )
    reader = FrameReader(await mock_vco_client(replay.handler), enterprise_id=1)
    method = (
        reader.get_edge_flow_series
        if doc["method"].endswith("Series")
        else reader.get_edge_flow_metrics
    )
    kwargs: dict[str, Any] = {}
    if "maxSamples" in params:
        kwargs["max_samples"] = params["maxSamples"]
    return await method(
        params.get("edgeId", params.get("id")),
        _interval(name),
        _edge_flow_group(doc),
        **kwargs,
    )


async def _enterprise_flow(mock_vco_client: MockVcoClientFactory, name: str) -> Frame:
    replay = Replay(
        {ENTERPRISE_FLOWS: name, APPS: "applications", SEGMENTS: "segments"}
        | {EDGES: "edges"},
        folder=FOLDER,
    )
    reader = FrameReader(await mock_vco_client(replay.handler), enterprise_id=1)
    return await reader.get_enterprise_flow_metrics(
        _interval(name), BasicMetricViewBy(_doc(name)["params"]["viewBy"])
    )


async def _qoe(mock_vco_client: MockVcoClientFactory, name: str) -> Frame:
    params = _doc(name)["params"]
    replay = Replay({QOE: name, EDGES: "edges"}, folder=FOLDER)
    reader = FrameReader(await mock_vco_client(replay.handler), enterprise_id=1)
    keys = {
        "maxSamples": "max_samples",
        "minutesPerSample": "minutes_per_sample",
        "individualScores": "individual_scores",
    }
    kwargs = {arg: params[key] for key, arg in keys.items() if key in params}
    return await reader.get_edge_qoe_series(params["edgeId"], _interval(name), **kwargs)


async def _events(mock_vco_client: MockVcoClientFactory) -> Frame:
    replay = Replay({EVENTS: EVENT_PAGES}, folder=FOLDER)
    reader = FrameReader(
        await mock_vco_client(_last_page_empty(replay)), enterprise_id=1
    )
    return await reader.collect_events(_interval(EVENT_PAGES[0]))


async def _frame(mock_vco_client: MockVcoClientFactory, name: str) -> Frame:
    builders: dict[str, Callable[[], Awaitable[Frame]]] = {
        **{n: lambda n=n: _edge_flow(mock_vco_client, n) for n in EDGE_FLOW_RECORDINGS},
        **{
            n: lambda n=n: _enterprise_flow(mock_vco_client, n)
            for n in ENTERPRISE_RECORDINGS
        },
        **{n: lambda n=n: _qoe(mock_vco_client, n) for n in QOE_RECORDINGS},
        "events": lambda: _events(mock_vco_client),
    }
    return await builders[name]()


async def _edges(mock_vco_client: MockVcoClientFactory) -> Frame:
    replay = Replay({EDGES: "edges"}, folder=FOLDER)
    reader = FrameReader(await mock_vco_client(replay.handler), enterprise_id=1)
    return await reader.collect_edges()


def _join(frame: pl.DataFrame, edges: pl.DataFrame) -> pl.DataFrame:
    keys = ["enterprise_id", "edge_id"]
    extra = [c for c in edges.columns if c not in frame.columns]
    return frame.join(edges.select(keys + extra), on=keys, how="inner")


def _directions(frame: Frame) -> dict[str, Counter[str | None]]:
    assert frame.meta is not None
    counts: dict[str, Counter[str | None]] = {}
    for column in frame.meta.columns:
        if column.role == "measure" and column.metric is not None:
            counts.setdefault(column.metric, Counter())[column.facets.direction] += 1
    return counts


@pytest.mark.parametrize("name", EDGE_FRAME_NAMES)
async def test_frames_join_edges_on_enterprise_and_edge(
    mock_vco_client: MockVcoClientFactory, name: str
) -> None:
    frame = (await _frame(mock_vco_client, name)).to_polars()
    edges = (await _edges(mock_vco_client)).to_polars()
    keys = ["enterprise_id", "edge_id"]
    assert edges.height > 0
    assert frame.select(keys).schema == edges.select(keys).schema
    extra = [c for c in edges.columns if c not in frame.columns]
    joined = _join(frame, edges)
    assert joined.height == frame.height
    assert joined.columns == [*frame.columns, *extra]


async def test_contracts_are_not_vacuous(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    frames = {name: await _frame(mock_vco_client, name) for name in FRAME_NAMES}
    edges = (await _edges(mock_vco_client)).to_polars()
    assert any(
        isinstance(dtype, pl.Datetime)
        for frame in frames.values()
        for dtype in frame.to_polars().schema.values()
    )
    assert any("bytes" in _directions(frame) for frame in frames.values())
    assert any(
        _join(frames[name].to_polars(), edges).height > 0 for name in EDGE_FRAME_NAMES
    )


@pytest.mark.parametrize("name", FRAME_NAMES)
async def test_no_naive_datetimes(
    mock_vco_client: MockVcoClientFactory, name: str
) -> None:
    frame = await _frame(mock_vco_client, name)
    for column, dtype in frame.to_polars().schema.items():
        if isinstance(dtype, pl.Datetime):
            assert dtype == FRAME_TIME_TYPE, column


@pytest.mark.parametrize("name", FRAME_NAMES)
async def test_directed_metrics_pair(
    mock_vco_client: MockVcoClientFactory, name: str
) -> None:
    frame = await _frame(mock_vco_client, name)
    assert frame.meta is not None
    for metric, counts in _directions(frame).items():
        if metric in {"bytes", "packets"} or counts.keys() & {"rx", "tx"}:
            assert counts == Counter({"rx": 1, "tx": 1}), metric
            assert frame.meta.vantage is not None


@pytest.mark.parametrize("name", EDGE_FRAME_NAMES)
async def test_fixed_vantage_matches_params(
    mock_vco_client: MockVcoClientFactory, name: str
) -> None:
    frame = await _frame(mock_vco_client, name)
    assert frame.meta is not None
    assert frame.meta.vantage is not None
    assert frame.meta.vantage.entity == "edge"
    assert frame.meta.vantage.id == frame.meta.source.params["edge_id"]


@pytest.mark.parametrize("name", FRAME_NAMES)
async def test_every_column_has_a_unique_display_name(
    mock_vco_client: MockVcoClientFactory, name: str
) -> None:
    _ = display_names(await _frame(mock_vco_client, name))


@pytest.mark.parametrize(
    ("method", "name"),
    [
        ("get_edge_flow_metrics", "e1_m_app"),
        ("get_edge_flow_series", "e1_s_app_1d"),
        ("get_enterprise_flow_metrics", "ent_application"),
        ("get_edge_qoe_series", "e1_qoe"),
        ("collect_events", "events"),
    ],
)
async def test_display_names_match_the_golden_file(
    mock_vco_client: MockVcoClientFactory, method: str, name: str
) -> None:
    check_golden(method, await _frame(mock_vco_client, name))
