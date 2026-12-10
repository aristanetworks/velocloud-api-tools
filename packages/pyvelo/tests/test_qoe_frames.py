from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx2
import polars as pl
import pytest
from pyvelo.analytics._insights_ids import link_missing
from pyvelo.analytics._time import IRREGULAR
from pyvelo.analytics.analytics import Analytics
from pyvelo.analytics.frame import MetricFrame
from pyvelo.analytics.meta import FrameMeta, Vantage
from pyvelo.core import ApiInterval

from ._replay import Replay, recording, recording_document
from ._type_support import MockVcoClientFactory

FOLDER = "flows_events"
QOE = "linkQualityEvent/getLinkQualityEvents"
EDGES = "enterprise/getEnterpriseEdges"
QOE_RECORDINGS = [
    "e1_qoe",
    "e1_qoe_mps60",
    "e1_qoe_ms10",
    "e1_qoe_indiv",
    "e1_qoe_odd",
    "e2_qoe",
]
TRAFFIC_TYPES = {"VOICE", "VIDEO", "TRANSACTIONAL"}
STATES = {"OFFLINE", "UNKNOWN", "RED", "YELLOW", "GREEN"}
GRAIN = [
    "enterprise_id",
    "edge_id",
    "link_id",
    "link_internal_id",
    "traffic_type",
    "ts",
]
UNKNOWN_LINK = "0000000f-000f-4000-8000-00000000000f"


def _doc(name: str) -> dict[str, Any]:
    return recording_document(name, FOLDER)


def _params(name: str) -> dict[str, Any]:
    return _doc(name)["params"]


def _interval(name: str) -> ApiInterval:
    raw = _params(name)["interval"]
    return ApiInterval(
        start=datetime.fromtimestamp(raw["start"] / 1000, tz=UTC),
        end=datetime.fromtimestamp(raw["end"] / 1000, tz=UTC),
    )


def _kwargs(name: str) -> dict[str, Any]:
    params = _params(name)
    keys = {
        "maxSamples": "max_samples",
        "minutesPerSample": "minutes_per_sample",
        "individualScores": "individual_scores",
    }
    return {arg: params[key] for key, arg in keys.items() if key in params}


async def _frame(
    mock_vco_client: MockVcoClientFactory, name: str, *, rename: str | None = None
) -> MetricFrame:
    replay = Replay({QOE: name, EDGES: "edges"}, folder=FOLDER)

    def handler(request: httpx2.Request) -> httpx2.Response:
        response = replay.handler(request)
        if rename is None or replay.requests[-1]["method"] != QOE:
            return response
        body = response.json()
        body["result"][UNKNOWN_LINK] = body["result"].pop(rename)
        return httpx2.Response(200, json=body)

    analytics = Analytics(await mock_vco_client(handler), enterprise_id=1)
    return await analytics.get_edge_qoe_series(
        _params(name)["edgeId"], _interval(name), **_kwargs(name)
    )


def _meta(frame: MetricFrame) -> FrameMeta:
    assert frame.meta is not None
    return frame.meta


def _links(name: str) -> list[str]:
    return [k for k in recording(name, FOLDER) if k != "overallLinkQuality"]


async def test_qoe_rows_per_link_type_and_sample(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    frame = await _frame(mock_vco_client, "e2_qoe")
    df = frame.to_polars()
    samples = len(recording("e2_qoe", FOLDER)[_links("e2_qoe")[0]]["timeseries"])
    assert len(frame) == 2 * 3 * samples
    assert set(df["link_internal_id"]) == set(_links("e2_qoe"))
    assert df["link_id"].null_count() == 0
    assert df["link_name"].null_count() == 0
    assert set(df["edge_id"]) == {102}
    assert set(df["traffic_type"]) == TRAFFIC_TYPES
    assert set(df["quality_before"]) | set(df["quality_after"]) <= STATES
    assert "timestamp" not in frame.columns
    assert _meta(frame).warnings == []


async def test_qoe_quality_columns_are_stages_of_one_metric(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    meta = _meta(await _frame(mock_vco_client, "e1_qoe"))
    before, after = meta.column("quality_before"), meta.column("quality_after")
    assert before.metric == after.metric == "quality"
    assert (before.facets.stage, after.facets.stage) == ("before", "after")


async def test_qoe_bucket_and_interval(mock_vco_client: MockVcoClientFactory) -> None:
    frame = await _frame(mock_vco_client, "e1_qoe_mps60")
    meta = _meta(frame)
    link = recording("e1_qoe_mps60", FOLDER)[_links("e1_qoe_mps60")[0]]
    stamps = [s["timestamp"] for s in link["timeseries"]]
    assert meta.bucket_s == 3600
    assert meta.interval_start == datetime.fromtimestamp(stamps[0] / 1000, tz=UTC)
    assert meta.interval_end == datetime.fromtimestamp(
        stamps[-1] / 1000, tz=UTC
    ) + timedelta(hours=1)
    assert frame.to_polars()["ts"].dtype == pl.Datetime("us", "UTC")


async def test_qoe_odd_interval_bucket(mock_vco_client: MockVcoClientFactory) -> None:
    meta = _meta(await _frame(mock_vco_client, "e1_qoe_odd"))
    assert meta.bucket_s == 1719
    assert IRREGULAR not in meta.warnings


async def test_qoe_individual_scores_fill_sample_score(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    indiv = (await _frame(mock_vco_client, "e1_qoe_indiv")).to_polars()
    plain = (await _frame(mock_vco_client, "e1_qoe")).to_polars()
    assert indiv["sample_score"].null_count() == 0
    assert plain["sample_score"].null_count() == plain.height
    first = recording("e1_qoe_indiv", FOLDER)[_links("e1_qoe_indiv")[0]]
    voice = indiv.filter(pl.col("traffic_type") == "VOICE").sort("ts")
    assert voice["sample_score"][0] == first["timeseries"][0]["score"]["0"]


async def test_score_is_constant_within_its_defined_at(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    frame = await _frame(mock_vco_client, "e2_qoe")
    defined_at = _meta(frame).column("score").defined_at
    assert defined_at == GRAIN[:-1]
    df = frame.to_polars()
    assert df["score"].null_count() == 0
    assert (df.group_by(defined_at).agg(pl.col("score").n_unique())["score"] == 1).all()
    link = _links("e2_qoe")[0]
    video = df.filter(
        (pl.col("link_internal_id") == link) & (pl.col("traffic_type") == "VIDEO")
    )
    assert video["score"][0] == recording("e2_qoe", FOLDER)[link]["score"]["1"]


async def test_qoe_unknown_link_keeps_rows(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    rename = _links("e2_qoe")[0]
    frame = await _frame(mock_vco_client, "e2_qoe", rename=rename)
    df = frame.to_polars()
    unknown = df.filter(pl.col("link_internal_id") == UNKNOWN_LINK)
    assert unknown.height == df.height // 2
    assert unknown["link_id"].null_count() == unknown.height
    assert set(unknown["edge_id"]) == {102}
    assert _meta(frame).warnings == [link_missing(UNKNOWN_LINK)]


async def test_qoe_no_links_is_empty_with_full_schema(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    replay = Replay({QOE: "e1_qoe", EDGES: "edges"}, folder=FOLDER)

    def handler(request: httpx2.Request) -> httpx2.Response:
        response = replay.handler(request)
        body = response.json()
        body["result"] = {"overallLinkQuality": body["result"]["overallLinkQuality"]}
        return httpx2.Response(200, json=body)

    analytics = Analytics(await mock_vco_client(handler), enterprise_id=1)
    frame = await analytics.get_edge_qoe_series(101, _interval("e1_qoe"))
    meta = _meta(frame)
    assert len(frame) == 0
    assert frame.columns == [c.name for c in meta.columns]
    assert "sample_score" in frame.columns
    assert meta.bucket_s is None
    assert meta.interval_start == _interval("e1_qoe").start
    assert meta.interval_end == _interval("e1_qoe").end
    assert [r["method"] for r in replay.requests] == [QOE]


@pytest.mark.parametrize("name", QOE_RECORDINGS)
async def test_qoe_frame_is_described(
    mock_vco_client: MockVcoClientFactory, name: str, tmp_path: Path
) -> None:
    frame = await _frame(mock_vco_client, name)
    meta = _meta(frame)
    assert [c.name for c in meta.columns] == frame.columns
    assert meta.kind == "series"
    assert meta.grain == GRAIN
    assert len(frame) > 0
    assert not frame.to_polars().select(meta.grain).is_duplicated().any()
    assert meta.vantage == Vantage(entity="edge", id=_params(name)["edgeId"])
    assert meta.source.method == "get_edge_qoe_series"
    assert meta.source.params["edge_id"] == _params(name)["edgeId"]
    path = tmp_path / "frame.parquet"
    frame.write_parquet(path)
    back = MetricFrame.read_parquet(path)
    assert back.to_polars().equals(frame.to_polars())
    assert back.meta == frame.meta
