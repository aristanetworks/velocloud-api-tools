from datetime import UTC, datetime
from pathlib import Path
from typing import Any, cast

import polars as pl
import pytest
from pyvelo.client.enums.metrics import BasicMetricViewBy, DestMetric
from pyvelo.client.schemas.metrics import EnterpriseFlowMetricsItem
from pyvelo.core import ApiInterval
from pyvelo.frames._flow import FlowContext, enterprise_flow_frame
from pyvelo.frames._names import Names
from pyvelo.frames._time import INTERVAL_ALIGNED, align_interval
from pyvelo.frames.frame import Frame
from pyvelo.frames.meta import VANTAGE_UNKNOWN, FrameMeta, Source, Vantage
from pyvelo.frames.reader import FrameReader
from pyvelo.testing import MockVcoClientFactory

from ._replay import Replay, recording, recording_document, recording_names

FOLDER = "flows_events"
METHOD = "metrics/getEnterpriseFlowMetrics"
APPS = "configuration/getApplications"
SEGMENTS = "enterprise/getEnterpriseNetworkSegments"
EDGES = "enterprise/getEnterpriseEdges"
VIEWS = {v.value for v in BasicMetricViewBy}
ENTERPRISE_RECORDINGS = [
    name
    for name in recording_names(FOLDER)
    if name.startswith("ent_")
    and recording_document(name, FOLDER)["params"]["viewBy"] in VIEWS
]
UNKNOWN_EDGE = "e00000ff-00ff-4000-8000-0000000000ff"


def _doc(name: str) -> dict[str, Any]:
    return recording_document(name, FOLDER)


def _items(name: str) -> list[dict[str, Any]]:
    return cast("list[dict[str, Any]]", cast("object", recording(name, FOLDER)))


def _edges() -> list[dict[str, Any]]:
    return cast("list[dict[str, Any]]", recording("edges", FOLDER)["data"])


def _interval(name: str) -> ApiInterval:
    raw = _doc(name)["params"]["interval"]
    return ApiInterval(
        start=datetime.fromtimestamp(raw["start"] / 1000, tz=UTC),
        end=datetime.fromtimestamp(raw["end"] / 1000, tz=UTC),
    )


def _view(name: str) -> BasicMetricViewBy:
    return BasicMetricViewBy(_doc(name)["params"]["viewBy"])


async def _frame(
    mock_vco_client: MockVcoClientFactory,
    name: str,
    *,
    enterprise_id: int | None = 1,
    interval: ApiInterval | None = None,
    **kwargs: Any,
) -> tuple[Frame, Replay]:
    replay = Replay(
        {METHOD: name, APPS: "applications", SEGMENTS: "segments", EDGES: "edges"},
        folder=FOLDER,
    )
    reader = FrameReader(
        await mock_vco_client(replay.handler), enterprise_id=enterprise_id
    )
    frame = await reader.get_enterprise_flow_metrics(
        interval or _interval(name), _view(name), **kwargs
    )
    return frame, replay


def _meta(frame: Frame) -> FrameMeta:
    assert frame.meta is not None
    return frame.meta


async def test_by_edge_resolves_logical_ids(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    frame, _ = await _frame(mock_vco_client, "ent_edgeLogicalId")
    df = frame.to_polars()
    edges = {e["logicalId"]: e for e in _edges()}
    logical = [item["edgeLogicalId"] for item in _items("ent_edgeLogicalId")]
    assert df["edge_logical_id"].to_list() == logical
    assert df["edge_id"].to_list() == [edges[x]["id"] for x in logical]
    assert df["edge_name"].to_list() == [edges[x]["name"] for x in logical]
    assert "name" not in frame.columns
    meta = _meta(frame)
    assert meta.vantage == Vantage(entity="edge", column="edge_id")
    assert meta.grain == ["enterprise_id", "edge_id", "edge_logical_id"]
    assert meta.entity == "edge"
    assert meta.kind == "totals"
    assert meta.warnings == ["interval as requested"]
    assert df["enterprise_id"].to_list() == [1] * len(df)


async def test_unresolved_edge_keeps_row(mock_vco_client: MockVcoClientFactory) -> None:
    replay = Replay({EDGES: "edges"}, folder=FOLDER)
    reader = FrameReader(await mock_vco_client(replay.handler), enterprise_id=1)
    names = await reader._names("edges_links")  # pyright: ignore[reportPrivateUsage]
    item = EnterpriseFlowMetricsItem.model_validate(
        {"name": UNKNOWN_EDGE, "edgeLogicalId": UNKNOWN_EDGE, "bytesRx": 5}
    )
    interval = align_interval(_interval("ent_edgeLogicalId"))
    ctx = FlowContext(
        enterprise_id=1,
        edge_id=None,
        interval=interval,
        source=Source(method="get_enterprise_flow_metrics", params={}),
        vantage=Vantage(entity="edge", column="edge_id"),
    )
    frame = enterprise_flow_frame(
        [item],
        BasicMetricViewBy.EDGE_LOGICAL_ID,
        None,
        ctx=ctx,
        names=names,
    )
    df = frame.to_polars()
    assert df["edge_logical_id"].to_list() == [UNKNOWN_EDGE]
    assert df["edge_id"].to_list() == [None]
    assert df["bytes_rx"].to_list() == [5]
    missing = [w for w in _meta(frame).warnings if UNKNOWN_EDGE in w]
    assert len(missing) == 1


async def test_by_application_has_no_edge(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    frame, _ = await _frame(mock_vco_client, "ent_application")
    df = frame.to_polars()
    assert "edge_id" not in frame.columns
    assert df["app_id"].to_list() == [4094, 4095]
    assert df["app_name"].to_list() == ["SD-WAN Control", "SD-WAN Management"]
    meta = _meta(frame)
    assert meta.vantage == Vantage(entity="enterprise", id=1)
    assert meta.grain == ["enterprise_id", "app_id"]
    assert meta.entity == "app"


async def test_no_enterprise_id_no_vantage(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    frame, replay = await _frame(mock_vco_client, "ent_destIp", enterprise_id=None)
    meta = _meta(frame)
    assert meta.vantage is None
    assert VANTAGE_UNKNOWN in meta.warnings
    assert VANTAGE_UNKNOWN == "vantage unknown: no enterprise_id"
    assert "enterpriseId" not in replay.requests[0]["params"]


async def test_by_link(mock_vco_client: MockVcoClientFactory) -> None:
    frame, _ = await _frame(mock_vco_client, "ent_linkId")
    df = frame.to_polars()
    links = {link["id"]: (edge, link) for edge in _edges() for link in edge["links"]}
    ids = [item["linkId"] for item in _items("ent_linkId")]
    assert df["link_id"].to_list() == ids
    assert df["edge_id"].to_list() == [links[i][0]["id"] for i in ids]
    assert df["edge_name"].to_list() == [links[i][0]["name"] for i in ids]
    assert df["link_internal_id"].to_list() == [links[i][1]["internalId"] for i in ids]
    meta = _meta(frame)
    assert meta.grain == ["enterprise_id", "edge_id", "link_id"]
    assert meta.entity == "link"
    assert meta.vantage == Vantage(entity="edge", column="edge_id")
    assert frame.columns[:3] == ["enterprise_id", "edge_id", "edge_name"]


@pytest.mark.parametrize(
    ("name", "column", "key"),
    [
        ("ent_sourceIp", "source_ip", "sourceIp"),
        ("ent_sourceMac", "source_mac", "sourceMac"),
        ("ent_destIp", "dest_ip", "destIp"),
        ("ent_destFQDN", "dest_fqdn", "destFQDN"),
        ("ent_destDomain", "dest_domain", "destDomain"),
        ("ent_destPort", "dest_port", "destPort"),
        ("ent_category", "app_category_id", "category"),
    ],
)
async def test_view_key_column(
    mock_vco_client: MockVcoClientFactory, name: str, column: str, key: str
) -> None:
    frame, _ = await _frame(mock_vco_client, name)
    df = frame.to_polars()
    assert df[column].to_list() == [item[key] for item in _items(name)]
    assert column in _meta(frame).grain


async def test_device_views_share_shape(mock_vco_client: MockVcoClientFactory) -> None:
    by_ip, _ = await _frame(mock_vco_client, "ent_sourceIp")
    by_mac, _ = await _frame(mock_vco_client, "ent_sourceMac")
    assert by_ip.to_arrow().schema.equals(
        by_mac.to_arrow().schema, check_metadata=False
    )
    assert by_ip.to_polars()["source_mac"].null_count() == len(by_ip)
    assert by_mac.to_polars()["source_ip"].null_count() == len(by_mac)
    assert _meta(by_mac).entity == "source_ip"
    assert _meta(by_mac).grain == ["enterprise_id", "source_ip", "source_mac"]


async def test_dest_port_is_an_int_dimension(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    frame, _ = await _frame(mock_vco_client, "ent_destPort")
    assert frame.to_polars().schema["dest_port"] == pl.Int64
    assert _meta(frame).column("dest_port").role == "dimension"


async def test_category_names(mock_vco_client: MockVcoClientFactory) -> None:
    frame, _ = await _frame(mock_vco_client, "ent_category")
    assert frame.to_polars()["app_category"].null_count() == 0


async def test_segment_empty_has_full_schema(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    empty, _ = await _frame(mock_vco_client, "ent_segmentId")
    assert len(empty) == 0
    item = EnterpriseFlowMetricsItem.model_validate(
        {"name": 0, "segmentId": 0, "bytesRx": 1}
    )
    ctx = FlowContext(
        enterprise_id=1,
        edge_id=None,
        interval=align_interval(_interval("ent_segmentId")),
        source=Source(method="get_enterprise_flow_metrics", params={}),
        vantage=Vantage(entity="enterprise", id=1),
    )
    full = enterprise_flow_frame(
        [item],
        BasicMetricViewBy.SEGMENT_ID,
        None,
        ctx=ctx,
        names=Names(ids=None, apps=None, segments=None),
    )
    assert full.to_polars()["segment_id"].to_list() == [0]
    assert empty.to_arrow().schema.equals(full.to_arrow().schema, check_metadata=False)
    assert _meta(empty).grain == ["enterprise_id", "segment_id"]


async def test_metrics_narrow_measures(mock_vco_client: MockVcoClientFactory) -> None:
    frame, replay = await _frame(
        mock_vco_client, "ent_application", metrics=[DestMetric.BYTES_RX]
    )
    assert frame.columns == [
        "enterprise_id",
        "app_id",
        "app_name",
        "app_category",
        "bytes_rx",
    ]
    params = replay.requests[0]["params"]
    assert params["metrics"] == ["bytesRx", "totalBytes"]
    assert params["sort"] == "totalBytes"


async def test_interval_aligned_and_sent(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    odd = ApiInterval(
        start=datetime(2026, 12, 9, 6, 7, tzinfo=UTC),
        end=datetime(2026, 12, 10, 5, 58, tzinfo=UTC),
    )
    frame, replay = await _frame(mock_vco_client, "ent_destIp", interval=odd)
    sent = replay.requests[0]["params"]["interval"]
    assert sent == {"start": "2026-12-09T06:05:00Z", "end": "2026-12-10T06:00:00Z"}
    meta = _meta(frame)
    assert meta.interval_start == datetime(2026, 12, 9, 6, 5, tzinfo=UTC)
    assert meta.warnings == ["interval as requested", INTERVAL_ALIGNED]
    assert meta.source.params["view_by"] == "destIp"


async def test_synthetic_other_goes_to_meta() -> None:
    items = [
        EnterpriseFlowMetricsItem.model_validate(
            {"name": "192.0.2.1", "destIp": "192.0.2.1", "bytesRx": 3}
        ),
        EnterpriseFlowMetricsItem.model_validate(
            {"name": "other", "count": 4, "metrics": {"bytesRx": 9}}
        ),
    ]
    ctx = FlowContext(
        enterprise_id=1,
        edge_id=None,
        interval=align_interval(_interval("ent_destIp")),
        source=Source(method="get_enterprise_flow_metrics", params={}),
        vantage=Vantage(entity="enterprise", id=1),
    )
    frame = enterprise_flow_frame(
        items,
        BasicMetricViewBy.DEST_IP,
        None,
        ctx=ctx,
        names=Names(ids=None, apps=None, segments=None),
    )
    assert frame.to_polars()["dest_ip"].to_list() == ["192.0.2.1"]
    assert _meta(frame).others == {"count": 4, "bytes_rx": 9}


@pytest.mark.parametrize("name", ENTERPRISE_RECORDINGS)
async def test_every_enterprise_view_is_described(
    mock_vco_client: MockVcoClientFactory, name: str, tmp_path: Path
) -> None:
    frame, _ = await _frame(mock_vco_client, name)
    meta = _meta(frame)
    assert [c.name for c in meta.columns] == frame.columns
    assert frame.columns[0] == "enterprise_id"
    assert not frame.to_polars().select(meta.grain).is_duplicated().any()
    by_edge = _view(name) in {
        BasicMetricViewBy.EDGE_LOGICAL_ID,
        BasicMetricViewBy.LINK_ID,
    }
    assert ("edge_id" in frame.columns) == by_edge
    expected = (
        Vantage(entity="edge", column="edge_id")
        if by_edge
        else Vantage(entity="enterprise", id=1)
    )
    assert meta.vantage == expected
    path = tmp_path / "frame.parquet"
    frame.write_parquet(path)
    back = Frame.read_parquet(path)
    assert back.to_polars().equals(frame.to_polars())
    assert back.meta == frame.meta
