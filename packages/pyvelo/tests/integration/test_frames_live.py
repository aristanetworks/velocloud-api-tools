r"""Live integration tests for the FrameReader class.

Exercises every FrameReader method against a real VCO, covering multiple
parameter combinations per method. Session-scoped fixtures handle
connection setup and infrastructure discovery so individual tests are
concurrency-safe and independent.

Requires env vars:  VCO_HOST, VCO_TOKEN, VCO_ENTERPRISE_ID

Run:
    uv run --env-file .env pytest -m "integration and not live_write" \
        packages/pyvelo/tests/integration/test_frames_live.py
"""

from __future__ import annotations

import uuid
from typing import TYPE_CHECKING

import polars as pl
import pytest
from pyvelo.client.enums.event import EventSeverity, EventType
from pyvelo.client.enums.metrics import (
    AggregateEdgeLinkMetric,
    BasicMetricViewBy,
    DestMetric,
    GatewayStatusMetric,
    LinkMetric,
    NetworkInterfaceMetric,
    NniMetric,
    PathSeriesViewBy,
    SdwanPeerPathMetric,
    StatusMetric,
)
from pyvelo.client.schemas.enterprise import GetNsdConfiguration
from pyvelo.client.schemas.metrics import (
    LinkPair,
)
from pyvelo.core.filters import F, S
from pyvelo.frames._helpers import metric_columns
from pyvelo.frames.enums import (
    EnterpriseFirewallType,
    FirewallType,
    FlowGroupBy,
    FlowMetric,
)
from pyvelo.frames.frame import Frame

from .conftest import assert_frame_valid, skip_on_vco_limitation

if TYPE_CHECKING:
    from pyvelo.client import VcoClient
    from pyvelo.core import ApiInterval
    from pyvelo.frames import FrameReader

    from ._discovery import VcoTestContext

pytestmark = [pytest.mark.integration, pytest.mark.asyncio(loop_scope="session")]


# ---------------------------------------------------------------------------
# Flow metrics — edge level
# ---------------------------------------------------------------------------


class TestEdgeFlowMetrics:
    @pytest.mark.parametrize(
        "group_by", list(FlowGroupBy), ids=[group.name for group in FlowGroupBy]
    )
    async def test_group_by(
        self,
        reader: FrameReader,
        ctx: VcoTestContext,
        interval: ApiInterval,
        group_by: FlowGroupBy,
    ) -> None:
        with skip_on_vco_limitation():
            frame = await reader.get_edge_flow_metrics(
                edge_id=ctx.first_edge.id, interval=interval, group_by=group_by
            )
        assert_frame_valid(frame)

    @pytest.mark.parametrize("limit", [1, 2, 3, 5, 10])
    async def test_small_limits(
        self,
        reader: FrameReader,
        ctx: VcoTestContext,
        interval: ApiInterval,
        limit: int,
    ) -> None:
        frame = await reader.get_edge_flow_metrics(
            edge_id=ctx.first_edge.id,
            interval=interval,
            group_by=FlowGroupBy.APP,
            limit=limit,
            sort=[S.total_bytes.desc()],
        )
        assert_frame_valid(frame)
        assert len(frame) <= limit

    async def test_with_metric_subset(
        self, reader: FrameReader, ctx: VcoTestContext, interval: ApiInterval
    ) -> None:
        frame = await reader.get_edge_flow_metrics(
            edge_id=ctx.first_edge.id,
            interval=interval,
            group_by=FlowGroupBy.APP,
            limit=5,
            sort=[S.total_bytes.desc()],
            metrics=[FlowMetric.BYTES_RX, FlowMetric.BYTES_TX],
        )
        assert_frame_valid(frame)

    async def test_with_destination_selector(
        self, reader: FrameReader, ctx: VcoTestContext, interval: ApiInterval
    ) -> None:
        frame = await reader.get_edge_flow_metrics(
            edge_id=ctx.first_edge.id,
            interval=interval,
            group_by=FlowGroupBy.DEST_FQDN,
            filters=F.dest_fqdn == "google.com",
        )
        assert_frame_valid(frame)

    async def test_with_structured_filter(
        self, reader: FrameReader, ctx: VcoTestContext, interval: ApiInterval
    ) -> None:
        frame = await reader.get_edge_flow_metrics(
            edge_id=ctx.first_edge.id,
            interval=interval,
            group_by=FlowGroupBy.APP,
            filters=F.dest_port == 443,
        )
        assert_frame_valid(frame)


# ---------------------------------------------------------------------------
# Flow metrics — edge level, group columns
# ---------------------------------------------------------------------------


class TestEdgeFlowMetricsGroupColumns:
    @pytest.mark.parametrize(
        "group_by", list(FlowGroupBy), ids=[group.name for group in FlowGroupBy]
    )
    @pytest.mark.parametrize("limit", [1, 3, 5])
    async def test_group_columns_dtype(
        self,
        reader: FrameReader,
        ctx: VcoTestContext,
        interval: ApiInterval,
        group_by: FlowGroupBy,
        limit: int,
    ) -> None:
        ranked = group_by is not FlowGroupBy.APP_LINK
        with skip_on_vco_limitation():
            frame = await reader.get_edge_flow_metrics(
                edge_id=ctx.first_edge.id,
                interval=interval,
                group_by=group_by,
                limit=limit if ranked else None,
                sort=[S.total_bytes.desc()] if ranked else None,
            )
        assert_frame_valid(frame)
        assert "name" not in frame.columns
        assert frame.meta is not None
        schema = frame.to_polars().schema
        for column in frame.meta.grain:
            assert schema[column] in (pl.Utf8, pl.Int64), column


# ---------------------------------------------------------------------------
# Flow series — edge level
# ---------------------------------------------------------------------------


class TestEdgeFlowSeries:
    @pytest.mark.parametrize(
        "group_by",
        [FlowGroupBy.APP, FlowGroupBy.DEST_FQDN],
        ids=[FlowGroupBy.APP.name, FlowGroupBy.DEST_FQDN.name],
    )
    async def test_group_by(
        self,
        reader: FrameReader,
        ctx: VcoTestContext,
        interval: ApiInterval,
        group_by: FlowGroupBy,
    ) -> None:
        frame = await reader.get_edge_flow_series(
            edge_id=ctx.first_edge.id, interval=interval, group_by=group_by
        )
        assert_frame_valid(frame)

    async def test_with_max_samples(
        self, reader: FrameReader, ctx: VcoTestContext, interval: ApiInterval
    ) -> None:
        frame = await reader.get_edge_flow_series(
            edge_id=ctx.first_edge.id,
            interval=interval,
            group_by=FlowGroupBy.APP,
            max_samples=10,
        )
        assert_frame_valid(frame)
        assert "timestamp" not in frame.columns
        assert "ts" in frame.columns


# ---------------------------------------------------------------------------
# Flow metrics — enterprise level
# ---------------------------------------------------------------------------


class TestEnterpriseFlowMetrics:
    @pytest.mark.parametrize(
        "view_by",
        list(BasicMetricViewBy),
        ids=[view.name for view in BasicMetricViewBy],
    )
    async def test_view_by(
        self, reader: FrameReader, interval: ApiInterval, view_by: BasicMetricViewBy
    ) -> None:
        with skip_on_vco_limitation():
            frame = await reader.get_enterprise_flow_metrics(
                interval=interval, view_by=view_by
            )
        assert_frame_valid(frame)

    @pytest.mark.parametrize("limit", [1, 2, 3, 5, 10])
    async def test_small_limits(
        self, reader: FrameReader, interval: ApiInterval, limit: int
    ) -> None:
        frame = await reader.get_enterprise_flow_metrics(
            interval=interval,
            view_by=BasicMetricViewBy.APPLICATION,
            limit=limit,
            sort=[S.total_bytes.desc()],
        )
        assert_frame_valid(frame)
        assert len(frame) <= limit

    async def test_with_metric_subset(
        self, reader: FrameReader, interval: ApiInterval
    ) -> None:
        frame = await reader.get_enterprise_flow_metrics(
            interval=interval,
            view_by=BasicMetricViewBy.APPLICATION,
            limit=5,
            sort=[S.total_bytes.desc()],
            metrics=[DestMetric.BYTES_RX, DestMetric.BYTES_TX],
        )
        assert_frame_valid(frame)

    async def test_with_filter(
        self, reader: FrameReader, interval: ApiInterval
    ) -> None:
        frame = await reader.get_enterprise_flow_metrics(
            interval=interval,
            view_by=BasicMetricViewBy.DEST_FQDN,
            filters=F.dest_fqdn.contains("google"),
        )
        assert_frame_valid(frame)


# ---------------------------------------------------------------------------
# Link metrics & series
# ---------------------------------------------------------------------------


LINK_IDENTITY = [
    "enterprise_id",
    "edge_id",
    "edge_name",
    "edge_logical_id",
    "link_id",
    "link_name",
    "link_logical_id",
    "link_internal_id",
    "interface",
    "link_ip_address",
    "isp",
    "wan_link_type",
    "wan_link_mode",
]
AGGREGATE_IDENTITY = [
    "enterprise_id",
    "enterprise_name",
    "edge_id",
    "edge_name",
    "edge_logical_id",
    "link_id",
    "link_name",
    "link_logical_id",
    "link_internal_id",
    "interface",
    "link_ip_address",
    "isp",
    "edge_state",
    "link_state",
]
INTERFACE_IDENTITY = [
    "enterprise_id",
    "edge_id",
    "edge_name",
    "edge_logical_id",
    "interface_name",
]


def assert_grain_unique(frame: Frame) -> None:
    assert frame.meta is not None
    duplicated = frame.to_polars().select(frame.meta.grain).is_duplicated()
    assert not duplicated.any(), (
        f"{int(duplicated.sum())} rows repeat a grain key {frame.meta.grain}"
    )


def assert_declared(frame: Frame, kind: str, identity: list[str], measure: str) -> None:
    assert_frame_valid(frame, check_other=False)
    assert frame.meta is not None
    assert frame.meta.kind == kind
    assert frame.columns[: len(identity)] == identity
    assert measure in frame.columns
    if kind == "series":
        assert frame.meta.grain[-1] == "ts"


class TestEdgeLinkMetrics:
    async def test_defaults(
        self, reader: FrameReader, ctx: VcoTestContext, interval: ApiInterval
    ) -> None:
        frame = await reader.get_edge_link_metrics(
            edge_id=ctx.first_edge.id, interval=interval
        )
        assert_declared(frame, "totals", LINK_IDENTITY, "bytes_rx")

    async def test_with_throughput_metrics(
        self, reader: FrameReader, ctx: VcoTestContext, interval: ApiInterval
    ) -> None:
        frame = await reader.get_edge_link_metrics(
            edge_id=ctx.first_edge.id,
            interval=interval,
            metrics=[LinkMetric.BYTES_RX, LinkMetric.BYTES_TX, LinkMetric.TOTAL_BYTES],
        )
        assert_declared(frame, "totals", LINK_IDENTITY, "bytes_rx")

    async def test_with_qoe_metrics(
        self, reader: FrameReader, ctx: VcoTestContext, interval: ApiInterval
    ) -> None:
        frame = await reader.get_edge_link_metrics(
            edge_id=ctx.first_edge.id,
            interval=interval,
            metrics=[
                LinkMetric.BEST_LATENCY_MS_RX,
                LinkMetric.BEST_JITTER_MS_RX,
                LinkMetric.BEST_LOSS_PCT_RX,
                LinkMetric.SCORE_RX,
                LinkMetric.SCORE_TX,
            ],
        )
        assert_declared(frame, "totals", LINK_IDENTITY, "score_rx")


class TestEdgeLinkSeries:
    async def test_defaults(
        self, reader: FrameReader, ctx: VcoTestContext, interval: ApiInterval
    ) -> None:
        frame = await reader.get_edge_link_series(
            edge_id=ctx.first_edge.id, interval=interval
        )
        assert_declared(frame, "series", LINK_IDENTITY, "bytes_rx")

    async def test_with_metric_subset(
        self, reader: FrameReader, ctx: VcoTestContext, interval: ApiInterval
    ) -> None:
        frame = await reader.get_edge_link_series(
            edge_id=ctx.first_edge.id,
            interval=interval,
            metrics=[LinkMetric.BYTES_RX, LinkMetric.BYTES_TX],
        )
        assert_declared(frame, "series", LINK_IDENTITY, "bytes_rx")


class TestAggregateLinkMetrics:
    async def test_defaults(self, reader: FrameReader, interval: ApiInterval) -> None:
        frame = await reader.get_aggregate_link_metrics(interval=interval)
        assert_declared(frame, "totals", AGGREGATE_IDENTITY, "total_bytes")

    async def test_with_metric_subset(
        self, reader: FrameReader, interval: ApiInterval
    ) -> None:
        frame = await reader.get_aggregate_link_metrics(
            interval=interval,
            metrics=[
                AggregateEdgeLinkMetric.TOTAL_BYTES,
                AggregateEdgeLinkMetric.SCORE_RX,
            ],
        )
        assert_declared(frame, "totals", AGGREGATE_IDENTITY, "total_bytes")


# ---------------------------------------------------------------------------
# Interface metrics & series
# ---------------------------------------------------------------------------


class TestEdgeInterfaceMetrics:
    async def test_defaults(
        self, reader: FrameReader, ctx: VcoTestContext, interval: ApiInterval
    ) -> None:
        frame = await reader.get_edge_interface_metrics(
            edge_id=ctx.first_edge.id, interval=interval
        )
        assert_declared(frame, "totals", INTERFACE_IDENTITY, "bytes_rx")

    async def test_with_metric_subset(
        self, reader: FrameReader, ctx: VcoTestContext, interval: ApiInterval
    ) -> None:
        frame = await reader.get_edge_interface_metrics(
            edge_id=ctx.first_edge.id,
            interval=interval,
            metrics=[
                NetworkInterfaceMetric.BYTES_RX,
                NetworkInterfaceMetric.BYTES_TX,
                NetworkInterfaceMetric.DROPPED_RX,
                NetworkInterfaceMetric.ERRORS_RX,
            ],
        )
        assert_declared(frame, "totals", INTERFACE_IDENTITY, "bytes_rx")


class TestEdgeInterfaceSeries:
    async def test_defaults(
        self, reader: FrameReader, ctx: VcoTestContext, interval: ApiInterval
    ) -> None:
        frame = await reader.get_edge_interface_series(
            edge_id=ctx.first_edge.id, interval=interval
        )
        assert_declared(frame, "series", INTERFACE_IDENTITY, "bytes_rx")

    async def test_with_max_samples(
        self, reader: FrameReader, ctx: VcoTestContext, interval: ApiInterval
    ) -> None:
        frame = await reader.get_edge_interface_series(
            edge_id=ctx.first_edge.id, interval=interval, max_samples=10
        )
        assert_declared(frame, "series", INTERFACE_IDENTITY, "bytes_rx")


# ---------------------------------------------------------------------------
# Path metrics & series (require peer discovery)
# ---------------------------------------------------------------------------


PEER_IDENTITY = [
    "enterprise_id",
    "edge_id",
    "edge_name",
    "edge_logical_id",
    "peer_logical_id",
    "peer_name",
]
PATH_IDENTITY = [
    *PEER_IDENTITY,
    "src_link_logical_id",
    "src_link_name",
    "src_interface_name",
    "dst_link_logical_id",
    "dst_link_name",
    "dst_interface_name",
]
PATH_ATTRIBUTES = ["path_type", "ip_preference", "status"]
PATH_MEASURES = metric_columns(SdwanPeerPathMetric)


class TestEdgePathMetrics:
    async def test_defaults(
        self, reader: FrameReader, ctx: VcoTestContext, interval: ApiInterval
    ) -> None:
        if ctx.sdwan_gateway_peer is None:
            pytest.skip("No SD-WAN gateway peer discovered")
        frame = await reader.get_edge_path_metrics(
            edge_id=ctx.sdwan_gateway_peer.edge_id,
            interval=interval,
            peer_logical_id=uuid.UUID(ctx.sdwan_gateway_peer.peer_logical_id),
        )
        assert frame.meta is not None
        assert frame.columns == [*PATH_IDENTITY, *PATH_ATTRIBUTES, *PATH_MEASURES]
        assert_grain_unique(frame)

    async def test_with_metric_subset(
        self, reader: FrameReader, ctx: VcoTestContext, interval: ApiInterval
    ) -> None:
        if ctx.sdwan_gateway_peer is None:
            pytest.skip("No SD-WAN gateway peer discovered")
        frame = await reader.get_edge_path_metrics(
            edge_id=ctx.sdwan_gateway_peer.edge_id,
            interval=interval,
            peer_logical_id=uuid.UUID(ctx.sdwan_gateway_peer.peer_logical_id),
            metrics=[
                SdwanPeerPathMetric.LATENCY_RX,
                SdwanPeerPathMetric.JITTER_RX,
                SdwanPeerPathMetric.PACKET_LOSS_RX,
            ],
        )
        assert frame.columns == [
            *PATH_IDENTITY,
            *PATH_ATTRIBUTES,
            "latency_rx",
            "jitter_rx",
            "packet_loss_rx",
        ]
        assert_grain_unique(frame)


class TestEdgePathSeries:
    async def test_defaults(
        self, reader: FrameReader, ctx: VcoTestContext, interval: ApiInterval
    ) -> None:
        peer = ctx.sdwan_gateway_peer
        if peer is None or not peer.src_link_internal_id:
            pytest.skip("No SD-WAN gateway peer path links discovered")
        frame = await reader.get_edge_path_series(
            edge_id=peer.edge_id,
            interval=interval,
            peer_logical_id=uuid.UUID(peer.peer_logical_id),
            paths=[
                LinkPair(
                    src_link_logical_id=uuid.UUID(peer.src_link_internal_id),
                    dest_link_logical_id=(
                        uuid.UUID(peer.dest_link_internal_id)
                        if peer.dest_link_internal_id
                        else None
                    ),
                )
            ],
        )
        assert frame.meta is not None
        assert frame.columns == [*PATH_IDENTITY, "ts", *PATH_MEASURES]
        assert_grain_unique(frame)

    async def test_view_by_peer(
        self, reader: FrameReader, ctx: VcoTestContext, interval: ApiInterval
    ) -> None:
        peer = ctx.sdwan_gateway_peer
        if peer is None or not peer.src_link_internal_id:
            pytest.skip("No SD-WAN gateway peer path links discovered")
        frame = await reader.get_edge_path_series(
            edge_id=peer.edge_id,
            interval=interval,
            peer_logical_id=uuid.UUID(peer.peer_logical_id),
            paths=[
                LinkPair(
                    src_link_logical_id=uuid.UUID(peer.src_link_internal_id),
                    dest_link_logical_id=(
                        uuid.UUID(peer.dest_link_internal_id)
                        if peer.dest_link_internal_id
                        else None
                    ),
                )
            ],
            view_by=PathSeriesViewBy.PEER,
            max_samples=10,
        )
        assert frame.meta is not None
        assert frame.meta.entity == "peer"
        assert frame.columns == [*PEER_IDENTITY, "ts", *PATH_MEASURES]
        assert_grain_unique(frame)


# ---------------------------------------------------------------------------
# Firewall metrics & series
# ---------------------------------------------------------------------------


_FW_VIEW_BY: dict[FirewallType, str] = {
    FirewallType.IDPS: "threatSourceIp",
    FirewallType.MALICIOUS_IP: "sourceIp",
    FirewallType.URL_CATEGORY: "sourceIp",
    FirewallType.URL_REPUTATION: "sourceIp",
}


class TestEdgeFirewallMetrics:
    @pytest.mark.parametrize(
        "fw_type", list(FirewallType), ids=[fw_type.name for fw_type in FirewallType]
    )
    async def test_types(
        self,
        reader: FrameReader,
        ctx: VcoTestContext,
        interval: ApiInterval,
        fw_type: FirewallType,
    ) -> None:
        frame = await reader.get_edge_firewall_metrics(
            edge_id=ctx.first_edge.id,
            interval=interval,
            type_=fw_type,
            view_by=_FW_VIEW_BY[fw_type],
        )
        assert_frame_valid(frame)

    async def test_with_limit(
        self, reader: FrameReader, ctx: VcoTestContext, interval: ApiInterval
    ) -> None:
        frame = await reader.get_edge_firewall_metrics(
            edge_id=ctx.first_edge.id,
            interval=interval,
            type_=FirewallType.IDPS,
            view_by="threatSourceIp",
            limit=5,
        )
        assert_frame_valid(frame)
        assert len(frame) <= 5


class TestEdgeFirewallSeries:
    async def test_defaults(
        self, reader: FrameReader, ctx: VcoTestContext, interval: ApiInterval
    ) -> None:
        frame = await reader.get_edge_firewall_series(
            edge_id=ctx.first_edge.id, interval=interval, max_samples=20
        )
        assert_frame_valid(frame, check_other=False)


class TestEnterpriseFirewallMetrics:
    @pytest.mark.parametrize(
        "ent_type",
        list(EnterpriseFirewallType),
        ids=[ent_type.name for ent_type in EnterpriseFirewallType],
    )
    async def test_types(
        self,
        reader: FrameReader,
        interval: ApiInterval,
        ent_type: EnterpriseFirewallType,
    ) -> None:
        frame = await reader.get_enterprise_firewall_metrics(
            interval=interval, type_=ent_type
        )
        assert_frame_valid(frame)


# ---------------------------------------------------------------------------
# Health metrics & series
# ---------------------------------------------------------------------------


def _assert_health(frame: Frame, kind: str, measures: list[str]) -> None:
    assert_frame_valid(frame, check_other=False)
    assert frame.meta is not None
    assert frame.meta.kind == kind
    assert set(measures) <= set(frame.columns)
    assert_grain_unique(frame)
    if kind == "totals":
        assert len(frame) == 1
        assert "samples" in frame.columns


class TestEdgeHealth:
    async def test_metrics_defaults(
        self, reader: FrameReader, ctx: VcoTestContext, interval: ApiInterval
    ) -> None:
        frame = await reader.get_edge_health_metrics(
            edge_id=ctx.first_edge.id, interval=interval
        )
        _assert_health(frame, "totals", ["edge_name", "cpu_pct_mean", "nat_count_max"])

    async def test_metrics_subset(
        self, reader: FrameReader, ctx: VcoTestContext, interval: ApiInterval
    ) -> None:
        frame = await reader.get_edge_health_metrics(
            edge_id=ctx.first_edge.id,
            interval=interval,
            metrics=[StatusMetric.CPU_PCT, StatusMetric.MEMORY_PCT],
        )
        _assert_health(frame, "totals", ["cpu_pct_min", "memory_pct_max"])
        assert "nat_count_max" not in frame.columns

    async def test_series_defaults(
        self, reader: FrameReader, ctx: VcoTestContext, interval: ApiInterval
    ) -> None:
        frame = await reader.get_edge_health_series(
            edge_id=ctx.first_edge.id, interval=interval
        )
        _assert_health(frame, "series", ["ts", "cpu_pct", "cpu_core_temp"])

    async def test_series_subset(
        self, reader: FrameReader, ctx: VcoTestContext, interval: ApiInterval
    ) -> None:
        frame = await reader.get_edge_health_series(
            edge_id=ctx.first_edge.id,
            interval=interval,
            metrics=[
                StatusMetric.CPU_PCT,
                StatusMetric.MEMORY_PCT,
                StatusMetric.FLOW_COUNT,
            ],
        )
        _assert_health(frame, "series", ["ts", "cpu_pct", "memory_pct", "flow_count"])
        assert "nat_count" not in frame.columns


class TestGatewayHealth:
    async def test_metrics_defaults(
        self, reader: FrameReader, ctx: VcoTestContext, interval: ApiInterval
    ) -> None:
        if not ctx.gateways:
            pytest.skip("No gateway discovered")
        frame = await reader.get_gateway_health_metrics(
            gateway_id=ctx.first_gateway.id, interval=interval
        )
        _assert_health(frame, "totals", ["gateway_id", "connected_edges_mean"])

    async def test_metrics_subset(
        self, reader: FrameReader, ctx: VcoTestContext, interval: ApiInterval
    ) -> None:
        if not ctx.gateways:
            pytest.skip("No gateway discovered")
        frame = await reader.get_gateway_health_metrics(
            gateway_id=ctx.first_gateway.id,
            interval=interval,
            metrics=[GatewayStatusMetric.CPU_PCT, GatewayStatusMetric.MEMORY_PCT],
        )
        _assert_health(frame, "totals", ["cpu_pct_mean", "memory_pct_mean"])

    async def test_series_defaults(
        self, reader: FrameReader, ctx: VcoTestContext, interval: ApiInterval
    ) -> None:
        if not ctx.gateways:
            pytest.skip("No gateway discovered")
        frame = await reader.get_gateway_health_series(
            gateway_id=ctx.first_gateway.id, interval=interval
        )
        _assert_health(frame, "series", ["gateway_id", "ts", "connected_edges"])


# ---------------------------------------------------------------------------
# QoE series
# ---------------------------------------------------------------------------


class TestEdgeQoeSeries:
    async def test_defaults(
        self, reader: FrameReader, ctx: VcoTestContext, interval: ApiInterval
    ) -> None:
        frame = await reader.get_edge_qoe_series(
            edge_id=ctx.first_edge.id, interval=interval
        )
        assert_frame_valid(frame, check_other=False)
        assert {"ts", "traffic_type", "quality_before", "quality_after"} <= set(
            frame.columns
        )

    async def test_with_max_samples(
        self, reader: FrameReader, ctx: VcoTestContext, interval: ApiInterval
    ) -> None:
        frame = await reader.get_edge_qoe_series(
            edge_id=ctx.first_edge.id, interval=interval, max_samples=10
        )
        assert_frame_valid(frame, check_other=False)


# ---------------------------------------------------------------------------
# NNI metrics & series
# ---------------------------------------------------------------------------


NNI_IDENTITY = [
    "enterprise_id",
    "gateway_logical_id",
    "segment_id",
    "segment_name",
    "segment_logical_id",
]
NNI_MEASURES = [
    "bytes_rx",
    "bytes_tx",
    "packets_rx",
    "packets_tx",
    "errors_rx",
    "errors_tx",
    "drops_rx",
    "drops_tx",
]


class TestNniMetrics:
    async def test_defaults(self, reader: FrameReader, interval: ApiInterval) -> None:
        with skip_on_vco_limitation():
            frame = await reader.get_nni_metrics(interval=interval)
        assert frame.meta is not None
        assert frame.columns == [*NNI_IDENTITY, "vni_id", *NNI_MEASURES]
        assert_grain_unique(frame)

    async def test_with_metric_subset(
        self, reader: FrameReader, interval: ApiInterval
    ) -> None:
        with skip_on_vco_limitation():
            frame = await reader.get_nni_metrics(
                interval=interval, metrics=[NniMetric.BYTES_RX, NniMetric.BYTES_TX]
            )
        assert frame.columns == [*NNI_IDENTITY, "vni_id", "bytes_rx", "bytes_tx"]
        assert_grain_unique(frame)


class TestNniSeries:
    async def test_defaults(self, reader: FrameReader, interval: ApiInterval) -> None:
        with skip_on_vco_limitation():
            frame = await reader.get_nni_series(interval=interval)
        assert frame.meta is not None
        assert frame.columns == [*NNI_IDENTITY, "ts", *NNI_MEASURES]
        assert_grain_unique(frame)

    async def test_with_metric_subset(
        self, reader: FrameReader, interval: ApiInterval
    ) -> None:
        with skip_on_vco_limitation():
            frame = await reader.get_nni_series(
                interval=interval,
                metrics=[NniMetric.BYTES_RX, NniMetric.PACKETS_RX],
                limit=5,
            )
        assert frame.columns == [*NNI_IDENTITY, "ts", "bytes_rx", "packets_rx"]
        assert_grain_unique(frame)


# ---------------------------------------------------------------------------
# NSD tunnel metrics
# ---------------------------------------------------------------------------


class TestNsdTunnelMetrics:
    async def test_defaults(
        self,
        reader: FrameReader,
        vco_client: VcoClient,
        enterprise_id: int,
        interval: ApiInterval,
    ) -> None:
        with skip_on_vco_limitation():
            config = await vco_client.get_nsd_configuration(
                GetNsdConfiguration(enterprise_id=enterprise_id)
            )
            frame = await reader.get_nsd_tunnel_metrics(
                config.logical_id, interval=interval
            )
        if len(frame) == 0:
            pytest.skip("No NSD tunnel data")
        assert frame.meta is not None
        assert (frame.meta.kind, frame.meta.entity) == ("series", "nsd_tunnel")
        assert frame.columns[:4] == [
            "enterprise_id",
            "nsd_logical_id",
            "nsd_public_ip",
            "gateway_ip",
        ]
        assert "bytes_rx" in frame.columns
        assert_grain_unique(frame)


# ---------------------------------------------------------------------------
# Collect methods (paginated)
# ---------------------------------------------------------------------------


class TestCollectEvents:
    async def test_defaults(self, reader: FrameReader, interval: ApiInterval) -> None:
        frame = await reader.collect_events(interval=interval, max_items=100)
        assert isinstance(frame, Frame)
        assert "ts" in frame.columns
        assert "event_time" not in frame.columns

    async def test_with_event_types(
        self, reader: FrameReader, interval: ApiInterval
    ) -> None:
        frame = await reader.collect_events(
            interval=interval,
            filters=F.event.in_([EventType.EDGE_UP, EventType.EDGE_DOWN]),
            max_items=50,
        )
        assert isinstance(frame, Frame)

    async def test_with_severity(
        self, reader: FrameReader, interval: ApiInterval
    ) -> None:
        frame = await reader.collect_events(
            interval=interval,
            filters=F.severity.in_([EventSeverity.ALERT, EventSeverity.CRITICAL]),
            max_items=50,
        )
        assert isinstance(frame, Frame)

    async def test_max_items(self, reader: FrameReader, interval: ApiInterval) -> None:
        frame = await reader.collect_events(interval=interval, max_items=20)
        assert isinstance(frame, Frame)
        assert len(frame) <= 20


class TestCollectEdges:
    async def test_defaults(self, reader: FrameReader) -> None:
        frame = await reader.collect_edges()
        assert isinstance(frame, Frame)
        assert len(frame) > 0

    async def test_with_state_filter(self, reader: FrameReader) -> None:
        frame = await reader.collect_edges(filters=F.edge_state == "CONNECTED")
        assert isinstance(frame, Frame)

    async def test_max_items(self, reader: FrameReader) -> None:
        frame = await reader.collect_edges(max_items=5)
        assert isinstance(frame, Frame)
        assert len(frame) <= 5


class TestCollectConfigurations:
    async def test_defaults(self, reader: FrameReader) -> None:
        frame = await reader.collect_configurations()
        assert isinstance(frame, Frame)

    async def test_without_edge_count(self, reader: FrameReader) -> None:
        frame = await reader.collect_configurations(with_edge_count=False)
        assert isinstance(frame, Frame)
