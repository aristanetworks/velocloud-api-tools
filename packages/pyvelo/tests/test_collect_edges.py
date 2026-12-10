from __future__ import annotations

import zoneinfo
from datetime import UTC, datetime
from typing import TYPE_CHECKING

import polars as pl
import pyarrow as pa
import pytest
from pydantic import MISSING
from pyvelo.analytics import _inventory
from pyvelo.analytics.analytics import Analytics
from pyvelo.analytics.frame import MetricFrame
from pyvelo.client.enums.edge import (
    ActivationState,
    EdgeServiceState,
    EdgeState,
    GetEdgesWith,
)
from pyvelo.client.schemas.edge_filters import (
    EdgeActivationStateFilter,
    EdgeFiltersAnd,
    EdgeStateFilter,
    EdgeStringValueFilter,
)
from pyvelo.client.schemas.enterprise import GetEnterpriseEdges, GetEnterpriseEdgesItem

from ._type_support import MockPaginatedClient

if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path


def _make_edge(  # noqa: PLR0913, PLR0917 (existing: split it when it next changes)
    id_: int = 1,
    name: str = "edge-1",
    edge_state: str = "CONNECTED",
    activation_state: str = "ACTIVATED",
    service_state: str = "IN_SERVICE",
    ha_state: str = "UNCONFIGURED",
    model_number: str = "edge840",
    software_version: str = "5.4.0",
    serial_number: str = "SN001",
    **extra: object,
) -> GetEnterpriseEdgesItem:
    return GetEnterpriseEdgesItem.model_validate(
        {
            "logicalId": f"00000000-0000-0000-0000-{id_:012d}",
            "id": id_,
            "name": name,
            "edgeState": edge_state,
            "activationState": activation_state,
            "serviceState": service_state,
            "haState": ha_state,
            "modelNumber": model_number,
            "softwareVersion": software_version,
            "serialNumber": serial_number,
            "enterpriseId": 1,
            "siteId": 10,
            **extra,
        }
    )


def _make_client(
    pages: list[list[GetEnterpriseEdgesItem]],
    *,
    on_page: Callable[[int], None] | None = None,
) -> MockPaginatedClient[GetEnterpriseEdges, GetEnterpriseEdgesItem]:
    return MockPaginatedClient(pages, on_page=on_page)


class TestCollectEdgesFilterPushdown:
    @pytest.mark.anyio
    async def test_no_filters(self) -> None:
        client = _make_client([[_make_edge()]])
        analytics = Analytics(client.protocol, enterprise_id=1)
        result = await analytics.collect_edges()
        assert len(result) == 1
        req = client.captured_requests[0]
        assert req.filters is MISSING
        assert req.with_ == [GetEdgesWith.SITE]
        assert req.fields_needed == _inventory.EDGE_FIELDS
        assert req.limit == GetEnterpriseEdges.max_page_size

    @pytest.mark.anyio
    async def test_page_no_larger_than_max_items(self) -> None:
        client = _make_client([[_make_edge()]])
        analytics = Analytics(client.protocol, enterprise_id=1)
        _ = await analytics.collect_edges(max_items=7)
        assert client.captured_requests[0].limit == 7

    @pytest.mark.anyio
    async def test_edge_state_filter(self) -> None:
        client = _make_client([[_make_edge()]])
        analytics = Analytics(client.protocol, enterprise_id=1)
        _ = await analytics.collect_edges(
            edge_state=[EdgeState.CONNECTED, EdgeState.DEGRADED]
        )
        req = client.captured_requests[0]
        assert req.filters is not MISSING
        assert isinstance(req.filters, EdgeFiltersAnd)
        filters = req.filters.and_
        f = filters[0]
        assert isinstance(f, EdgeStateFilter)
        assert f.field == "edgeState"
        assert f.operator == "in"
        assert "CONNECTED" in f.value
        assert "DEGRADED" in f.value

    @pytest.mark.anyio
    async def test_activation_state_filter(self) -> None:
        client = _make_client([[_make_edge()]])
        analytics = Analytics(client.protocol, enterprise_id=1)
        _ = await analytics.collect_edges(activation_state=[ActivationState.ACTIVATED])
        req = client.captured_requests[0]
        assert isinstance(req.filters, EdgeFiltersAnd)
        filters = req.filters.and_
        f = filters[0]
        assert isinstance(f, EdgeActivationStateFilter)
        assert f.field == "activationState"
        assert f.operator == "in"

    @pytest.mark.anyio
    async def test_model_number_filter(self) -> None:
        client = _make_client([[_make_edge()]])
        analytics = Analytics(client.protocol, enterprise_id=1)
        _ = await analytics.collect_edges(model_number=["edge840", "edge3800"])
        req = client.captured_requests[0]
        assert isinstance(req.filters, EdgeFiltersAnd)
        filters = req.filters.and_
        assert isinstance(filters[0], EdgeStringValueFilter)
        assert filters[0].field == "modelNumber"
        assert "edge840" in filters[0].value

    @pytest.mark.anyio
    async def test_name_filter(self) -> None:
        client = _make_client([[_make_edge()]])
        analytics = Analytics(client.protocol, enterprise_id=1)
        _ = await analytics.collect_edges(name="my-edge")
        req = client.captured_requests[0]
        assert isinstance(req.filters, EdgeFiltersAnd)
        filters = req.filters.and_
        assert isinstance(filters[0], EdgeStringValueFilter)
        assert filters[0].field == "name"
        assert filters[0].operator == "is"
        assert filters[0].value == "my-edge"

    @pytest.mark.anyio
    async def test_edge_ids_filter(self) -> None:
        client = _make_client([[_make_edge()]])
        analytics = Analytics(client.protocol, enterprise_id=1)
        _ = await analytics.collect_edges(edge_ids=[100, 200])
        req = client.captured_requests[0]
        assert req.edge_ids == [100, 200]

    @pytest.mark.anyio
    async def test_combined_filters(self) -> None:
        client = _make_client([[_make_edge()]])
        analytics = Analytics(client.protocol, enterprise_id=1)
        _ = await analytics.collect_edges(
            edge_state=[EdgeState.CONNECTED],
            activation_state=[ActivationState.ACTIVATED],
            edge_ids=[100],
        )
        req = client.captured_requests[0]
        assert req.edge_ids == [100]
        assert isinstance(req.filters, EdgeFiltersAnd)
        filters = req.filters.and_
        assert len(filters) == 2


class TestCollectEdgesEarlyTermination:
    @pytest.mark.anyio
    async def test_stops_at_max_items(self) -> None:
        page1 = [_make_edge(id_=i, name=f"e{i}") for i in range(5)]
        page2 = [_make_edge(id_=i, name=f"e{i}") for i in range(5, 10)]
        page3 = [_make_edge(id_=i, name=f"e{i}") for i in range(10, 15)]

        pages_yielded: list[int] = []
        client = _make_client([page1, page2, page3], on_page=pages_yielded.append)

        analytics = Analytics(client.protocol, enterprise_id=1)
        result = await analytics.collect_edges(max_items=7)

        assert len(result) == 7
        assert len(pages_yielded) == 2

    @pytest.mark.anyio
    async def test_cut_short_says_so_and_closes_the_pages(self) -> None:
        page1 = [_make_edge(id_=i) for i in range(5)]
        page2 = [_make_edge(id_=i) for i in range(5, 10)]
        for cap in (3, 5):
            client = _make_client([page1, page2])
            analytics = Analytics(client.protocol, enterprise_id=1)
            result = await analytics.collect_edges(max_items=cap)
            assert result.meta is not None
            assert f"truncated at max_items={cap}" in result.meta.warnings
            assert client.closed_early

    @pytest.mark.anyio
    async def test_not_cut_has_no_truncation_warning(self) -> None:
        client = _make_client([[_make_edge(id_=i) for i in range(5)]])
        analytics = Analytics(client.protocol, enterprise_id=1)
        for cap in (5, 6):
            result = await analytics.collect_edges(max_items=cap)
            assert result.meta is not None
            assert not any("truncated" in w for w in result.meta.warnings)

    @pytest.mark.anyio
    async def test_empty_edge_ids_reads_nothing(self) -> None:
        pages_read: list[int] = []
        client = _make_client([[_make_edge()]], on_page=pages_read.append)
        analytics = Analytics(client.protocol, enterprise_id=1)
        empty = await analytics.collect_edges(edge_ids=[])
        assert client.captured_requests == []
        assert pages_read == []
        full = await analytics.collect_edges()
        assert len(empty) == 0
        assert empty.to_polars().schema == full.to_polars().schema
        assert empty.meta is not None
        assert empty.meta.kind == "snapshot"
        assert [c.name for c in empty.meta.columns] == empty.columns

    @pytest.mark.anyio
    async def test_exact_max_items(self) -> None:
        page = [_make_edge(id_=i) for i in range(5)]
        client = _make_client([page])
        analytics = Analytics(client.protocol, enterprise_id=1)
        result = await analytics.collect_edges(max_items=5)
        assert len(result) == 5

    @pytest.mark.anyio
    async def test_fewer_than_max(self) -> None:
        page = [_make_edge(id_=i) for i in range(3)]
        client = _make_client([page])
        analytics = Analytics(client.protocol, enterprise_id=1)
        result = await analytics.collect_edges(max_items=100)
        assert len(result) == 3


class TestCollectEdgesOutput:
    @pytest.mark.anyio
    async def test_returns_metric_frame_with_expected_columns(self) -> None:
        client = _make_client([[_make_edge()]])
        analytics = Analytics(client.protocol, enterprise_id=1)
        result = await analytics.collect_edges()
        expected = [
            "enterprise_id",
            "edge_id",
            "edge_name",
            "edge_logical_id",
            "edge_state",
            "activation_state",
            "service_state",
            "ha_state",
            "model_number",
            "device_family",
            "software_version",
            "serial_number",
            "description",
            "last_contact",
            "created",
            "site_id",
            "site_latitude",
            "site_longitude",
            "time_zone",
        ]
        assert result.columns == expected

    @pytest.mark.anyio
    async def test_enum_values_are_strings(self) -> None:
        client = _make_client(
            [
                [
                    _make_edge(
                        edge_state="CONNECTED",
                        activation_state="ACTIVATED",
                        service_state="IN_SERVICE",
                        ha_state="UNCONFIGURED",
                    )
                ]
            ]
        )
        analytics = Analytics(client.protocol, enterprise_id=1)
        result = await analytics.collect_edges()
        row = result.rows[0]
        assert row["edge_state"] == "CONNECTED"
        assert row["activation_state"] == "ACTIVATED"
        assert row["service_state"] == "IN_SERVICE"
        assert row["ha_state"] == "UNCONFIGURED"
        assert isinstance(row["edge_state"], str)

    @pytest.mark.anyio
    async def test_id_column_mapped(self) -> None:
        client = _make_client([[_make_edge(id_=42)]])
        analytics = Analytics(client.protocol, enterprise_id=1)
        result = await analytics.collect_edges()
        assert result.rows[0]["edge_id"] == 42

    @pytest.mark.anyio
    async def test_chainable_with_frame_ops(self) -> None:
        edges = [
            _make_edge(id_=1, edge_state="CONNECTED"),
            _make_edge(id_=2, edge_state="OFFLINE"),
            _make_edge(id_=3, edge_state="CONNECTED"),
        ]
        client = _make_client([edges])
        analytics = Analytics(client.protocol, enterprise_id=1)
        result = await analytics.collect_edges()
        grouped = result.group_by("edge_state").agg(count="n")
        assert len(grouped) == 2
        top = result.top_n(1, by="edge_name", descending=True)
        assert len(top) == 1


def _site(
    lat: float | None, lon: float | None, timezone: str | None = None
) -> dict[str, object]:
    return {"id": 10, "lat": lat, "lon": lon, "timezone": timezone}


async def _collect(
    edges: list[GetEnterpriseEdgesItem], enterprise_id: int | None = 1
) -> MetricFrame:
    client = _make_client([edges])
    return await Analytics(client.protocol, enterprise_id=enterprise_id).collect_edges()


class TestCollectEdgesSnapshot:
    @pytest.mark.anyio
    async def test_edges_are_a_snapshot_with_canonical_identity(self) -> None:
        frame = await _collect([_make_edge(id_=7, name="edge-7")])
        meta = frame.meta
        assert meta is not None
        assert meta.kind == "snapshot"
        assert meta.entity == "edge"
        assert meta.grain == ["enterprise_id", "edge_id"]
        assert meta.enterprise_id == 1
        assert meta.source.method == "collect_edges"
        assert meta.source.params["max_items"] == 10_000
        assert meta.as_of is not None
        assert meta.as_of.utcoffset() is not None
        assert meta.as_of.astimezone(UTC) == meta.as_of
        assert [c.name for c in meta.columns] == frame.columns
        df = frame.to_polars()
        assert df.schema["edge_id"] == pl.Int64
        assert df.schema["enterprise_id"] == pl.Int64
        assert df.schema["edge_logical_id"] == pl.Utf8
        assert not {"id", "name", "logical_id"} & set(frame.columns)
        row = frame.rows[0]
        assert row["edge_id"] == 7
        assert row["edge_name"] == "edge-7"
        assert row["edge_logical_id"] == "00000000-0000-0000-0000-000000000007"

    @pytest.mark.anyio
    async def test_grain_is_unique(self) -> None:
        frame = await _collect([_make_edge(id_=i) for i in range(5)])
        meta = frame.meta
        assert meta is not None
        df = frame.to_polars()
        assert df.select(meta.grain).is_duplicated().sum() == 0

    @pytest.mark.anyio
    async def test_time_zone_is_the_sites(self) -> None:
        frame = await _collect(
            [
                _make_edge(id_=1, site=_site(41.88, -87.63, "America/Chicago")),
                _make_edge(id_=2, site=_site(0, 0)),
                _make_edge(id_=3),
                _make_edge(id_=4, site=_site(0.0, -30.0, "Etc/GMT+2")),
            ]
        )
        rows = {r["edge_id"]: r for r in frame.rows}
        assert rows[1]["site_latitude"] == 41.88
        assert rows[1]["site_longitude"] == -87.63
        assert rows[1]["time_zone"] == "America/Chicago"
        _ = zoneinfo.ZoneInfo(rows[1]["time_zone"])
        for edge_id in (2, 3):
            assert rows[edge_id]["site_latitude"] is None
            assert rows[edge_id]["site_longitude"] is None
            assert rows[edge_id]["time_zone"] is None
        assert rows[4]["time_zone"] == "Etc/GMT+2"
        meta = frame.meta
        assert meta is not None
        lat = meta.column("site_latitude")
        assert (lat.role, lat.unit) == ("attribute", None)
        assert frame.to_polars().schema["site_latitude"] == pl.Float64

    @pytest.mark.anyio
    async def test_service_state_filtered_locally(self) -> None:
        client = _make_client(
            [[_make_edge(id_=1), _make_edge(id_=2, service_state="OUT_OF_SERVICE")]]
        )
        analytics = Analytics(client.protocol, enterprise_id=1)
        frame = await analytics.collect_edges(
            service_state=[EdgeServiceState.OUT_OF_SERVICE]
        )
        assert frame.to_polars()["edge_id"].to_list() == [2]
        meta = frame.meta
        assert meta is not None
        assert meta.source.params["service_state"] == ["OUT_OF_SERVICE"]

    @pytest.mark.anyio
    async def test_service_state_filtered_before_max_items(self) -> None:
        out = "OUT_OF_SERVICE"
        client = _make_client(
            [
                [_make_edge(id_=1), _make_edge(id_=2, service_state=out)],
                [_make_edge(id_=3, service_state=out), _make_edge(id_=4)],
                [_make_edge(id_=5, service_state=out)],
            ]
        )
        analytics = Analytics(client.protocol, enterprise_id=1)
        frame = await analytics.collect_edges(
            service_state=[EdgeServiceState.OUT_OF_SERVICE], max_items=2
        )
        assert frame.to_polars()["edge_id"].to_list() == [2, 3]
        assert frame.meta is not None
        assert "truncated at max_items=2" in frame.meta.warnings
        assert client.captured_requests[0].limit == GetEnterpriseEdges.max_page_size

    @pytest.mark.anyio
    async def test_service_state_pages_at_max_not_max_items(self) -> None:
        client = _make_client([[_make_edge()]])
        analytics = Analytics(client.protocol, enterprise_id=1)
        _ = await analytics.collect_edges(
            service_state=[EdgeServiceState.IN_SERVICE], max_items=5
        )
        assert client.captured_requests[0].limit == GetEnterpriseEdges.max_page_size

    @pytest.mark.anyio
    async def test_enterprise_id_from_rows_when_analytics_has_none(self) -> None:
        frame = await _collect([_make_edge(id_=1), _make_edge(id_=2)], None)
        meta = frame.meta
        assert meta is not None
        assert meta.enterprise_id == 1
        assert frame.to_polars()["enterprise_id"].to_list() == [1, 1]

    @pytest.mark.anyio
    async def test_enterprise_id_none_when_rows_disagree(self) -> None:
        frame = await _collect(
            [_make_edge(id_=1), _make_edge(id_=2, enterpriseId=2)], None
        )
        meta = frame.meta
        assert meta is not None
        assert meta.enterprise_id is None

    @pytest.mark.anyio
    async def test_no_naive_datetimes(self) -> None:
        frame = await _collect(
            [
                _make_edge(
                    lastContact="2026-01-01T05:00:00+05:00",
                    created="2025-06-01T00:00:00Z",
                )
            ]
        )
        df = frame.to_polars()
        for name, dtype in df.schema.items():
            if isinstance(dtype, pl.Datetime):
                assert dtype.time_zone == "UTC", name
        assert df.schema["last_contact"] == pl.Datetime("us", "UTC")
        assert df["last_contact"][0] == datetime(2026, 1, 1, tzinfo=UTC)
        meta = frame.meta
        assert meta is not None
        assert meta.column("last_contact").role == "attribute"

    @pytest.mark.anyio
    async def test_zero_rows_same_arrow_schema_as_full(self) -> None:
        full = await _collect(
            [
                _make_edge(
                    site=_site(41.88, -87.63),
                    lastContact="2026-01-01T00:00:00Z",
                    created="2025-06-01T00:00:00Z",
                    description="d",
                    deviceFamily="EDGE840",
                )
            ]
        )
        empty = await _collect([])
        full_schema = full.to_arrow().schema
        empty_schema = empty.to_arrow().schema
        assert empty_schema.equals(full_schema, check_metadata=False)
        assert not any(pa.types.is_null(t) for t in empty_schema.types)

    @pytest.mark.anyio
    async def test_parquet_round_trip(self, tmp_path: Path) -> None:
        frame = await _collect(
            [
                _make_edge(id_=1, site=_site(41.88, -87.63)),
                _make_edge(id_=2, lastContact="2026-01-01T00:00:00Z"),
            ]
        )
        path = tmp_path / "edges.parquet"
        frame.write_parquet(path)
        back = MetricFrame.read_parquet(path)
        assert back.to_polars().equals(frame.to_polars())
        assert back.to_polars().schema == frame.to_polars().schema
        assert back.meta == frame.meta
