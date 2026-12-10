from __future__ import annotations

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
from pyvelo.client.schemas.edge_filters import EdgeActivationStateFilter, EdgeFiltersAnd
from pyvelo.client.schemas.enterprise import GetEnterpriseEdges, GetEnterpriseEdgesItem

from ._type_support import MockPaginatedClient

if TYPE_CHECKING:
    from collections.abc import Callable
    from pathlib import Path


def _link(id_: int | None, **extra: object) -> dict[str, object]:
    link: dict[str, object] = {
        "logicalId": f"link-{id_}",
        "interface": "GE1",
        "isp": "Acme ISP",
        "displayName": f"wan-{id_}",
        "state": "STABLE",
        "linkMode": "ACTIVE",
        "networkType": "ETHERNET",
        "lastActive": "2026-01-01T05:00:00+05:00",
        **extra,
    }
    if id_ is not None:
        link["id"] = id_
    return link


def _edge_logical_id(id_: int) -> str:
    return f"00000000-0000-0000-0000-{id_:012d}"


def _edge(
    id_: int, links: list[dict[str, object]] | None, **extra: object
) -> GetEnterpriseEdgesItem:
    return GetEnterpriseEdgesItem.model_validate(
        {
            "logicalId": _edge_logical_id(id_),
            "id": id_,
            "name": f"edge-{id_}",
            "enterpriseId": 1,
            "links": links,
            **extra,
        }
    )


def _client(
    pages: list[list[GetEnterpriseEdgesItem]],
    on_page: Callable[[int], None] | None = None,
) -> MockPaginatedClient[GetEnterpriseEdges, GetEnterpriseEdgesItem]:
    return MockPaginatedClient(pages, on_page=on_page)


async def _collect(
    edges: list[GetEnterpriseEdgesItem], enterprise_id: int | None = 1
) -> MetricFrame:
    client = _client([edges])
    return await Analytics(client.protocol, enterprise_id=enterprise_id).collect_links()


class TestCollectLinks:
    @pytest.mark.anyio
    async def test_links_of_every_edge_with_canonical_columns(self) -> None:
        pages_read: list[int] = []
        client = _client(
            [
                [_edge(1, [_link(11), _link(12, state="DOWN")]), _edge(2, [])],
                [_edge(3, None)],
            ],
            pages_read.append,
        )
        frame = await Analytics(client.protocol, enterprise_id=1).collect_links()
        assert pages_read == [0, 1]
        assert len(client.captured_requests) == 1
        assert client.captured_requests[0].with_ == [GetEdgesWith.LINKS]
        assert frame.columns == [
            "enterprise_id",
            "edge_id",
            "edge_name",
            "edge_logical_id",
            "link_id",
            "link_name",
            "link_logical_id",
            "interface",
            "isp",
            "link_state",
            "link_mode",
            "link_type",
            "last_active",
        ]
        df = frame.to_polars()
        for name in ("enterprise_id", "edge_id", "link_id"):
            assert df.schema[name] == pl.Int64
        assert df.schema["last_active"] == pl.Datetime("us", "UTC")
        assert df["link_id"].to_list() == [11, 12]
        assert df["edge_id"].to_list() == [1, 1]
        assert df["edge_name"].to_list() == ["edge-1", "edge-1"]
        assert df["edge_logical_id"].to_list() == [_edge_logical_id(1)] * 2
        assert df["link_logical_id"].to_list() == ["link-11", "link-12"]
        assert df["link_state"].to_list() == ["STABLE", "DOWN"]
        assert df["link_mode"].to_list() == ["ACTIVE", "ACTIVE"]
        assert df["link_type"].to_list() == ["ETHERNET", "ETHERNET"]
        assert df["last_active"][0] == datetime(2026, 1, 1, tzinfo=UTC)

    @pytest.mark.anyio
    async def test_link_name_fallback(self) -> None:
        frame = await _collect(
            [
                _edge(
                    1,
                    [
                        _link(11),
                        _link(12, displayName=None, name="GE2"),
                        _link(13, displayName="", name=None),
                    ],
                )
            ]
        )
        assert frame.to_polars()["link_name"].to_list() == [
            "wan-11",
            "GE2",
            "link-13",
        ]

    @pytest.mark.anyio
    async def test_nameless_link_named_by_logical_id(self) -> None:
        frame = await _collect([_edge(1, [_link(14, displayName=None, name=None)])])
        assert frame.to_polars()["link_name"].to_list() == ["link-14"]

    @pytest.mark.anyio
    async def test_link_without_id_dropped_with_warning(self) -> None:
        frame = await _collect([_edge(5, [_link(None), _link(11)])])
        meta = frame.meta
        assert meta is not None
        assert frame.to_polars()["link_id"].to_list() == [11]
        assert meta.warnings == ["link without id on edge 5 dropped"]

    @pytest.mark.anyio
    async def test_max_items_caps_link_rows(self) -> None:
        client = _client([[_edge(1, [_link(11), _link(12), _link(13)])]])
        analytics = Analytics(client.protocol, enterprise_id=1)
        frame = await analytics.collect_links(max_items=2)
        assert frame.to_polars()["link_id"].to_list() == [11, 12]

    @pytest.mark.anyio
    async def test_cut_short_says_so_without_warnings_past_the_cut(self) -> None:
        client = _client(
            [[_edge(1, [_link(11), _link(12), _link(None)]), _edge(2, [_link(None)])]]
        )
        analytics = Analytics(client.protocol, enterprise_id=1)
        frame = await analytics.collect_links(max_items=2)
        meta = frame.meta
        assert meta is not None
        assert frame.to_polars()["link_id"].to_list() == [11, 12]
        assert meta.warnings == []

        client = _client([[_edge(1, [_link(11), _link(None), _link(12), _link(13)])]])
        frame = await Analytics(client.protocol, enterprise_id=1).collect_links(
            max_items=2
        )
        meta = frame.meta
        assert meta is not None
        assert frame.to_polars()["link_id"].to_list() == [11, 12]
        assert meta.warnings == [
            "link without id on edge 1 dropped",
            "truncated at max_items=2",
        ]

    @pytest.mark.anyio
    async def test_cut_at_a_page_end_with_pages_left_is_truncated(self) -> None:
        pages_read: list[int] = []
        client = _client(
            [[_edge(1, [_link(11), _link(12)])], [_edge(2, [_link(21)])]],
            pages_read.append,
        )
        frame = await Analytics(client.protocol, enterprise_id=1).collect_links(
            max_items=2
        )
        meta = frame.meta
        assert meta is not None
        assert pages_read == [0]
        assert meta.warnings == ["truncated at max_items=2"]
        assert client.closed_early

    @pytest.mark.anyio
    async def test_not_cut_has_no_truncation_warning(self) -> None:
        client = _client([[_edge(1, [_link(11)])], [_edge(2, [_link(21)])]])
        frame = await Analytics(client.protocol, enterprise_id=1).collect_links(
            max_items=2
        )
        meta = frame.meta
        assert meta is not None
        assert len(frame) == 2
        assert meta.warnings == []
        assert not client.closed_early

    @pytest.mark.anyio
    async def test_empty_edge_ids_reads_nothing(self) -> None:
        pages_read: list[int] = []
        client = _client([[_edge(1, [_link(11)])]], pages_read.append)
        frame = await Analytics(client.protocol, enterprise_id=1).collect_links(
            edge_ids=[]
        )
        full = await _collect([_edge(1, [_link(11)])])
        assert client.captured_requests == []
        assert pages_read == []
        assert len(frame) == 0
        assert frame.to_polars().schema == full.to_polars().schema
        assert frame.meta is not None
        assert frame.meta.kind == "snapshot"
        assert [c.name for c in frame.meta.columns] == frame.columns

    @pytest.mark.anyio
    async def test_edge_ids_pushed_down(self) -> None:
        client = _client([[_edge(1, [_link(11)])]])
        analytics = Analytics(client.protocol, enterprise_id=1)
        _ = await analytics.collect_links(edge_ids=[1, 2])
        assert client.captured_requests[0].edge_ids == [1, 2]

    @pytest.mark.anyio
    async def test_reads_every_edge_with_only_the_fields_it_needs(self) -> None:
        client = _client(
            [
                [
                    _edge(1, [_link(11)], activationState="ACTIVATED"),
                    _edge(2, [_link(21)], activationState="REACTIVATION_PENDING"),
                ]
            ]
        )
        frame = await Analytics(client.protocol, enterprise_id=1).collect_links(
            max_items=50
        )
        req = client.captured_requests[0]
        assert req.filters is MISSING
        assert req.fields_needed == _inventory.LINK_EDGE_FIELDS
        assert req.with_ == [GetEdgesWith.LINKS]
        assert req.limit == 50
        assert frame.to_polars()["edge_id"].to_list() == [1, 2]
        assert frame.meta is not None
        assert frame.meta.source.params["activation_state"] is None

    @pytest.mark.anyio
    async def test_activation_state_pushed_down(self) -> None:
        client = _client([[_edge(1, [_link(11)])]])
        analytics = Analytics(client.protocol, enterprise_id=1)
        frame = await analytics.collect_links(
            activation_state=[ActivationState.ACTIVATED]
        )
        req = client.captured_requests[0]
        assert isinstance(req.filters, EdgeFiltersAnd)
        [only] = req.filters.and_
        assert isinstance(only, EdgeActivationStateFilter)
        assert only.value == [ActivationState.ACTIVATED]
        assert frame.meta is not None
        assert frame.meta.source.params["activation_state"] == ["ACTIVATED"]

    @pytest.mark.anyio
    async def test_edge_filters_pushed_down(self) -> None:
        client = _client([[_edge(1, [_link(11)])]])
        analytics = Analytics(client.protocol, enterprise_id=1)
        _ = await analytics.collect_links(
            edge_state=[EdgeState.CONNECTED], model_number=["edge840"], name="e1"
        )
        req = client.captured_requests[0]
        assert isinstance(req.filters, EdgeFiltersAnd)
        fields = [f.field for f in req.filters.and_]
        assert fields == ["edgeState", "modelNumber", "name"]

    @pytest.mark.anyio
    async def test_service_state_selects_edges_before_max_items(self) -> None:
        out = {"serviceState": "OUT_OF_SERVICE"}
        client = _client(
            [
                [_edge(1, [_link(11)], serviceState="IN_SERVICE")],
                [_edge(2, [_link(21), _link(22)], **out), _edge(3, [_link(31)], **out)],
            ]
        )
        frame = await Analytics(client.protocol, enterprise_id=1).collect_links(
            service_state=[EdgeServiceState.OUT_OF_SERVICE], max_items=2
        )
        assert frame.to_polars()["link_id"].to_list() == [21, 22]
        assert frame.meta is not None
        assert "truncated at max_items=2" in frame.meta.warnings
        assert client.captured_requests[0].limit == GetEnterpriseEdges.max_page_size

    @pytest.mark.anyio
    async def test_collect_links_service_state_budget_stop_warns(self) -> None:
        inside = [
            _edge(i, [_link(i * 10)], serviceState="IN_SERVICE") for i in range(10)
        ]
        out = _edge(99, [_link(991)], serviceState="OUT_OF_SERVICE")
        client = _client([inside, [out]])
        frame = await Analytics(client.protocol, enterprise_id=1).collect_links(
            service_state=[EdgeServiceState.OUT_OF_SERVICE], max_items=1
        )
        assert len(frame) == 0
        assert frame.meta is not None
        assert frame.meta.warnings == ["truncated at max_items=1"]
        assert client.closed_early

    @pytest.mark.anyio
    async def test_links_join_edges_with_no_orphans(self) -> None:
        client = _client(
            [
                [_edge(1, [_link(11), _link(12)]), _edge(2, [])],
                [_edge(3, [_link(31)]), _edge(4, None)],
            ]
        )
        analytics = Analytics(client.protocol, enterprise_id=1)
        links = (await analytics.collect_links()).to_polars()
        edges = (await analytics.collect_edges()).to_polars()
        keys = ["enterprise_id", "edge_id"]
        joined = links.join(edges, on=keys, how="inner")
        assert len(links) == 3
        assert len(joined) == len(links)

    @pytest.mark.anyio
    async def test_link_grain_unique_and_meta_matches_columns(self) -> None:
        frame = await _collect(
            [_edge(1, [_link(11), _link(12)]), _edge(2, [_link(21)])]
        )
        meta = frame.meta
        assert meta is not None
        assert meta.kind == "snapshot"
        assert meta.entity == "link"
        assert meta.grain == ["enterprise_id", "edge_id", "link_id"]
        assert meta.enterprise_id == 1
        assert meta.source.method == "collect_links"
        assert meta.source.params["max_items"] == 10_000
        assert meta.as_of is not None
        assert meta.as_of.astimezone(UTC) == meta.as_of
        assert [c.name for c in meta.columns] == frame.columns
        assert frame.to_polars().select(meta.grain).is_duplicated().sum() == 0

    @pytest.mark.anyio
    async def test_zero_rows_same_arrow_schema_as_full(self) -> None:
        full = await _collect([_edge(1, [_link(11)])])
        empty = await _collect([_edge(1, [])])
        full_schema = full.to_arrow().schema
        empty_schema = empty.to_arrow().schema
        assert empty_schema.equals(full_schema, check_metadata=False)
        assert not any(pa.types.is_null(t) for t in empty_schema.types)

    @pytest.mark.anyio
    async def test_parquet_round_trip(self, tmp_path: Path) -> None:
        frame = await _collect(
            [_edge(1, [_link(11), _link(12, lastActive=None, isp=None)])]
        )
        path = tmp_path / "links.parquet"
        frame.write_parquet(path)
        back = MetricFrame.read_parquet(path)
        assert back.to_polars().equals(frame.to_polars())
        assert back.to_polars().schema == frame.to_polars().schema
        assert back.meta == frame.meta

    @pytest.mark.anyio
    async def test_enterprise_id_from_edge_rows_when_analytics_has_none(self) -> None:
        frame = await _collect([_edge(1, [_link(11)]), _edge(2, [_link(21)])], None)
        meta = frame.meta
        assert meta is not None
        assert meta.enterprise_id == 1
        assert frame.to_polars()["enterprise_id"].to_list() == [1, 1]
