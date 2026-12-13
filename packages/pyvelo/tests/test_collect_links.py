from __future__ import annotations

from datetime import UTC, datetime
from functools import reduce
from operator import and_
from typing import TYPE_CHECKING

import polars as pl
import pyarrow as pa
import pytest
from pyvelo.client import paged as paged_module
from pyvelo.client.enums.edge import GetEdgesWith
from pyvelo.client.schemas.enterprise import GetEnterpriseEdges, GetEnterpriseEdgesItem
from pyvelo.core.filters import F, S
from pyvelo.frames import _inventory
from pyvelo.frames._collect import scan_budget_warning
from pyvelo.frames.frame import Frame
from pyvelo.frames.reader import FrameReader

from ._display import check_golden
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
) -> Frame:
    client = _client([edges])
    return await FrameReader(
        client.protocol, enterprise_id=enterprise_id
    ).collect_links()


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
        frame = await FrameReader(client.protocol, enterprise_id=1).collect_links()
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
        reader = FrameReader(client.protocol, enterprise_id=1)
        frame = await reader.collect_links(max_items=2)
        assert frame.to_polars()["link_id"].to_list() == [11, 12]

    @pytest.mark.anyio
    async def test_cut_short_says_so_without_warnings_past_the_cut(self) -> None:
        client = _client(
            [[_edge(1, [_link(11), _link(12), _link(None)]), _edge(2, [_link(None)])]]
        )
        reader = FrameReader(client.protocol, enterprise_id=1)
        frame = await reader.collect_links(max_items=2)
        meta = frame.meta
        assert meta is not None
        assert frame.to_polars()["link_id"].to_list() == [11, 12]
        assert meta.warnings == []

        client = _client([[_edge(1, [_link(11), _link(None), _link(12), _link(13)])]])
        frame = await FrameReader(client.protocol, enterprise_id=1).collect_links(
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
        frame = await FrameReader(client.protocol, enterprise_id=1).collect_links(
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
        frame = await FrameReader(client.protocol, enterprise_id=1).collect_links(
            max_items=2
        )
        meta = frame.meta
        assert meta is not None
        assert len(frame) == 2
        assert meta.warnings == []
        assert not client.closed_early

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
        frame = await FrameReader(client.protocol, enterprise_id=1).collect_links(
            max_items=50
        )
        req = client.captured_requests[0]
        assert req.fields_needed == _inventory.LINK_EDGE_FIELDS
        assert req.with_ == [GetEdgesWith.LINKS]
        assert req.limit == 50
        assert frame.to_polars()["edge_id"].to_list() == [1, 2]
        assert frame.meta is not None
        assert frame.meta.source.params["filters"] is None

    @pytest.mark.anyio
    async def test_records_the_default_in_meta(self) -> None:
        client = _client([[_edge(1, [_link(11)])]])
        frame = await FrameReader(client.protocol, enterprise_id=1).collect_links()
        assert frame.meta is not None
        assert frame.meta.filters is not None
        assert frame.meta.filters.sent == [F.edge_state != "NEVER_ACTIVATED"]

    @pytest.mark.anyio
    async def test_edge_filters_are_sent_and_recorded(self) -> None:
        client = _client([[_edge(1, [_link(11)])]])
        reader = FrameReader(client.protocol, enterprise_id=1)
        wanted = [
            F.activation_state == "ACTIVATED",
            F.edge_id.in_([1, 2]),
            F.model_number.in_(["edge840"]),
        ]
        frame = await reader.collect_links(filters=reduce(and_, wanted))
        assert frame.meta is not None
        assert frame.meta.filters is not None
        assert frame.meta.filters.sent[:3] == wanted
        assert frame.meta.filters.local == []

    @pytest.mark.anyio
    async def test_filters_on_isp(self) -> None:
        client = _client(
            [[_edge(1, [_link(11, isp="AT&T"), _link(12, isp="Verizon")])]]
        )
        frame = await FrameReader(client.protocol, enterprise_id=1).collect_links(
            filters=F.isp == "AT&T"
        )
        assert frame.to_polars()["isp"].to_list() == ["AT&T"]
        assert frame.meta is not None
        assert frame.meta.filters is not None
        assert frame.meta.filters.local == [F.isp == "AT&T"]

    @pytest.mark.anyio
    async def test_sorts_links(self) -> None:
        client = _client([[_edge(1, [_link(11), _link(12), _link(13)])]])
        frame = await FrameReader(client.protocol, enterprise_id=1).collect_links(
            sort=[S.link_id.desc()]
        )
        assert frame.to_polars()["link_id"].to_list() == [13, 12, 11]
        assert frame.meta is not None
        assert frame.meta.filters is not None
        assert frame.meta.filters.sort_local == [S.link_id.desc()]

    @pytest.mark.anyio
    async def test_sorted_links_are_cut_after_the_sort_and_the_id_drop(self) -> None:
        client = _client([[_edge(1, [_link(11), _link(None), _link(12), _link(13)])]])
        frame = await FrameReader(client.protocol, enterprise_id=1).collect_links(
            sort=[S.link_id.desc()], max_items=2
        )
        assert frame.to_polars()["link_id"].to_list() == [13, 12]
        assert frame.meta is not None
        assert "truncated at max_items=2" in frame.meta.warnings
        assert frame.meta.filters is not None
        assert frame.meta.filters.truncated_reason == "max_items"

    @pytest.mark.anyio
    @pytest.mark.parametrize(
        "links",
        [
            [_link(None, isp="Z ISP"), _link(11, isp="C ISP"), _link(12, isp="B ISP")],
            [_link(11, isp="C ISP"), _link(12, isp="B ISP"), _link(None, isp="A ISP")],
        ],
    )
    async def test_sorted_links_drop_idless_rows_and_stay_in_order(
        self, links: list[dict[str, object]]
    ) -> None:
        client = _client([[_edge(1, links)]])
        frame = await FrameReader(client.protocol, enterprise_id=1).collect_links(
            sort=[S.isp.asc()], max_items=1
        )
        assert frame.to_polars()["link_id"].to_list() == [12]
        assert frame.meta is not None
        assert frame.meta.warnings == [
            "link without id on edge 1 dropped",
            "truncated at max_items=1",
        ]

    @pytest.mark.anyio
    async def test_service_state_selects_edges_before_max_items(self) -> None:
        out = {"serviceState": "OUT_OF_SERVICE"}
        client = _client(
            [
                [_edge(1, [_link(11)], serviceState="IN_SERVICE")],
                [_edge(2, [_link(21), _link(22)], **out), _edge(3, [_link(31)], **out)],
            ]
        )
        frame = await FrameReader(client.protocol, enterprise_id=1).collect_links(
            filters=F.service_state == "OUT_OF_SERVICE", max_items=2
        )
        assert frame.to_polars()["link_id"].to_list() == [21, 22]
        assert frame.meta is not None
        assert "truncated at max_items=2" in frame.meta.warnings
        assert client.captured_requests[0].limit == GetEnterpriseEdges.max_page_size

    @pytest.mark.anyio
    async def test_a_scan_budget_stop_warns_with_the_budget(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(paged_module, "COLLECT_SCAN_FACTOR", 2)
        inside = [
            _edge(i, [_link(i * 10)], serviceState="IN_SERVICE") for i in range(10)
        ]
        out = _edge(99, [_link(991)], serviceState="OUT_OF_SERVICE")
        client = _client([inside, [out]])
        frame = await FrameReader(client.protocol, enterprise_id=1).collect_links(
            filters=F.service_state == "OUT_OF_SERVICE", max_items=1
        )
        assert len(frame) == 0
        assert frame.meta is not None
        assert frame.meta.warnings == [scan_budget_warning(10)]
        assert frame.meta.filters is not None
        assert frame.meta.filters.truncated_reason == "scan_budget"
        assert client.closed_early

    @pytest.mark.anyio
    async def test_links_join_edges_with_no_orphans(self) -> None:
        client = _client(
            [
                [_edge(1, [_link(11), _link(12)]), _edge(2, [])],
                [_edge(3, [_link(31)]), _edge(4, None)],
            ]
        )
        reader = FrameReader(client.protocol, enterprise_id=1)
        links = (await reader.collect_links()).to_polars()
        edges = (await reader.collect_edges()).to_polars()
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
        back = Frame.read_parquet(path)
        assert back.to_polars().equals(frame.to_polars())
        assert back.to_polars().schema == frame.to_polars().schema
        assert back.meta == frame.meta

    @pytest.mark.anyio
    async def test_enterprise_id_from_edge_rows_when_reader_has_none(self) -> None:
        frame = await _collect([_edge(1, [_link(11)]), _edge(2, [_link(21)])], None)
        meta = frame.meta
        assert meta is not None
        assert meta.enterprise_id == 1
        assert frame.to_polars()["enterprise_id"].to_list() == [1, 1]


@pytest.mark.anyio
async def test_collect_links_display_names() -> None:
    check_golden("collect_links", await _collect([_edge(1, [_link(11)])]))
