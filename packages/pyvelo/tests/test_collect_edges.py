from __future__ import annotations

import json
import zoneinfo
from datetime import UTC, datetime
from functools import reduce
from operator import and_
from typing import TYPE_CHECKING, cast

import httpx2
import polars as pl
import pyarrow as pa
import pytest
from pydantic import MISSING
from pyvelo.client import VcoOperationError, VcoScanBudgetError
from pyvelo.client import paged as paged_module
from pyvelo.client.enums.edge import GetEdgesWith
from pyvelo.client.schemas.enterprise import GetEnterpriseEdges, GetEnterpriseEdgesItem
from pyvelo.core.filters import F, S
from pyvelo.frames import _inventory
from pyvelo.frames._collect import scan_budget_warning
from pyvelo.frames._inventory import profile_warning
from pyvelo.frames.frame import Frame
from pyvelo.frames.reader import FrameReader
from pyvelo.testing import MockVcoClient

from ._display import check_golden
from ._type_support import MockPaginatedClient, parse_json_object

if TYPE_CHECKING:
    from collections.abc import Callable, Collection
    from pathlib import Path

    from pyvelo.testing import MockVcoClientFactory

    from ._type_support import JsonObject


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
        reader = FrameReader(client.protocol, enterprise_id=1)
        result = await reader.collect_edges()
        assert len(result) == 1
        req = client.captured_requests[0]
        assert req.filters is not MISSING
        assert req.with_ == [GetEdgesWith.SITE]
        assert req.fields_needed == _inventory.EDGE_FIELDS
        assert req.limit == GetEnterpriseEdges.max_page_size

    @pytest.mark.anyio
    async def test_page_no_larger_than_max_items(self) -> None:
        client = _make_client([[_make_edge()]])
        reader = FrameReader(client.protocol, enterprise_id=1)
        _ = await reader.collect_edges(max_items=7)
        assert client.captured_requests[0].limit == 7

    @pytest.mark.anyio
    async def test_filters_are_sent_and_recorded(self) -> None:
        client = _make_client([[_make_edge()]])
        reader = FrameReader(client.protocol, enterprise_id=1)
        wanted = [
            F.edge_state.in_(["CONNECTED", "DEGRADED"]),
            F.activation_state == "ACTIVATED",
            F.model_number.in_(["edge840", "edge3800"]),
            F.edge_name == "my-edge",
            F.edge_id.in_([100, 200]),
        ]
        frame = await reader.collect_edges(filters=reduce(and_, wanted))
        assert frame.meta is not None
        assert frame.meta.filters is not None
        assert frame.meta.filters.sent == wanted
        assert frame.meta.filters.local == []
        assert frame.meta.source.params["filters"] is not None

    @pytest.mark.anyio
    async def test_records_the_default_in_meta(self) -> None:
        client = _make_client([[_make_edge()]])
        frame = await FrameReader(client.protocol, enterprise_id=1).collect_edges()
        assert frame.meta is not None
        assert frame.meta.filters is not None
        assert frame.meta.filters.sent == [F.edge_state != "NEVER_ACTIVATED"]

    @pytest.mark.anyio
    async def test_a_named_edge_state_replaces_the_default(self) -> None:
        client = _make_client([[_make_edge()]])
        reader = FrameReader(client.protocol, enterprise_id=1)
        frame = await reader.collect_edges(filters=F.edge_state == "CONNECTED")
        assert frame.meta is not None
        assert frame.meta.filters is not None
        assert frame.meta.filters.sent == [F.edge_state == "CONNECTED"]

    @pytest.mark.anyio
    async def test_sort_is_sent_and_recorded(self) -> None:
        client = _make_client([[_make_edge()]])
        reader = FrameReader(client.protocol, enterprise_id=1)
        frame = await reader.collect_edges(sort=[S.edge_name.desc()])
        assert frame.meta is not None
        assert frame.meta.filters is not None
        assert frame.meta.filters.sort_sent == [S.edge_name.desc()]
        assert client.captured_requests[0].sort_by is not MISSING


class TestCollectEdgesEarlyTermination:
    @pytest.mark.anyio
    async def test_stops_at_max_items(self) -> None:
        page1 = [_make_edge(id_=i, name=f"e{i}") for i in range(5)]
        page2 = [_make_edge(id_=i, name=f"e{i}") for i in range(5, 10)]
        page3 = [_make_edge(id_=i, name=f"e{i}") for i in range(10, 15)]

        pages_yielded: list[int] = []
        client = _make_client([page1, page2, page3], on_page=pages_yielded.append)

        reader = FrameReader(client.protocol, enterprise_id=1)
        result = await reader.collect_edges(max_items=7)

        assert len(result) == 7
        assert len(pages_yielded) == 2

    @pytest.mark.anyio
    async def test_cut_short_says_so_and_closes_the_pages(self) -> None:
        page1 = [_make_edge(id_=i) for i in range(5)]
        page2 = [_make_edge(id_=i) for i in range(5, 10)]
        for cap in (3, 5):
            client = _make_client([page1, page2])
            reader = FrameReader(client.protocol, enterprise_id=1)
            result = await reader.collect_edges(max_items=cap)
            assert result.meta is not None
            assert f"truncated at max_items={cap}" in result.meta.warnings
            assert client.closed_early

    @pytest.mark.anyio
    async def test_not_cut_has_no_truncation_warning(self) -> None:
        client = _make_client([[_make_edge(id_=i) for i in range(5)]])
        reader = FrameReader(client.protocol, enterprise_id=1)
        for cap in (5, 6):
            result = await reader.collect_edges(max_items=cap)
            assert result.meta is not None
            assert not any("truncated" in w for w in result.meta.warnings)

    @pytest.mark.anyio
    async def test_exact_max_items(self) -> None:
        page = [_make_edge(id_=i) for i in range(5)]
        client = _make_client([page])
        reader = FrameReader(client.protocol, enterprise_id=1)
        result = await reader.collect_edges(max_items=5)
        assert len(result) == 5

    @pytest.mark.anyio
    async def test_fewer_than_max(self) -> None:
        page = [_make_edge(id_=i) for i in range(3)]
        client = _make_client([page])
        reader = FrameReader(client.protocol, enterprise_id=1)
        result = await reader.collect_edges(max_items=100)
        assert len(result) == 3


class TestCollectEdgesOutput:
    @pytest.mark.anyio
    async def test_returns_metric_frame_with_expected_columns(self) -> None:
        client = _make_client([[_make_edge()]])
        reader = FrameReader(client.protocol, enterprise_id=1)
        result = await reader.collect_edges()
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
        reader = FrameReader(client.protocol, enterprise_id=1)
        result = await reader.collect_edges()
        row = result.rows[0]
        assert row["edge_state"] == "CONNECTED"
        assert row["activation_state"] == "ACTIVATED"
        assert row["service_state"] == "IN_SERVICE"
        assert row["ha_state"] == "UNCONFIGURED"
        assert isinstance(row["edge_state"], str)

    @pytest.mark.anyio
    async def test_id_column_mapped(self) -> None:
        client = _make_client([[_make_edge(id_=42)]])
        reader = FrameReader(client.protocol, enterprise_id=1)
        result = await reader.collect_edges()
        assert result.rows[0]["edge_id"] == 42

    @pytest.mark.anyio
    async def test_chainable_with_frame_ops(self) -> None:
        edges = [
            _make_edge(id_=1, edge_state="CONNECTED"),
            _make_edge(id_=2, edge_state="OFFLINE"),
            _make_edge(id_=3, edge_state="CONNECTED"),
        ]
        client = _make_client([edges])
        reader = FrameReader(client.protocol, enterprise_id=1)
        result = await reader.collect_edges()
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
) -> Frame:
    client = _make_client([edges])
    return await FrameReader(
        client.protocol, enterprise_id=enterprise_id
    ).collect_edges()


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
        reader = FrameReader(client.protocol, enterprise_id=1)
        frame = await reader.collect_edges(filters=F.service_state == "OUT_OF_SERVICE")
        assert frame.to_polars()["edge_id"].to_list() == [2]
        meta = frame.meta
        assert meta is not None
        assert meta.filters is not None
        assert meta.filters.local == [F.service_state == "OUT_OF_SERVICE"]
        assert meta.filters.sent == [F.edge_state != "NEVER_ACTIVATED"]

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
        reader = FrameReader(client.protocol, enterprise_id=1)
        frame = await reader.collect_edges(filters=F.service_state == out, max_items=2)
        assert frame.to_polars()["edge_id"].to_list() == [2, 3]
        assert frame.meta is not None
        assert "truncated at max_items=2" in frame.meta.warnings
        assert client.captured_requests[0].limit == GetEnterpriseEdges.max_page_size

    @pytest.mark.anyio
    async def test_service_state_pages_at_max_not_max_items(self) -> None:
        client = _make_client([[_make_edge()]])
        reader = FrameReader(client.protocol, enterprise_id=1)
        _ = await reader.collect_edges(
            filters=F.service_state == "IN_SERVICE", max_items=5
        )
        assert client.captured_requests[0].limit == GetEnterpriseEdges.max_page_size

    @pytest.mark.anyio
    async def test_a_read_pyvelo_filters_is_made_once(self) -> None:
        client = MockVcoClient(edges=[_make_edge()])
        _ = await FrameReader(client, enterprise_id=1).collect_edges(
            filters=F.service_state == "IN_SERVICE", max_items=5
        )
        reads = [args for name, args in client.calls if name == "get_enterprise_edges"]
        assert len(reads) == 1
        request = cast("tuple[GetEnterpriseEdges, object, object, object]", reads[0])[0]
        assert "limit" not in request.model_fields_set

    @pytest.mark.anyio
    async def test_a_scan_budget_stop_warns_with_the_budget(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(paged_module, "COLLECT_SCAN_FACTOR", 2)
        inside = [_make_edge(id_=i) for i in range(10)]
        out = _make_edge(id_=99, service_state="OUT_OF_SERVICE")
        client = _make_client([inside, [out]])
        frame = await FrameReader(client.protocol, enterprise_id=1).collect_edges(
            filters=F.service_state == "OUT_OF_SERVICE", max_items=1
        )
        assert len(frame) == 0
        assert frame.meta is not None
        assert frame.meta.warnings == [scan_budget_warning(10)]
        assert frame.meta.filters is not None
        assert frame.meta.filters.truncated_reason == "scan_budget"

    @pytest.mark.anyio
    async def test_refuses_a_partial_client_sort(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(paged_module, "FILTERED_SCAN_BUDGET", 5)
        client = _make_client(
            [[_make_edge(id_=i) for i in range(5)], [_make_edge(id_=9)]]
        )
        reader = FrameReader(client.protocol, enterprise_id=1)
        with pytest.raises(VcoScanBudgetError):
            _ = await reader.collect_edges(
                filters=F.service_state == "IN_SERVICE",
                sort=[S.service_state.asc()],
            )

    @pytest.mark.anyio
    async def test_sorts_here_what_the_vco_cannot(self) -> None:
        client = _make_client(
            [[_make_edge(id_=1), _make_edge(id_=2, service_state="OUT_OF_SERVICE")]]
        )
        frame = await FrameReader(client.protocol, enterprise_id=1).collect_edges(
            sort=[S.service_state.desc()]
        )
        assert frame.to_polars()["edge_id"].to_list() == [2, 1]
        assert frame.meta is not None
        assert frame.meta.filters is not None
        assert frame.meta.filters.sort_local == [S.service_state.desc()]
        assert client.captured_requests[0].limit == GetEnterpriseEdges.max_page_size

    @pytest.mark.anyio
    async def test_enterprise_id_from_rows_when_reader_has_none(self) -> None:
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
        back = Frame.read_parquet(path)
        assert back.to_polars().equals(frame.to_polars())
        assert back.to_polars().schema == frame.to_polars().schema
        assert back.meta == frame.meta


@pytest.mark.anyio
async def test_collect_edges_display_names() -> None:
    client = _make_client([[_make_edge()]])
    frame = await FrameReader(client.protocol, enterprise_id=1).collect_edges()
    check_golden("collect_edges", frame)


def _wire_edge(id_: int) -> dict[str, object]:
    return {"id": id_, "name": f"e{id_}", "enterpriseId": 1}


def _wire_profiled(id_: int, *, with_name: bool) -> dict[str, object]:
    profile: dict[str, object] = {"id": 100 + id_ % 2}
    if with_name:
        profile["name"] = f"profile-{id_ % 2}"
    return {"id": id_, "configuration": {"enterprise": profile, "operator": None}}


def _vco(
    edge_ids: list[int],
    profiled: set[int],
    sent: list[JsonObject],
    *,
    failing_edge_list: int | None = None,
    unnamed: Collection[int] = (),
) -> Callable[[httpx2.Request], httpx2.Response]:
    def handle(request: httpx2.Request) -> httpx2.Response:
        body = parse_json_object(request.content)
        sent.append(body)
        params = body["params"]
        assert isinstance(params, dict)
        if body["method"] == "enterprise/getEnterpriseEdges":
            data = [_wire_edge(i) for i in edge_ids]
        elif len(_edge_list_params(sent)) - 1 == failing_edge_list:
            error = {"code": -32603, "message": "internal error"}
            reply = {"jsonrpc": "2.0", "id": body["id"], "error": error}
            return httpx2.Response(200, content=json.dumps(reply))
        else:
            named = params["edgeIds"]
            assert isinstance(named, list)
            data = [
                _wire_profiled(i, with_name=i not in unnamed)
                for i in sorted(profiled)
                if i in named
            ]
        page = {"metadata": {"more": False}, "data": data}
        reply = {"jsonrpc": "2.0", "id": body["id"], "result": page}
        return httpx2.Response(200, content=json.dumps(reply))

    return handle


async def _read(
    mock_vco_client: MockVcoClientFactory,
    edge_ids: list[int],
    profiled: set[int],
    *,
    with_profile: bool,
    max_items: int = 10_000,
) -> tuple[Frame, list[JsonObject]]:
    sent: list[JsonObject] = []
    client = await mock_vco_client(_vco(edge_ids, profiled, sent))
    reader = FrameReader(client, enterprise_id=1)
    frame = await reader.collect_edges(with_profile=with_profile, max_items=max_items)
    return frame, sent


def _edge_list_params(sent: list[JsonObject]) -> list[JsonObject]:
    found: list[JsonObject] = []
    for body in sent:
        params = body["params"]
        if body["method"] == "enterprise/getEnterpriseEdgeList":
            assert isinstance(params, dict)
            found.append(params)
    return found


class TestCollectEdgesProfile:
    @pytest.mark.anyio
    async def test_without_it_one_edge_read_and_no_profile_columns(
        self, mock_vco_client: MockVcoClientFactory
    ) -> None:
        frame, sent = await _read(mock_vco_client, [1, 2], {1, 2}, with_profile=False)
        assert [b["method"] for b in sent] == ["enterprise/getEnterpriseEdges"]
        assert sent[0]["params"] == {
            "enterpriseId": 1,
            "with": ["site"],
            "limit": GetEnterpriseEdges.max_page_size,
            "fieldsNeeded": [str(f) for f in _inventory.EDGE_FIELDS],
            "filters": {
                "field": "edgeState",
                "operator": "isNot",
                "value": "NEVER_ACTIVATED",
            },
            "_filterSpec": True,
        }
        assert not {"profile_id", "profile_name"} & set(frame.columns)
        assert frame.meta is not None
        assert frame.meta.source.params["with_profile"] is False

    @pytest.mark.anyio
    async def test_adds_each_edges_profile_from_the_edge_list(
        self, mock_vco_client: MockVcoClientFactory
    ) -> None:
        frame, sent = await _read(mock_vco_client, [1, 2], {1, 2}, with_profile=True)
        assert _edge_list_params(sent) == [
            {
                "enterpriseId": 1,
                "with": ["configuration"],
                "edgeIds": [1, 2],
                "limit": 200,
                "sortBy": [{"type": "ASC", "attribute": "id"}],
                "_filterSpec": True,
            }
        ]
        assert frame.columns[-2:] == ["profile_id", "profile_name"]
        assert [
            (r["edge_id"], r["profile_id"], r["profile_name"]) for r in frame.rows
        ] == [
            (1, 101, "profile-1"),
            (2, 100, "profile-0"),
        ]
        meta = frame.meta
        assert meta is not None
        assert meta.warnings == []
        assert meta.source.params["with_profile"] is True
        for name in ("profile_id", "profile_name"):
            assert meta.column(name).refers_to == "profile"

    @pytest.mark.anyio
    async def test_an_edge_the_edge_list_omits_has_nulls_and_a_warning(
        self, mock_vco_client: MockVcoClientFactory
    ) -> None:
        frame, _ = await _read(mock_vco_client, [1, 2, 3], {2}, with_profile=True)
        rows = {r["edge_id"]: r for r in frame.rows}
        assert rows[2]["profile_id"] == 100
        for edge_id in (1, 3):
            assert rows[edge_id]["profile_id"] is None
            assert rows[edge_id]["profile_name"] is None
        assert frame.meta is not None
        assert frame.meta.warnings == [profile_warning(2)]

    @pytest.mark.anyio
    async def test_a_profile_without_a_name_counts_as_missing(
        self, mock_vco_client: MockVcoClientFactory
    ) -> None:
        handler = _vco([1, 2], {1, 2}, [], unnamed={1})
        reader = FrameReader(await mock_vco_client(handler), enterprise_id=1)
        frame = await reader.collect_edges(with_profile=True)
        rows = {r["edge_id"]: r for r in frame.rows}
        assert (rows[1]["profile_id"], rows[1]["profile_name"]) == (None, None)
        assert (rows[2]["profile_id"], rows[2]["profile_name"]) == (100, "profile-0")
        assert frame.meta is not None
        assert frame.meta.warnings == [profile_warning(1)]

    @pytest.mark.anyio
    async def test_names_at_most_200_edges_a_request(
        self, mock_vco_client: MockVcoClientFactory
    ) -> None:
        edge_ids = list(range(1, 451))
        frame, sent = await _read(
            mock_vco_client, edge_ids, set(edge_ids), with_profile=True
        )
        named = [p["edgeIds"] for p in _edge_list_params(sent)]
        assert named == [edge_ids[:200], edge_ids[200:400], edge_ids[400:]]
        assert frame.to_polars()["profile_id"].null_count() == 0

    @pytest.mark.anyio
    async def test_no_edges_no_edge_list_read(
        self, mock_vco_client: MockVcoClientFactory
    ) -> None:
        frame, sent = await _read(mock_vco_client, [], set(), with_profile=True)
        assert [b["method"] for b in sent] == ["enterprise/getEnterpriseEdges"]
        assert len(frame) == 0
        assert frame.columns[-2:] == ["profile_id", "profile_name"]

    @pytest.mark.anyio
    async def test_one_missing_edge_is_named_in_the_singular(
        self, mock_vco_client: MockVcoClientFactory
    ) -> None:
        frame, _ = await _read(mock_vco_client, [1, 2], {2}, with_profile=True)
        assert frame.meta is not None
        assert frame.meta.warnings == [profile_warning(1)]
        assert profile_warning(1).startswith("1 edge got")

    @pytest.mark.anyio
    async def test_reads_the_profiles_of_the_kept_edges_only(
        self, mock_vco_client: MockVcoClientFactory
    ) -> None:
        frame, sent = await _read(
            mock_vco_client, [1, 2, 3], {1, 2, 3}, with_profile=True, max_items=2
        )
        assert [p["edgeIds"] for p in _edge_list_params(sent)] == [[1, 2]]
        assert frame.to_polars()["profile_id"].to_list() == [101, 100]

    @pytest.mark.anyio
    async def test_a_failed_profile_request_fails_the_read(
        self, mock_vco_client: MockVcoClientFactory
    ) -> None:
        edge_ids = list(range(1, 251))
        sent: list[JsonObject] = []
        handler = _vco(edge_ids, set(edge_ids), sent, failing_edge_list=1)
        reader = FrameReader(await mock_vco_client(handler), enterprise_id=1)
        with pytest.raises(VcoOperationError):
            _ = await reader.collect_edges(with_profile=True)
        assert len(_edge_list_params(sent)) == 2
