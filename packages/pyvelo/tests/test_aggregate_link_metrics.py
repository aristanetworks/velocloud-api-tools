"""Real protocol regressions for bulk-link scope, identity and coverage."""

from typing import cast
from uuid import UUID

import httpx2
import pytest
from pyvelo.client.enums.metrics import AggregateEdgeLinkMetric
from pyvelo.client.exceptions import VcoOperationError
from pyvelo.core import ApiInterval, PaginatedVcoModel, VcoModel
from pyvelo.frames import Frame, FrameReader
from pyvelo.frames.meta import INTERVAL_AS_REQUESTED, Vantage
from pyvelo.testing import MockVcoClientFactory

from ._type_support import JsonObject, parse_json_object

INTERVAL = ApiInterval.model_validate({"start": 1000, "end": 2000})


@pytest.mark.parametrize("enterprise_id", [None, 0, 42])
async def test_scope_metrics_and_nested_identity_survive_mapping(
    mock_vco_client: MockVcoClientFactory, enterprise_id: int | None
) -> None:
    calls: list[JsonObject] = []
    item: JsonObject = {
        "linkId": 11,
        "name": "other",
        "bytesRx": 0,
        "p1BytesRx": 7,
        "link": {
            "enterpriseId": enterprise_id,
            "enterpriseName": "Tenant",
            "edgeId": 2,
            "edgeName": "Edge",
            "internalId": "wan-1",
            "linkId": 11,
            "edgeState": "CONNECTED",
            "isp": None,
        },
    }

    def handle(request: httpx2.Request) -> httpx2.Response:
        body = parse_json_object(request.content)
        calls.append(body)
        assert body["method"] == "monitoring/getAggregateEdgeLinkMetrics"
        params = cast("JsonObject", body["params"])
        assert "enterpriseId" not in params
        if enterprise_id is None:
            assert "enterprises" not in params
        else:
            assert params["enterprises"] == [enterprise_id]
        assert params["metrics"] == ["bytesRx", "p1BytesRx"]
        return httpx2.Response(200, json={"result": [item]})

    client = await mock_vco_client(handle)
    frame = await FrameReader(
        client, enterprise_id=enterprise_id
    ).get_aggregate_link_metrics(
        INTERVAL,
        metrics=[AggregateEdgeLinkMetric.BYTES_RX, AggregateEdgeLinkMetric.P1_BYTES_RX],
    )
    assert len(calls) == 1
    row = frame.rows[0]
    assert row["link_name"] == "other"
    assert row["enterprise_id"] == enterprise_id
    assert row["edge_id"] == 2
    assert row["link_internal_id"] == "wan-1"
    assert row["p1_bytes_rx"] == 7
    assert row["bytes_rx"] == 0
    assert row["edge_state"] == "CONNECTED"
    assert row["isp"] is None


async def _aggregate(
    mock_vco_client: MockVcoClientFactory,
    items: list[JsonObject],
    enterprise_id: int | None = None,
    metrics: list[AggregateEdgeLinkMetric] | None = None,
) -> Frame:
    client = await mock_vco_client(
        lambda _: httpx2.Response(200, json={"result": items})
    )
    return await FrameReader(
        client, enterprise_id=enterprise_id
    ).get_aggregate_link_metrics(INTERVAL, metrics=metrics)


async def test_aggregate_columns_replace_link_and_details(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    frame = await _aggregate(
        mock_vco_client,
        [
            {
                "linkId": 1,
                "state": "STABLE",
                "link": {
                    "edgeName": "E",
                    "edgeState": "CONNECTED",
                    "linkState": "DISCONNECTED",
                },
            }
        ],
    )
    assert "link" not in frame.columns
    assert "details" not in frame.columns
    assert frame.columns[:12] == [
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
    ]
    row = frame.rows[0]
    assert row["edge_name"] == "E"
    assert row["edge_state"] == "CONNECTED"
    assert row["link_state"] == "DISCONNECTED"
    assert row["state"] == "STABLE"
    meta = frame.meta
    assert meta is not None
    assert (meta.kind, meta.entity) == ("totals", "link")
    assert meta.others is None


async def test_aggregate_rows_from_two_enterprises_keep_their_ids(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    frame = await _aggregate(
        mock_vco_client,
        [
            {"linkId": 1, "link": {"enterpriseId": 42, "edgeId": 2}},
            {"linkId": 1, "link": {"enterpriseId": 84, "edgeId": 3}},
        ],
    )
    assert [(r["enterprise_id"], r["edge_id"], r["link_id"]) for r in frame.rows] == [
        (42, 2, 1),
        (84, 3, 1),
    ]
    meta = frame.meta
    assert meta is not None
    assert meta.enterprise_id is None


async def test_aggregate_vantage_is_per_row(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    frame = await _aggregate(mock_vco_client, [{"linkId": 1}], enterprise_id=42)
    meta = frame.meta
    assert meta is not None
    assert meta.vantage == Vantage(entity="edge", column="edge_id")
    assert meta.enterprise_id == 42
    assert meta.warnings == [INTERVAL_AS_REQUESTED]
    assert meta.source is not None
    assert meta.source.method == "get_aggregate_link_metrics"


async def test_aggregate_empty_and_full_same_schema(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    empty = await _aggregate(mock_vco_client, [])
    full = await _aggregate(
        mock_vco_client,
        [{"linkId": 1, "bytesRx": 5, "link": {"edgeState": "CONNECTED"}}],
    )
    assert len(empty) == 0
    assert empty.to_polars().schema == full.to_polars().schema
    assert empty.columns == full.columns


async def test_aggregate_link_name_falls_back_to_name_then_logical_id(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    frame = await _aggregate(
        mock_vco_client,
        [
            {"linkId": 1, "name": "N", "link": {"displayName": "D"}},
            {"linkId": 2, "name": "N", "link": {"linkLogicalId": "L"}},
            {"linkId": 3, "link": {"linkLogicalId": "L"}},
        ],
    )
    assert [r["link_name"] for r in frame.rows] == ["D", "N", "L"]


async def test_aggregate_link_logical_id_prefers_item_value(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    frame = await _aggregate(
        mock_vco_client,
        [{"linkId": 1, "linkLogicalId": "T", "link": {"linkLogicalId": "N"}}],
    )
    assert frame.rows[0]["link_logical_id"] == "T"


async def test_missing_identity_and_duplicate_link_ids_are_not_invented_or_dropped(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    frame = await _aggregate(
        mock_vco_client,
        [
            {"linkId": 11, "name": "WAN", "link": {"enterpriseId": 42, "edgeId": 2}},
            {"linkId": 11, "name": "WAN", "link": {"enterpriseId": 84, "edgeId": 3}},
            {"name": "WAN", "link": {"linkId": 12}},
            {"linkId": 13},
        ],
    )
    rows = frame.rows
    assert len(rows) == 4
    assert [(r["enterprise_id"], r["edge_id"]) for r in rows[:2]] == [(42, 2), (84, 3)]
    assert rows[2]["link_id"] == 12
    assert rows[2]["enterprise_id"] is None
    assert rows[3]["edge_id"] is None


async def test_scoped_rows_without_an_enterprise_take_the_scope(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    frame = await _aggregate(
        mock_vco_client, [{"linkId": 1, "link": {"edgeId": 2}}], enterprise_id=42
    )
    assert frame.rows[0]["enterprise_id"] == 42


async def test_aggregate_edge_logical_id_prefers_item_value(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    item_id, nested_id = str(UUID(int=1)), str(UUID(int=2))
    frame = await _aggregate(
        mock_vco_client,
        [
            {
                "linkId": 1,
                "edgeLogicalId": item_id,
                "link": {"edgeLogicalId": nested_id},
            },
            {"linkId": 2, "link": {"edgeLogicalId": nested_id}},
        ],
    )
    assert [r["edge_logical_id"] for r in frame.rows] == [item_id, nested_id]


@pytest.mark.parametrize(
    ("item", "error"),
    [
        ({"linkId": 1, "link": {"enterpriseId": 84}}, "another enterprise"),
        ({"linkId": 1, "link": {"linkId": 2}}, "identifiers conflict"),
    ],
)
async def test_conflicting_scope_and_identity_fail(
    mock_vco_client: MockVcoClientFactory, item: JsonObject, error: str
) -> None:
    client = await mock_vco_client(
        lambda _: httpx2.Response(200, json={"result": [item]})
    )
    with pytest.raises(VcoOperationError, match=error):
        _ = await FrameReader(client, enterprise_id=42).get_aggregate_link_metrics(
            INTERVAL
        )


@pytest.mark.parametrize("more", [False, True])
async def test_terminal_envelope_supported_and_partial_envelope_rejected(
    mock_vco_client: MockVcoClientFactory, *, more: bool
) -> None:
    calls: list[httpx2.Request] = []

    def handle(request: httpx2.Request) -> httpx2.Response:
        calls.append(request)
        return httpx2.Response(
            200,
            json={
                "result": {
                    "data": [{"linkId": 1}],
                    "metaData": {
                        "more": more,
                        "nextPageLink": "cursor" if more else None,
                    },
                }
            },
        )

    client = await mock_vco_client(handle)
    reader = FrameReader(client, enterprise_id=42)
    if more:
        with pytest.raises(VcoOperationError, match="pagination is unsupported"):
            _ = await reader.get_aggregate_link_metrics(INTERVAL)
    else:
        assert len(await reader.get_aggregate_link_metrics(INTERVAL)) == 1
    assert len(calls) == 1


async def test_empty_results_keep_explicit_identity_schema(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    client = await mock_vco_client(lambda _: httpx2.Response(200, json={"result": []}))
    frame = await FrameReader(client, enterprise_id=42).get_aggregate_link_metrics(
        INTERVAL
    )
    assert len(frame) == 0
    assert {"enterprise_id", "edge_id", "link_internal_id"} <= set(frame.columns)


async def test_paginated_list_rejects_missing_continuation_cursor(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    calls: list[httpx2.Request] = []

    class Request(PaginatedVcoModel):
        pass

    class Item(VcoModel):
        value: int

    def handle(request: httpx2.Request) -> httpx2.Response:
        calls.append(request)
        return httpx2.Response(
            200,
            json={"result": {"data": [{"value": 1}], "metaData": {"more": True}}},
        )

    client = await mock_vco_client(handle)
    with pytest.raises(VcoOperationError, match="omitted its continuation cursor"):
        _ = await client.paged("test/list", Request(), Item)
    assert len(calls) == 1
