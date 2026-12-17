import contextlib
import json
import uuid
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Any

import httpx2
import pytest
from pydantic import ValidationError
from pyvelo.client.enums.metrics import (
    FirewallIdpsViewBy,
    FirewallMaliciousIpViewBy,
    FirewallUrlCategoryViewBy,
    FirewallUrlReputationViewBy,
)
from pyvelo.client.operations import vco_method_of
from pyvelo.client.protocol import VcoClientProtocol
from pyvelo.core import ApiInterval
from pyvelo.frames.declarations import AnyReadDecl, ByPresence, ByValue
from pyvelo.frames.enums import FirewallType
from pyvelo.frames.reader import READS, FrameReader
from pyvelo.testing import MockVcoClientFactory

INTERVAL = ApiInterval(
    start=datetime(2026, 1, 1, tzinfo=UTC), end=datetime(2026, 1, 2, tzinfo=UTC)
)
EDGE_FIREWALL_VIEW: dict[str, StrEnum] = {
    FirewallType.IDPS: FirewallIdpsViewBy.SIGNATURE_NAME,
    FirewallType.MALICIOUS_IP: next(iter(FirewallMaliciousIpViewBy)),
    FirewallType.URL_CATEGORY: next(iter(FirewallUrlCategoryViewBy)),
    FirewallType.URL_REPUTATION: next(iter(FirewallUrlReputationViewBy)),
}
ARGUMENTS: dict[str, dict[str, object]] = {
    "get_edge_flow_metrics": {"edge_id": 1, "interval": INTERVAL},
    "get_edge_flow_series": {"edge_id": 1, "interval": INTERVAL},
    "get_enterprise_flow_metrics": {"interval": INTERVAL},
    "get_edge_link_metrics": {"edge_id": 1, "interval": INTERVAL},
    "get_edge_link_series": {"edge_id": 1, "interval": INTERVAL},
    "get_aggregate_link_metrics": {"interval": INTERVAL},
    "get_edge_interface_metrics": {"edge_id": 1, "interval": INTERVAL},
    "get_edge_interface_series": {"edge_id": 1, "interval": INTERVAL},
    "get_edge_path_metrics": {
        "edge_id": 1,
        "interval": INTERVAL,
        "peer_logical_id": uuid.UUID(int=1),
    },
    "get_edge_path_series": {
        "edge_id": 1,
        "interval": INTERVAL,
        "peer_logical_id": uuid.UUID(int=1),
        "paths": [],
    },
    "get_nsd_tunnel_metrics": {
        "nsd_logical_id": uuid.UUID(int=2),
        "interval": INTERVAL,
    },
    "get_edge_firewall_metrics": {"edge_id": 1, "interval": INTERVAL},
    "get_edge_firewall_series": {"edge_id": 1, "interval": INTERVAL, "max_samples": 4},
    "get_enterprise_firewall_metrics": {"interval": INTERVAL},
    "get_edge_health_metrics": {"edge_id": 1, "interval": INTERVAL},
    "get_edge_health_series": {"edge_id": 1, "interval": INTERVAL},
    "get_gateway_health_metrics": {"gateway_id": 3, "interval": INTERVAL},
    "get_gateway_health_series": {"gateway_id": 3, "interval": INTERVAL},
    "get_edge_qoe_series": {"edge_id": 1, "interval": INTERVAL},
    "get_nni_metrics": {"interval": INTERVAL},
    "get_nni_series": {"interval": INTERVAL},
    "collect_events": {"interval": INTERVAL},
    "collect_firewall_logs": {"interval": INTERVAL},
    "collect_edges": {},
    "collect_links": {},
    "get_link_insights_overview": {"interval": INTERVAL},
    "get_link_degradation_summary": {"interval": INTERVAL},
    "get_link_flap_summary": {"interval": INTERVAL},
    "get_link_degradation_series": {
        "interval": INTERVAL,
        "bucket": timedelta(hours=6),
    },
    "get_link_flap_series": {"interval": INTERVAL, "bucket": timedelta(hours=6)},
    "collect_link_degradation_details": {"interval": INTERVAL},
}
LOOKUP_METHODS = frozenset(
    vco_method_of(operation)
    for operation in (
        VcoClientProtocol.get_enterprise_edges,
        VcoClientProtocol.get_applications,
        VcoClientProtocol.get_enterprise_network_segments,
    )
)


def _variant_arguments(decl: AnyReadDecl) -> list[dict[str, object]]:
    match decl.variants_by:
        case None:
            return [{}]
        case ByPresence(argument=name):
            return [{name: None}, {name: 1}]
        case ByValue(argument=name):
            return [{name: v} for v in decl.variants]


def _cases() -> list[tuple[str, dict[str, object]]]:
    cases: list[tuple[str, dict[str, object]]] = []
    for name, decl in READS.items():
        for variant in _variant_arguments(decl):
            arguments = ARGUMENTS[name] | variant
            type_ = arguments.get("type_")
            if name == "get_edge_firewall_metrics" and isinstance(type_, str):
                arguments["view_by"] = EDGE_FIREWALL_VIEW[type_]
            cases.append((name, arguments))
    return cases


PAGE: dict[str, object] = {"metadata": {"more": False}, "data": []}
REPLIES: dict[str, object] = {
    "enterprise/getEnterpriseEdges": PAGE,
    "event/getEnterpriseEventsList": PAGE,
    "monitoring/getLinkDegradationDetails": PAGE,
    "enterprise/getEnterprise": {
        "id": 1,
        "created": "2020-01-01T00:00:00.000Z",
        "name": "test",
        "logicalId": str(uuid.UUID(int=9)),
    },
}


def _empty_reply(methods: list[str], replies: Mapping[str, object] = REPLIES) -> Any:
    def handler(request: httpx2.Request) -> httpx2.Response:
        if not request.content:
            methods.append(f"search/{request.url.path.rsplit('/', 1)[-1]}")
            meta = {"limit": 1, "more": False}
            return httpx2.Response(200, json={"count": 0, "data": [], "metaData": meta})
        body = json.loads(request.content)
        methods.append(body["method"])
        result = replies.get(body["method"], [])
        reply = {"jsonrpc": "2.0", "id": body.get("id"), "result": result}
        return httpx2.Response(200, json=reply)

    return handler


@pytest.mark.parametrize(("name", "arguments"), _cases(), ids=str)
async def test_a_read_calls_only_the_vco_methods_it_declares(
    mock_vco_client: MockVcoClientFactory, name: str, arguments: dict[str, object]
) -> None:
    methods: list[str] = []
    reader = FrameReader(await mock_vco_client(_empty_reply(methods)), enterprise_id=1)
    with contextlib.suppress(ValidationError):
        _ = await getattr(reader, name)(**arguments)
    own = set(READS[name].calls.methods)
    assert set(methods) <= own | LOOKUP_METHODS
    assert own & set(methods)


async def test_collect_edges_with_profile_calls_both_declared_methods(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    methods: list[str] = []
    edges = {**PAGE, "data": [{"id": 1, "name": "e1", "enterpriseId": 1}]}
    replies = {
        **REPLIES,
        "enterprise/getEnterpriseEdges": edges,
        "enterprise/getEnterpriseEdgeList": PAGE,
    }
    client = await mock_vco_client(_empty_reply(methods, replies))
    _ = await FrameReader(client, enterprise_id=1).collect_edges(with_profile=True)
    assert set(methods) == set(READS["collect_edges"].calls.methods)
