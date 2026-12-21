import json
import uuid
from collections.abc import Callable, Mapping
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import NamedTuple

import httpx2
import pytest
from pyvelo.client.enums.metrics import (
    FirewallIdpsViewBy,
    FirewallMaliciousIpViewBy,
    FirewallUrlCategoryViewBy,
    FirewallUrlReputationViewBy,
)
from pyvelo.client.groups.configuration import ConfigurationGroup
from pyvelo.client.groups.enterprise import EnterpriseGroup
from pyvelo.client.groups.event import EventGroup
from pyvelo.client.groups.metrics import MetricsGroup
from pyvelo.client.groups.monitoring import MonitoringGroup
from pyvelo.core import ApiInterval
from pyvelo.frames._names import NameLookup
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
    "get_aggregate_link_series": {
        "interval": INTERVAL,
        "bucket": timedelta(hours=6),
    },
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
LOOKUP_METHODS: Mapping[NameLookup, str] = {
    "edges_links": EnterpriseGroup.get_enterprise_edges.method,
    "apps": ConfigurationGroup.get_applications.method,
    "segments": EnterpriseGroup.get_enterprise_network_segments.method,
}


class Case(NamedTuple):
    arguments: dict[str, object]
    replies: Mapping[str, object]


def _variant_arguments(decl: AnyReadDecl) -> list[dict[str, object]]:
    match decl.variants_by:
        case None:
            return [{}]
        case ByPresence(argument=name):
            return [{name: None}, {name: 1}]
        case ByValue(argument=name):
            return [{name: v} for v in decl.variants]


PAGE: dict[str, object] = {"metadata": {"more": False}, "data": []}
EDGE_ROW: dict[str, object] = {
    **PAGE,
    "data": [{"id": 1, "name": "e1", "enterpriseId": 1}],
}
CATALOG: dict[str, object] = {
    "applications": [],
    "applicationClasses": [],
    "applicationClassToApplication": {},
    "applicationToApplicationClass": {},
}
REPLIES: Mapping[str, object] = {
    EnterpriseGroup.get_enterprise_edges.method: PAGE,
    EnterpriseGroup.get_enterprise_edge_list.method: PAGE,
    EventGroup.get_enterprise_events.method: PAGE,
    "event/getEnterpriseEvents": {**PAGE, "metadata": {"more": False, "limit": 2048}},
    MonitoringGroup.get_link_degradation_details.method: PAGE,
    ConfigurationGroup.get_applications.method: {
        "all": CATALOG,
        "routable": CATALOG,
    },
    MetricsGroup.get_edge_status_metrics.method: {},
    MetricsGroup.get_edge_status_series.method: {},
    MetricsGroup.get_gateway_status_metrics.method: {},
    MetricsGroup.get_gateway_status_series.method: {},
    MetricsGroup.get_enterprise_firewall_edge_count_metrics.method: {},
    MonitoringGroup.get_link_insights_overview.method: {},
    MonitoringGroup.get_link_degradation_summary.method: {},
    MonitoringGroup.get_link_flap_summary.method: {},
    EnterpriseGroup.get_enterprise.method: {
        "id": 1,
        "created": "2020-01-01T00:00:00.000Z",
        "name": "test",
        "logicalId": str(uuid.UUID(int=9)),
    },
}
EDGES_WITH_PROFILE: Mapping[str, object] = {
    **REPLIES,
    EnterpriseGroup.get_enterprise_edges.method: EDGE_ROW,
}
FLAG_CASES: Mapping[str, tuple[Case, ...]] = {
    "collect_edges": (Case({"with_profile": True}, EDGES_WITH_PROFILE),),
}


def _cases(name: str, decl: AnyReadDecl) -> list[Case]:
    cases: list[Case] = []
    for variant in _variant_arguments(decl):
        arguments = ARGUMENTS[name] | variant
        type_ = arguments.get("type_")
        if name == "get_edge_firewall_metrics" and isinstance(type_, str):
            arguments["view_by"] = EDGE_FIREWALL_VIEW[type_]
        cases.append(Case(arguments, REPLIES))
    flagged = (
        Case(ARGUMENTS[name] | case.arguments, case.replies)
        for case in FLAG_CASES.get(name, ())
    )
    return [*cases, *flagged]


def _recording(
    methods: list[str], replies: Mapping[str, object]
) -> Callable[[httpx2.Request], httpx2.Response]:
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


@pytest.mark.parametrize("name", sorted(READS))
async def test_a_read_calls_exactly_the_vco_methods_it_declares(
    mock_vco_client: MockVcoClientFactory, name: str
) -> None:
    decl = READS[name]
    own = set(decl.calls.methods)
    lookups = {LOOKUP_METHODS[lookup.names] for lookup in decl.lookups}
    called: set[str] = set()
    for case in _cases(name, decl):
        methods: list[str] = []
        client = await mock_vco_client(_recording(methods, case.replies))
        _ = await getattr(FrameReader(client, enterprise_id=1), name)(**case.arguments)
        sent = set(methods) - lookups
        assert sent <= own, case.arguments
        assert sent, case.arguments
        called |= sent
    assert called == own
