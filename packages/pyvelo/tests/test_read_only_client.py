import inspect
import re
import uuid
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx2
import pytest
import pyvelo
from pyvelo import frames as frames_package
from pyvelo.client import VcoClient, VcoReadOnlyError
from pyvelo.client import operations as operations_package
from pyvelo.client.enums.metrics import BasicMetricViewBy
from pyvelo.client.enums.monitoring import DegradationViewBy
from pyvelo.client.method_classes import READ_METHODS, WRITE_METHODS, is_read
from pyvelo.client.schemas.configuration import (
    ConfigurationModuleUpdate,
    UpdateConfigurationModule,
)
from pyvelo.client.schemas.metrics import LinkPair
from pyvelo.client.schemas.monitoring import GetEnterpriseEdgeLinkStatus
from pyvelo.core import ApiInterval, VcoModel
from pyvelo.frames import FrameReader
from pyvelo.frames.enums import EnterpriseFirewallType, FirewallType, FlowGroupBy
from pyvelo.testing import make_transport, mock_vco_client_factory

from ._type_support import MockVcoClientFactory, parse_json_object

_INTERVAL = ApiInterval(start=datetime(2026, 1, 1, tzinfo=UTC))
_CLOSED = ApiInterval(
    start=datetime(2026, 1, 1, tzinfo=UTC), end=datetime(2026, 1, 8, tzinfo=UTC)
)
_LOGICAL_ID = uuid.UUID("00000000-0000-0000-0000-000000000001")
_FIREWALL_VIEW_BY = {
    FirewallType.IDPS: "signatureName",
    FirewallType.MALICIOUS_IP: "action",
    FirewallType.URL_CATEGORY: "action",
    FirewallType.URL_REPUTATION: "domainName",
}
_METHOD_PATTERN = re.compile(r'"(?!application/)([a-zA-Z]+/[a-zA-Z0-9]+)"')
_PORTAL_CALL = re.compile(r"\.portal\w*\(")


class _Empty(VcoModel):
    pass


def _recording_handler(
    sent: list[str], result: object
) -> Callable[[httpx2.Request], httpx2.Response]:
    def handler(request: httpx2.Request) -> httpx2.Response:
        method = parse_json_object(request.content)["method"]
        assert isinstance(method, str)
        sent.append(method)
        return httpx2.Response(200, json={"jsonrpc": "2.0", "id": 1, "result": result})

    return handler


def _read_only_client(sent: list[str], result: object) -> VcoClient:
    return VcoClient(
        "test.velocloud.net",
        "test-token",
        read_only=True,
        transport=make_transport(_recording_handler(sent, result)),
    )


async def test_write_is_refused_before_the_transport_sees_it() -> None:
    sent: list[str] = []
    client = _read_only_client(sent, {"rows": 1})
    request = UpdateConfigurationModule(
        configuration_module_id=1,
        update=ConfigurationModuleUpdate(data={"segments": []}),
    )

    with pytest.raises(VcoReadOnlyError) as caught:
        _ = await client.update_configuration_module(request)

    assert caught.value.method == "configuration/updateConfigurationModule"
    assert str(caught.value) == (
        "read-only client refused configuration/updateConfigurationModule: it can "
        "change VCO state; build the client with read_only=False to send it"
    )
    assert sent == []


async def test_read_passes() -> None:
    sent: list[str] = []
    client = _read_only_client(sent, [])

    _ = await client.get_enterprise_edge_link_status(GetEnterpriseEdgeLinkStatus())

    assert sent == ["monitoring/getEnterpriseEdgeLinkStatus"]


async def test_unknown_method_counts_as_write() -> None:
    sent: list[str] = []
    client = _read_only_client(sent, {})

    with pytest.raises(VcoReadOnlyError) as caught:
        _ = await client.portal("made/upMethod", _Empty(), _Empty)

    assert caught.value.method == "made/upMethod"
    assert not is_read("made/upMethod")
    assert sent == []


async def test_list_portal_methods_refuse_writes() -> None:
    sent: list[str] = []
    client = _read_only_client(sent, [])

    with pytest.raises(VcoReadOnlyError):
        _ = await client.portal_list("enterprise/deleteObjectGroup", _Empty(), _Empty)

    assert sent == []


async def test_read_only_flag_is_exposed(
    mock_vco_client: MockVcoClientFactory,
) -> None:
    sent: list[str] = []
    default = VcoClient(
        "test.velocloud.net",
        "test-token",
        transport=make_transport(_recording_handler(sent, {})),
    )
    from_factory = await mock_vco_client_factory()(
        _recording_handler(sent, {}), read_only=True
    )
    from_fixture = await mock_vco_client(_recording_handler(sent, {}))

    assert _read_only_client(sent, {}).read_only is True
    assert from_factory.read_only is True
    assert default.read_only is False
    assert from_fixture.read_only is False


def _method_sources() -> set[Path]:
    src = Path(next(iter(pyvelo.__path__)))
    callers = {
        path
        for path in src.rglob("*.py")
        if _PORTAL_CALL.search(path.read_text(encoding="utf-8"))
    }
    return {
        *Path(next(iter(operations_package.__path__))).glob("*.py"),
        *Path(next(iter(frames_package.__path__))).glob("*.py"),
        *callers,
    }


def test_read_and_write_lists_are_disjoint_and_cover_every_method_in_pyvelo() -> None:
    sources = _method_sources()
    used = {
        method
        for path in sources
        for method in _METHOD_PATTERN.findall(path.read_text(encoding="utf-8"))
    }

    assert {p.name for p in sources} >= {"reader.py", "_link.py", "protocol.py"}

    assert not READ_METHODS & WRITE_METHODS
    assert used == READ_METHODS | WRITE_METHODS


def _reader_calls() -> dict[str, list[tuple[tuple[Any, ...], dict[str, Any]]]]:
    return {
        "collect_configurations": [((), {})],
        "collect_edges": [((), {})],
        "collect_events": [((_INTERVAL,), {})],
        "collect_firewall_logs": [((_INTERVAL,), {})],
        "collect_link_degradation_details": [((_CLOSED,), {})],
        "collect_links": [((), {})],
        "get_aggregate_link_metrics": [((_INTERVAL,), {})],
        "get_edge_firewall_metrics": [
            ((1, _INTERVAL, type_, view_by), {})
            for type_, view_by in _FIREWALL_VIEW_BY.items()
        ],
        "get_edge_firewall_series": [((1, _INTERVAL, 10), {})],
        "get_edge_flow_metrics": [
            ((1, _CLOSED, group_by), {}) for group_by in FlowGroupBy
        ],
        "get_edge_flow_series": [
            ((1, _CLOSED, group_by), {}) for group_by in FlowGroupBy
        ],
        "get_edge_health_metrics": [((1, _INTERVAL), {})],
        "get_edge_health_series": [((1, _INTERVAL), {})],
        "get_edge_interface_metrics": [((1, _INTERVAL), {})],
        "get_edge_interface_series": [((1, _INTERVAL), {})],
        "get_edge_link_metrics": [((1, _INTERVAL), {})],
        "get_edge_link_series": [((1, _INTERVAL), {})],
        "get_edge_path_metrics": [((1, _INTERVAL, _LOGICAL_ID), {})],
        "get_edge_path_series": [
            (
                (
                    1,
                    _INTERVAL,
                    _LOGICAL_ID,
                    [LinkPair(src_link_logical_id=_LOGICAL_ID)],
                ),
                {},
            )
        ],
        "get_edge_qoe_series": [((1, _INTERVAL), {})],
        "get_enterprise_firewall_metrics": [
            ((_INTERVAL, type_), {}) for type_ in EnterpriseFirewallType
        ],
        "get_enterprise_flow_metrics": [
            ((_INTERVAL, view_by), {}) for view_by in BasicMetricViewBy
        ],
        "get_gateway_health_metrics": [((1, _INTERVAL), {})],
        "get_gateway_health_series": [((1, _INTERVAL), {})],
        "get_link_degradation_series": [
            ((_CLOSED, view_by), {"bucket": timedelta(days=1)})
            for view_by in DegradationViewBy
        ],
        "get_link_degradation_summary": [
            ((_CLOSED, view_by), {}) for view_by in DegradationViewBy
        ],
        "get_link_flap_series": [
            ((_CLOSED, view_by), {"bucket": timedelta(days=1)})
            for view_by in DegradationViewBy
        ],
        "get_link_flap_summary": [
            ((_CLOSED, view_by), {}) for view_by in DegradationViewBy
        ],
        "get_link_insights_overview": [((_CLOSED,), {})],
        "get_nni_metrics": [((_INTERVAL,), {})],
        "get_nni_series": [((_INTERVAL,), {})],
        "get_nsd_tunnel_metrics": [((_LOGICAL_ID, _INTERVAL), {})],
    }


async def test_every_method_the_reader_uses_is_a_read() -> None:
    sent: list[str] = []
    reader = FrameReader(_read_only_client(sent, []), enterprise_id=1)
    calls = _reader_calls()
    public = [
        name
        for name, member in inspect.getmembers(FrameReader)
        if not name.startswith("_") and callable(member)
    ]
    refused: list[VcoReadOnlyError] = []
    silent: list[str] = []

    assert sorted(calls) == public
    assert set(_FIREWALL_VIEW_BY) == set(FirewallType)
    for name in public:
        for args, kwargs in calls[name]:
            before = len(sent)
            try:
                _ = await getattr(reader, name)(*args, **kwargs)
            except VcoReadOnlyError as error:
                refused.append(error)
            except Exception:  # noqa: BLE001, S110 (an empty answer may not validate; only the method sent matters)
                pass
            if len(sent) == before:
                silent.append(name)

    assert refused == []
    assert silent == []
    assert set(sent) <= READ_METHODS


@pytest.mark.parametrize(
    ("action", "call"),
    [
        ("listDiagnostics", lambda ws: ws.list_diagnostics(_LOGICAL_ID)),
        ("runDiagnostics", lambda ws: ws.run_diagnostic(_LOGICAL_ID, "ARP_DUMP")),
        (
            "runDiagnostics",
            lambda ws: ws.submit_diagnostic(_LOGICAL_ID, "ROUTE_DUMP"),
        ),
        (
            "getGwRouteTable",
            lambda ws: ws.get_gw_route_table("gateway1", 0, _LOGICAL_ID),
        ),
    ],
)
async def test_diagnostics_are_refused_in_read_only_mode(
    action: str, call: Callable[[Any], Any]
) -> None:
    sent: list[str] = []
    client = _read_only_client(sent, {})
    ws = client.websocket()

    with pytest.raises(VcoReadOnlyError) as caught:
        await call(ws)

    assert caught.value.method == f"remoteDiagnostics/{action}"
    assert not ws.connected
    assert f"remoteDiagnostics/{action}" not in READ_METHODS
