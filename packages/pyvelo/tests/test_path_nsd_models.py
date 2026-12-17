from uuid import UUID

from pydantic import MISSING
from pyvelo.client.enums.metrics import PathStatus, SdwanPeerPathMetric
from pyvelo.client.schemas.metrics import (
    NsdEdgeTunnelStatsResultItem,
    NsdTunnelStatsResultItem,
    PathTimeSeries,
    SdwanEdgePeerPathMetricsItem,
)

LINK = "11111111-1111-4111-8111-111111111111"
PEER_LINK = "22222222-2222-4222-8222-222222222222"
DEVICE = "33333333-3333-4333-8333-333333333333"
PEER_DEVICE = "44444444-4444-4444-8444-444444444444"
SAMPLE = {"startTime": 1_700_000_000_000, "tickInterval": 300_000}


def _end(link: str | None, device: str, interface: str | None) -> dict[str, object]:
    return {
        "linkLogicalId": link,
        "linkName": None if link is None else "GE1",
        "deviceLogicalId": device,
        "deviceName": "dev",
        "interfaceName": interface,
        "networkType": "WIRED" if link else None,
    }


def _path(destination: dict[str, object]) -> SdwanEdgePeerPathMetricsItem:
    return SdwanEdgePeerPathMetricsItem.model_validate(
        {
            "status": "STABLE",
            "pathType": "IPv4",
            "ipPreference": "IPv4",
            "source": {**_end(LINK, DEVICE, "GE1"), "shouldOmitStandby": False},
            "destination": destination,
            "metrics": {"bpsRx": 1.5, "scoreAfterVoice": 9.5},
        }
    )


def test_path_item_to_an_edge_peer_reads_both_interfaces() -> None:
    item = _path(_end(PEER_LINK, PEER_DEVICE, "GE2"))
    assert item.status == PathStatus.STABLE
    assert (item.source.interface_name, item.destination.interface_name) == (
        "GE1",
        "GE2",
    )
    assert item.destination.network_type == "WIRED"
    assert item.metrics[SdwanPeerPathMetric.BPS_RX] == 1.5


def test_path_item_to_a_gateway_peer_has_null_destination_link() -> None:
    item = _path(_end(None, PEER_DEVICE, None))
    assert item.destination.link_logical_id is None
    assert item.destination.interface_name is None
    assert item.destination.device_logical_id is not None


def test_path_series_reads_avg_and_max_and_allows_null_aggregates() -> None:
    avg = PathTimeSeries.model_validate(
        {"metric": "latencyRx", "data": [1.0, None], "avg": 1.0, **SAMPLE}
    )
    top = PathTimeSeries.model_validate(
        {"metric": "scoreAfterVoice", "data": [9.0], "max": 9.0, **SAMPLE}
    )
    reset = PathTimeSeries.model_validate(
        {"metric": "bytesRx", "data": [3.0], "total": None, "max": None, **SAMPLE}
    )
    assert avg.avg == 1.0
    assert top.max_ == 9.0
    assert (reset.total, reset.max_) == (None, None)


def test_nsd_gateway_item_reads_both_ips_and_integer_series() -> None:
    item = NsdTunnelStatsResultItem.model_validate(
        {
            "dataCenterPublicIp": "203.0.113.5",
            "gatewayIp": "198.51.100.7",
            "series": [
                {"metric": "flowCount", "data": [4, None], "total": 4, **SAMPLE}
            ],
        }
    )
    assert (item.data_center_public_ip, item.gateway_ip) == (
        "203.0.113.5",
        "198.51.100.7",
    )
    assert item.series is not MISSING
    assert item.series[0].data == [4, None]
    assert item.series[0].total == 4


def test_nsd_gateway_ip_may_be_null_or_absent() -> None:
    null = NsdTunnelStatsResultItem.model_validate(
        {"dataCenterPublicIp": "", "gatewayIp": None, "series": []}
    )
    absent = NsdTunnelStatsResultItem.model_validate(
        {"dataCenterPublicIp": "203.0.113.5", "series": []}
    )
    assert null.data_center_public_ip == ""
    assert null.gateway_ip is None
    assert absent.gateway_ip is MISSING


def test_nsd_edge_item_reads_edge_key_and_empty_edge_ip() -> None:
    item = NsdEdgeTunnelStatsResultItem.model_validate(
        {
            "nvsPublicIp": "203.0.113.5",
            "edgeLogicalId": DEVICE,
            "edgeIp": "",
            "series": [{"metric": "bytesRx", "data": [7], "total": None, **SAMPLE}],
        }
    )
    assert item.nvs_public_ip == "203.0.113.5"
    assert item.edge_logical_id == UUID(DEVICE)
    assert item.edge_ip == ""
    assert item.series is not MISSING
    assert item.series[0].total is None
