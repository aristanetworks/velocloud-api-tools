import copy
from typing import Any

import pytest
from pydantic import ValidationError
from pyvelo.client.models.configuration.device_settings.segment import (
    NsdEdgeRoute,
    NsdVcgRoute,
    SegmentRoutes,
)
from pyvelo.client.module_write import plan_module, update_request
from pyvelo.client.schemas.configuration import DeviceSettingsConfigurationModule
from pyvelo.core import ConfigContext
from pyvelo.core.fields import get_key_spec
from pyvelo.core.rebase import _json_item_key, item_key, same_key  # pyright: ignore[reportPrivateUsage]
from pyvelo.testing import make_module_json

from ._type_support import require_present

type Json = dict[str, Any]

EDGE = ConfigContext.EDGE
PROFILE = ConfigContext.PROFILE


def u(n: int) -> str:
    return f"00000000-0000-0000-0000-{n:012x}"


def segment(**sections: Any) -> Json:
    return {
        "segment": {
            "segmentId": 0,
            "name": "Global Segment",
            "type": "REGULAR",
            "segmentLogicalId": u(0),
        },
        **sections,
    }


def document(*, segments: list[Json] | None = None, **top: Any) -> Json:
    return {
        "lan": {"networks": [], "interfaces": []},
        "segments": [segment()] if segments is None else segments,
        **top,
    }


def routed(name: str, area: Any, v6_area: Any) -> Json:
    return {
        "name": name,
        "ospf": {"enabled": True, "area": area},
        "v6Detail": {"ospf": {"enabled": True, "area": v6_area}},
    }


def neighbor(ip: str, **fields: Any) -> Json:
    return {"neighborIp": ip, "neighborAS": "65001", **fields}


GRE_ADDRESSING: Json = {
    "internalRouterIp": "172.17.0.1",
    "internalRouterMask": "255.255.255.252",
    "internalZenIp": "172.17.0.2",
    "internalZenMask": "255.255.255.252",
}


def gre_site(n: int) -> Json:
    return {
        "logicalId": u(n),
        "data": {
            "useCustomSourceIp": False,
            "customSourceIp": "",
            "linkInternalLogicalId": u(n + 100),
            "primaryAddressing": GRE_ADDRESSING,
            "secondaryAddressing": GRE_ADDRESSING,
        },
    }


def ipsec_site(n: int) -> Json:
    return {
        "logicalId": u(n),
        "data": {
            "ikeId": f"edge{n}@example.test",
            "ikeIdType": "FQDN",
            "psk": "PSK-made-up",
            "pskType": "alpha",
        },
    }


def nsd_via_edge(cidr_ip: str, gateway: str | None, cost: int = 5) -> Json:
    return {
        "name": "site",
        "advertise": True,
        "cidrIp": cidr_ip,
        "cidrPrefix": "24",
        "netMask": "255.255.255.0",
        "cost": cost,
        "destination": cidr_ip,
        "isStatic": True,
        "nsdLogicalId": u(7),
        "nsd": "nsd-a",
        "ipVersion": "IPv4",
        "preferred": True,
        "nsdType": "nvsViaEdgeService",
        "gateway": gateway,
        "metric": 5,
        "tunnelProtocol": "IPSEC",
    }


def nsd_data_center(cidr_ip: str, gateway_id: int, cost: int = 5) -> Json:
    return {
        "name": "dc",
        "advertise": False,
        "cidrIp": cidr_ip,
        "cidrPrefix": "24",
        "netMask": "255.255.255.0",
        "cost": cost,
        "destination": cidr_ip,
        "isStatic": True,
        "nsdLogicalId": u(8),
        "nsd": "nsd-b",
        "ipVersion": "IPv4",
        "preferred": True,
        "nsdType": "dataCenter",
        "nextHop": ["10.9.0.1"],
        "gatewayLogicalId": f"gateway{u(gateway_id)}",
        "gatewayName": "gw",
    }


SAMPLES: list[tuple[str, ConfigContext, Json]] = [
    (
        "routed_interface_area",
        EDGE,
        document(
            routedInterfaces=[
                routed("GE3", [3], [4]),
                routed("GE4", ["0.0.0.5"], ["0.0.0.6"]),
                routed("GE5", [0], [0]),
            ]
        ),
    ),
    (
        "loopback_area",
        EDGE,
        document(
            loopbackInterfaces={
                "LO1": {
                    "cidrIp": "10.0.0.1",
                    "cidrPrefix": 32,
                    "ospf": {"enabled": True, "area": [2]},
                    "v6Detail": {
                        "cidrIp": "2001:db8::1",
                        "cidrPrefix": 128,
                        "ospf": {"enabled": True, "area": [3]},
                    },
                },
                "LO2": {
                    "cidrIp": "10.0.0.2",
                    "cidrPrefix": 32,
                    "ospf": {"enabled": False, "area": []},
                },
            }
        ),
    ),
    (
        "bgp_neighbor_filters",
        EDGE,
        document(
            segments=[
                segment(
                    bgp={
                        "enabled": True,
                        "neighbors": [
                            neighbor(
                                "10.1.0.1",
                                inboundFilter={"ids": [u(21)]},
                                outboundFilter={"ids": [u(22), u(23)]},
                                defaultRouteFilterIds=[u(22)],
                            ),
                            neighbor(
                                "10.1.0.2",
                                inboundFilter={"ids": []},
                                outboundFilter={"ids": []},
                                defaultRouteFilterIds=["sameAsOutbound"],
                            ),
                            neighbor("10.1.0.3", defaultRouteFilterIds=[]),
                        ],
                        "filters": [{"name": "f", "id": u(21), "rules": []}],
                    }
                )
            ]
        ),
    ),
    (
        "bgp_default_route_filter_as_stored_text",
        EDGE,
        document(
            segments=[
                segment(
                    bgp={
                        "enabled": True,
                        "defaultRoute": {
                            "enabled": True,
                            "advertise": "CONDITIONAL",
                            "defaultRouteFilterIds": "",
                        },
                        "neighbors": [neighbor("10.1.0.1", defaultRouteFilterIds="")],
                    }
                )
            ]
        ),
    ),
    (
        "bgp_default_route_filter_list",
        EDGE,
        document(
            segments=[
                segment(
                    bgp={
                        "enabled": True,
                        "defaultRoute": {
                            "enabled": True,
                            "advertise": "CONDITIONAL",
                            "defaultRouteFilterIds": [u(31)],
                        },
                    }
                )
            ]
        ),
    ),
    (
        "bgp_network_with_text_segment_id",
        EDGE,
        document(
            segments=[
                segment(
                    bgp={
                        "enabled": True,
                        "networks": [
                            {"cidrIp": "10.5.0.0", "cidrPrefix": 24, "segmentId": "0"}
                        ],
                    }
                )
            ]
        ),
    ),
    (
        "css_gre_sites",
        EDGE,
        document(
            segments=[
                segment(
                    css={
                        "enabled": True,
                        "override": True,
                        "sites": [gre_site(41), gre_site(42)],
                    }
                )
            ]
        ),
    ),
    (
        "css_ipsec_sites",
        EDGE,
        document(
            segments=[
                segment(
                    css={
                        "enabled": True,
                        "override": True,
                        "sites": [
                            ipsec_site(51),
                            {"logicalId": u(52), "data": {}},
                        ],
                    }
                )
            ]
        ),
    ),
    (
        "syslog_roles",
        EDGE,
        document(
            segments=[
                segment(
                    syslog={
                        "enabled": True,
                        "facilityCode": "local0",
                        "override": True,
                        "collectors": [
                            {
                                "host": "10.2.0.1",
                                "port": 514,
                                "roles": ["EDGE EVENT"],
                                "allSegments": True,
                                "sourceInterface": "",
                                "protocol": "UDP",
                                "severity": "INFO",
                                "tag": "",
                            },
                            {
                                "host": "10.2.0.2",
                                "port": 514,
                                "roles": ["EDGE AND FIREWALL EVENT"],
                                "protocol": "TCP",
                                "severity": "ERR",
                            },
                        ],
                    }
                )
            ]
        ),
    ),
    (
        "netflow_disabled",
        EDGE,
        document(
            segments=[
                segment(
                    netflow={
                        "enabled": False,
                        "override": True,
                        "version": 10,
                        "collectors": [],
                    }
                )
            ]
        ),
    ),
    (
        "nsd_routes",
        EDGE,
        document(
            segments=[
                segment(
                    routes={
                        "nsd": [
                            nsd_via_edge("10.6.0.0", "PRIMARY"),
                            nsd_via_edge("10.6.1.0", "BACKUP0", cost=7),
                            nsd_via_edge("10.6.2.0", None),
                            nsd_data_center("10.7.0.0", 61),
                            nsd_data_center("10.7.0.0", 62, cost=9),
                        ],
                        "nsdV6": [nsd_via_edge("10.8.0.0", "PRIMARY")],
                    }
                )
            ]
        ),
    ),
    (
        "ha_nodes_out_of_order",
        EDGE,
        document(
            ha={
                "enabled": True,
                "interface": "GE1",
                "nodes": [
                    {"serialNumber": "SN2", "instanceId": 2},
                    {"serialNumber": "SN1", "instanceId": 1},
                ],
            }
        ),
    ),
    (
        "models_known_class",
        PROFILE,
        document(
            models={
                "edge510": {
                    "routedInterfaces": [
                        {"name": "GE3", "ospf": {"enabled": False, "area": [0]}}
                    ],
                    "lan": {"interfaces": [{"name": "GE1"}]},
                }
            }
        ),
    ),
]

NEW_READS: list[tuple[str, ConfigContext, Json]] = [
    (
        "netflow_without_enabled",
        EDGE,
        document(segments=[segment(netflow={"override": True, "collectors": []})]),
    ),
    (
        "models_unknown_class",
        PROFILE,
        document(
            models={
                "edge9X9": {
                    "routedInterfaces": [
                        {"name": "GE3", "ospf": {"enabled": False, "area": [0]}}
                    ],
                    "lan": {"interfaces": [{"name": "GE1"}]},
                }
            }
        ),
    ),
]

CASES = [*SAMPLES, *NEW_READS]
CASE_IDS = [case_id for case_id, _, _ in CASES]


def edge_module(raw: Json) -> DeviceSettingsConfigurationModule:
    return DeviceSettingsConfigurationModule.model_validate(
        make_module_json("deviceSettings", copy.deepcopy(raw))
    )


def without(data: Json, key: str) -> Json:
    return {k: v for k, v in data.items() if k != key}


@pytest.mark.parametrize(("raw", "level"), [(c[2], c[1]) for c in CASES], ids=CASE_IDS)
def test_a_module_read_and_written_by_the_client_is_unchanged(
    raw: Json, level: ConfigContext
) -> None:
    module = edge_module(raw)
    request = update_request(module, plan_module(module, level=level), None)
    assert request.update.data == raw


@pytest.mark.parametrize(("raw", "level"), [(c[2], c[1]) for c in CASES], ids=CASE_IDS)
def test_an_edit_elsewhere_leaves_the_retyped_fields_as_stored(
    raw: Json, level: ConfigContext
) -> None:
    module = edge_module(raw)
    module.data.lan.management.cidr_prefix = 24
    request = update_request(module, plan_module(module, level=level), None)
    sent = request.update.data
    assert without(sent, "lan") == without(raw, "lan")
    assert sent["lan"]["management"]["cidrPrefix"] == 24
    assert without(sent["lan"], "management") == raw["lan"]


def routes_of(module: DeviceSettingsConfigurationModule) -> SegmentRoutes:
    return require_present(module.data.segments[0].routes)


def nsd_module(*routes: Json) -> DeviceSettingsConfigurationModule:
    return edge_module(document(segments=[segment(routes={"nsd": list(routes)})]))


def test_a_via_edge_row_and_a_data_center_row_each_have_a_full_nsd_key() -> None:
    module = nsd_module(
        nsd_via_edge("10.6.0.0", "PRIMARY"), nsd_data_center("10.7.0.0", 61)
    )
    spec = get_key_spec(SegmentRoutes.model_fields["nsd"])
    assert spec is not None
    via_edge, data_center = routes_of(module).nsd
    assert item_key(via_edge, spec.paths) == (u(7), None, "PRIMARY", "10.6.0.0", "24")
    assert item_key(data_center, spec.paths) == (
        u(8),
        u(61),
        None,
        "10.7.0.0",
        "24",
    )


def test_a_raw_nsd_row_reads_the_same_key_as_its_model() -> None:
    spec = get_key_spec(SegmentRoutes.model_fields["nsd"])
    assert spec is not None
    raw = nsd_data_center("10.7.0.0", 61)
    module = nsd_module(raw)
    model_key = item_key(routes_of(module).nsd[0], spec.paths)
    raw_key = _json_item_key(raw, NsdVcgRoute, spec.paths)
    assert raw_key is not None
    assert model_key is not None
    assert same_key(raw_key, model_key, NsdVcgRoute, spec.paths)
    assert _json_item_key(nsd_via_edge("10.6.0.0", None), NsdEdgeRoute, spec.paths) == (
        u(7),
        None,
        None,
        "10.6.0.0",
        "24",
    )


def test_two_data_center_rows_differing_only_in_gateway_have_distinct_keys() -> None:
    module = nsd_module(
        nsd_data_center("10.7.0.0", 61), nsd_data_center("10.7.0.0", 62)
    )
    spec = get_key_spec(SegmentRoutes.model_fields["nsd"])
    assert spec is not None
    keys = [item_key(route, spec.paths) for route in routes_of(module).nsd]
    assert keys[0] != keys[1]
    assert None not in keys


def test_a_cost_edit_on_one_data_center_row_changes_that_row_alone() -> None:
    raw = document(
        segments=[
            segment(
                routes={
                    "nsd": [
                        nsd_data_center("10.7.0.0", 61),
                        nsd_data_center("10.7.0.0", 62),
                    ]
                }
            )
        ]
    )
    module = edge_module(raw)
    routes_of(module).nsd[1].cost = 9
    plan = plan_module(module, level=EDGE)
    assert [str(change.path) for change in plan.changes] == [
        (
            'segments["Global Segment"].routes.nsd'
            f'[{u(8)},gateway{u(62)},null,"10.7.0.0","24"].cost'
        )
    ]


def test_two_stored_rows_under_one_key_read_and_are_sent_as_stored() -> None:
    raw = document(
        segments=[
            segment(
                routes={
                    "nsd": [
                        nsd_data_center("10.7.0.0", 61, cost=5),
                        nsd_data_center("10.7.0.0", 61, cost=9),
                    ]
                }
            )
        ]
    )
    module = edge_module(raw)
    request = update_request(module, plan_module(module, level=EDGE), None)
    assert request.update.data == raw


def test_a_default_route_filter_with_a_non_text_item_is_refused() -> None:
    raw = document(
        segments=[
            segment(
                bgp={
                    "enabled": True,
                    "defaultRoute": {"enabled": True, "defaultRouteFilterIds": [1]},
                }
            )
        ]
    )
    with pytest.raises(ValidationError):
        edge_module(raw)


def test_a_default_route_filter_that_is_null_is_refused() -> None:
    raw = document(
        segments=[
            segment(
                bgp={
                    "enabled": True,
                    "neighbors": [neighbor("10.1.0.1", defaultRouteFilterIds=None)],
                }
            )
        ]
    )
    with pytest.raises(ValidationError):
        edge_module(raw)


def test_css_sites_of_both_kinds_in_one_list_are_refused() -> None:
    raw = document(
        segments=[
            segment(
                css={
                    "enabled": True,
                    "override": True,
                    "sites": [gre_site(41), ipsec_site(51)],
                }
            )
        ]
    )
    with pytest.raises(ValidationError, match="never mixed"):
        edge_module(raw)
