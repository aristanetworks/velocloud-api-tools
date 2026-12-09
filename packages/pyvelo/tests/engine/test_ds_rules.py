import copy
from collections.abc import Callable
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Final, Literal

import pytest
import ui_bases
from pyvelo.engine.configuration import (
    Unit,
    judge_save,
    plan_configuration,
    running_sets,
)
from pyvelo.engine.contracts import ModuleStep, plan_row
from pyvelo.engine.facts import Facts, SegmentFact
from pyvelo.engine.findings import refusals
from pyvelo.engine.paths import render
from pyvelo.engine.places import Scope
from pyvelo.engine.records import Context
from pyvelo.engine.repairs import stored_repairs
from pyvelo.engine.schema import MODULE_ROOTS, schema_of

if TYPE_CHECKING:
    from pyvelo.engine.json import Json

DS: Final = schema_of(MODULE_ROOTS["deviceSettings"])
type Layer = Literal["edge", "profile"]
type Raw = dict[str, Any]

FILTER: Final = "11111111-1111-4111-8111-111111111111"
FILTER_V6: Final = "22222222-2222-4222-8222-222222222222"
OTHER: Final = "33333333-3333-4333-8333-333333333333"
PROBE: Final = "44444444-4444-4444-8444-444444444444"
NSD: Final = "55555555-5555-4555-8555-555555555555"
SERVICE: Final = "66666666-6666-4666-8666-666666666666"


@dataclass(frozen=True)
class RuleCase:
    name: str
    valid: Raw
    edit: Callable[[Raw], object]
    path: str
    rule: str
    scope: Layer = "profile"
    stored: bool = True

    @property
    def broken(self) -> Raw:
        raw = copy.deepcopy(self.valid)
        _ = self.edit(raw)
        return raw


UI_NAT: Final[Raw] = {
    "rules": [],
    "dualRules": [],
    "lanSideNat": {"lanToLanEnabled": False},
}


def _seg(number: int, layer: Layer = "profile", **sections: Any) -> Raw:
    descriptor = {"segmentId": number, "name": f"S{number}", "type": "REGULAR"}
    entry = ui_bases.ui_segment_entry("deviceSettings", descriptor, layer=layer)
    if layer == "profile":
        entry["nat"] = copy.deepcopy(UI_NAT)
    entry.update(sections)
    return entry


def _ds(*segments: Raw, layer: Layer = "profile", **root: Any) -> Raw:
    data = ui_bases.ui_module(
        "deviceSettings", list(segments) or [_seg(0, layer)], layer=layer
    )
    for key, value in root.items():
        held = data.get(key)
        if isinstance(held, dict) and isinstance(value, dict):
            held.update(value)
        else:
            data[key] = value
    return data


def _global(layer: Layer = "profile", **sections: Any) -> Raw:
    return _ds(_seg(0, layer, **sections), layer=layer)


def _at(raw: Raw, *steps: str | int) -> Any:
    held: Any = raw
    for step in steps:
        held = held[step]
    return held


def _set(*steps: str | int, value: Any) -> Callable[[Raw], None]:
    def edit(raw: Raw) -> None:
        _at(raw, *steps[:-1])[steps[-1]] = value

    return edit


def _filter(ident: str, name: str, *prefixes: str) -> Raw:
    rules = [
        {"match": {"type": "PREFIX", "value": p}, "action": {"type": "PERMIT"}}
        for p in prefixes
    ]
    return {"id": ident, "name": name, "rules": rules}


def _neighbour(ip: str = "10.0.0.1", **held: Any) -> Raw:
    return {"neighborIp": ip, "neighborAS": "65001", **held}


def _bgp(**held: Any) -> Raw:
    return _global(
        bgp={"enabled": True, "filters": [_filter(FILTER, "f4", "10.0.0.0/8")], **held}
    )


def _with_filters(ids: list[str]) -> Raw:
    return _bgp(neighbors=[_neighbour(inboundFilter={"ids": ids})])


def _v6_neighbours(ids: list[str], *filters: Raw) -> Raw:
    held = [*filters] or [_filter(FILTER, "f6", "2001:db8::/32")]
    v6 = {"neighbors": [_neighbour("2001:db8::1", inboundFilter={"ids": ids})]}
    return _global(bgp={"enabled": True, "filters": held, "v6Detail": v6})


def _areas(*ids: int) -> Raw:
    return {"enabled": True, "areas": [{"id": i} for i in ids]}


def _routed(**held: Any) -> Raw:
    return {"name": "GE3", "segmentId": 0, **held}


def _route(cidr: str = "10.9.0.0", prefix: str = "16", **held: Any) -> Raw:
    return {
        "nsdType": "nvsViaEdgeService",
        "nsdLogicalId": NSD,
        "gateway": "PRIMARY",
        "cidrIp": cidr,
        "cidrPrefix": prefix,
        "netMask": "255.255.0.0",
        "destination": "x",
        "cost": 5,
        "metric": 5,
        "advertise": False,
        **held,
    }


def _nsd(*routes: Raw, layer: Layer = "profile") -> Raw:
    held = list(routes) or [_route(), _route("10.8.0.0")]
    return _global(layer, routes={"nsd": held})


def _network(vlan: int, *ports: str, **held: Any) -> Raw:
    return {"name": f"v{vlan}", "vlanId": vlan, "interfaces": list(ports), **held}


def _port(name: str, *vlans: int, **held: Any) -> Raw:
    return {"name": name, "vlanIds": list(vlans), **held}


def _lan(networks: list[Raw], ports: list[Raw], layer: Layer = "profile") -> Raw:
    return _ds(lan={"networks": networks, "interfaces": ports}, layer=layer)


def _probe(name: str, vlan: int = -1, **held: Any) -> Raw:
    return {
        "name": name,
        "logicalId": PROBE if name == "p1" else OTHER,
        "destinationIp": "8.8.8.8",
        "vlanId": vlan,
        "frequencySeconds": 5,
        "threshold": 3,
        **held,
    }


def _static(**held: Any) -> Raw:
    return {
        "destination": "10.7.0.0",
        "netmask": "255.255.0.0",
        "cidrPrefix": "16",
        "gateway": "10.0.0.1",
        "wanInterface": "",
        **held,
    }


def _edge_routes(layer: Layer = "profile", **routes: Any) -> Raw:
    return _global(layer, routes=routes)


def _syslog(*collectors: Raw) -> Raw:
    return _global(syslog={"enabled": True, "collectors": list(collectors)})


def _collector(host: str, **held: Any) -> Raw:
    return {"host": host, "protocol": "UDP", "port": 514, **held}


def _radius_lan(service: str | None) -> Raw:
    authentication = {"ref": "deviceSettings:authentication", "service": service}
    network = _network(1, radiusAuthentication={"enabled": True})
    return _ds(_seg(0, authentication=authentication), lan={"networks": [network]})


def _interconnect(**vpn: Any) -> Raw:
    hub = {"name": "h", "type": "edge", "logicalId": OTHER}
    held = {"enabled": True, "edgeToEdgeHub": {"enabled": True, "vpnHubs": [hub]}}
    held.update(vpn)
    return _global(hubInterconnect={"enabled": True}, vpn=held)


S0: Final = "segments[S0]"
NEIGHBOUR: Final = f'{S0}.bgp.neighbors["10.0.0.1"]'
V6_NEIGHBOUR: Final = f'{S0}.bgp.v6Detail.neighbors["2001:db8::1"]'
NSD_LIST: Final = f"{S0}.routes.nsd"


def _block(*routed: str) -> Raw:
    return {
        "routedInterfaces": [{"name": n} for n in routed],
        "lan": {"interfaces": []},
    }


def _models(**blocks: Raw) -> Raw:
    return _ds(models=blocks)


RULES: Final = (
    RuleCase(
        "network_segment_unknown",
        _ds(lan={"networks": [_network(1)]}),
        _set("lan", "networks", 0, "segmentId", value=4),
        "lan.networks[1].segmentId",
        "reference_unknown",
    ),
    RuleCase(
        "models_on_an_edge",
        _ds(layer="edge"),
        _set("models", value={"edge510": {"lan": {"interfaces": []}}}),
        "models",
        "wrong_layer",
        "edge",
    ),
    RuleCase(
        "loopbacks_on_a_profile",
        _ds(),
        _set("loopbackInterfaces", value={"LO1": {"cidrIp": "10.0.0.1"}}),
        "loopbackInterfaces",
        "wrong_layer",
    ),
    RuleCase(
        "auto_sim_switchover_on_a_profile",
        _ds(),
        _set("autoSimSwitchover", value={"enabled": True}),
        "autoSimSwitchover",
        "wrong_layer",
    ),
    RuleCase(
        "management_traffic_on_a_profile",
        _ds(lan={"managementTraffic": {}}),
        _set("lan", "managementTraffic", value={"sourceInterface": "GE3"}),
        "lan.managementTraffic",
        "wrong_layer",
    ),
    RuleCase(
        "zscaler_deployment_on_a_profile",
        _ds(),
        _set("zscaler", value={"deployment": {"enabled": True}}),
        "zscaler.deployment",
        "wrong_layer",
    ),
    RuleCase(
        "vpn_on_an_edge",
        _ds(layer="edge"),
        _set("segments", 0, "vpn", value={"enabled": True}),
        f"{S0}.vpn",
        "wrong_layer",
        "edge",
    ),
    RuleCase(
        "ospf_on_an_edge",
        _ds(layer="edge"),
        _set("segments", 0, "ospf", value=_areas(1)),
        f"{S0}.ospf",
        "wrong_layer",
        "edge",
    ),
    RuleCase(
        "hub_interconnect_on_an_edge",
        _ds(layer="edge"),
        _set("segments", 0, "hubInterconnect", value={"enabled": True}),
        f"{S0}.hubInterconnect",
        "wrong_layer",
        "edge",
    ),
    RuleCase(
        "routes_on_a_profile",
        _ds(),
        _set("segments", 0, "routes", value={"static": [_static()]}),
        f"{S0}.routes",
        "wrong_layer",
    ),
    RuleCase(
        "dns_off_the_global_segment",
        _ds(_seg(0), _seg(1)),
        _set("segments", 1, "dns", value={"sourceInterface": "GE3"}),
        "segments[S1].dns",
        "global_segment_only",
    ),
    RuleCase(
        "authentication_off_the_global_segment",
        _ds(_seg(0), _seg(1)),
        _set("segments", 1, "authentication", value={"service": SERVICE}),
        "segments[S1].authentication",
        "global_segment_only",
    ),
    RuleCase(
        "multicast_off_the_global_segment",
        _ds(_seg(0), _seg(1)),
        _set("segments", 1, "multicast", value={"enabled": True, "rp": {}}),
        "segments[S1].multicast",
        "global_segment_only",
    ),
    RuleCase(
        "routed_area_unknown",
        _ds(_seg(0, ospf=_areas(1)), routedInterfaces=[_routed()]),
        _set("routedInterfaces", 0, "ospf", value={"enabled": True, "area": [7]}),
        "routedInterfaces[GE3].ospf.area[#0]",
        "reference_unknown",
    ),
    RuleCase(
        "routed_area_two",
        _ds(_seg(0, ospf=_areas(1, 2)), routedInterfaces=[_routed()]),
        _set("routedInterfaces", 0, "ospf", value={"enabled": True, "area": [1, 2]}),
        "routedInterfaces[GE3].ospf.area",
        "too_many_items",
    ),
    RuleCase(
        "subinterface_area_unknown",
        _ds(
            _seg(0, ospf=_areas(1)),
            routedInterfaces=[
                _routed(
                    subinterfaces=[
                        {
                            "subinterfaceId": 10,
                            "segmentId": 0,
                            "subinterfaceType": "SUB_INTERFACE",
                        }
                    ]
                )
            ],
        ),
        _set(
            "routedInterfaces",
            0,
            "subinterfaces",
            0,
            "ospf",
            value={"enabled": True, "area": [7]},
        ),
        "routedInterfaces[GE3].subinterfaces[10].ospf.area[#0]",
        "reference_unknown",
    ),
    RuleCase(
        "v6_area_unknown",
        _ds(
            _seg(0, ospf={**_areas(1), "v6Detail": {"areas": [{"id": 9}]}}),
            routedInterfaces=[_routed()],
        ),
        _set(
            "routedInterfaces",
            0,
            "v6Detail",
            value={"ospf": {"enabled": True, "area": [1]}},
        ),
        "routedInterfaces[GE3].v6Detail.ospf.area[#0]",
        "reference_unknown",
    ),
    RuleCase(
        "lan_network_area_unknown",
        _ds(_seg(0, ospf=_areas(1)), lan={"networks": [_network(1)]}),
        _set("lan", "networks", 0, "ospf", value={"enabled": True, "area": 7}),
        "lan.networks[1].ospf.area",
        "reference_unknown",
    ),
    RuleCase(
        "loopback_area_none_while_on",
        _ds(loopbackInterfaces={"LO1": {"cidrIp": "10.0.0.1"}}, layer="edge"),
        _set("loopbackInterfaces", "LO1", "ospf", value={"enabled": True, "area": []}),
        "loopbackInterfaces.LO1.ospf.area",
        "too_few_items",
        "edge",
    ),
    RuleCase(
        "neighbour_inbound_filter_unknown",
        _with_filters([FILTER]),
        _set(
            "segments", 0, "bgp", "neighbors", 0, "inboundFilter", "ids", 0, value=OTHER
        ),
        f"{NEIGHBOUR}.inboundFilter.ids[{OTHER}]",
        "reference_unknown",
    ),
    RuleCase(
        "neighbour_outbound_filter_unknown",
        _with_filters([]),
        _set(
            "segments",
            0,
            "bgp",
            "neighbors",
            0,
            "outboundFilter",
            value={"ids": [OTHER]},
        ),
        f"{NEIGHBOUR}.outboundFilter.ids[{OTHER}]",
        "reference_unknown",
    ),
    RuleCase(
        "neighbour_default_route_filter_unknown",
        _with_filters([]),
        _set(
            "segments", 0, "bgp", "neighbors", 0, "defaultRouteFilterIds", value=[OTHER]
        ),
        f"{NEIGHBOUR}.defaultRouteFilterIds[{OTHER}]",
        "reference_unknown",
    ),
    RuleCase(
        "neighbour_default_route_filters_two",
        _with_filters([]),
        _set(
            "segments",
            0,
            "bgp",
            "neighbors",
            0,
            "defaultRouteFilterIds",
            value=[FILTER, "sameAsOutbound"],
        ),
        f"{NEIGHBOUR}.defaultRouteFilterIds",
        "too_many_items",
    ),
    RuleCase(
        "global_default_route_filter_unknown",
        _bgp(defaultRoute={"enabled": True, "defaultRouteFilterIds": [FILTER]}),
        _set(
            "segments", 0, "bgp", "defaultRoute", "defaultRouteFilterIds", value=[OTHER]
        ),
        f"{S0}.bgp.defaultRoute.defaultRouteFilterIds[{OTHER}]",
        "reference_unknown",
    ),
    RuleCase(
        "v6_neighbour_filter_unknown",
        _v6_neighbours([FILTER]),
        _set(
            "segments",
            0,
            "bgp",
            "v6Detail",
            "neighbors",
            0,
            "inboundFilter",
            value={"ids": [OTHER]},
        ),
        f"{V6_NEIGHBOUR}.inboundFilter.ids[{OTHER}]",
        "reference_unknown",
    ),
    RuleCase(
        "v6_filters_list",
        _bgp(),
        _set(
            "segments",
            0,
            "bgp",
            "v6Detail",
            value={"filters": [_filter(FILTER_V6, "f6", "2001:db8::/32")]},
        ),
        f"{S0}.bgp.v6Detail.filters",
        "too_many_items",
    ),
    RuleCase(
        "filter_of_two_families",
        _bgp(),
        _set(
            "segments",
            0,
            "bgp",
            "filters",
            value=[_filter(FILTER, "f4", "10.0.0.0/8", "2001:db8::/32")],
        ),
        f"{S0}.bgp.filters",
        "bgp_filter_family",
    ),
    RuleCase(
        "v6_neighbour_naming_a_v4_filter",
        _v6_neighbours([FILTER]),
        _set(
            "segments",
            0,
            "bgp",
            "filters",
            value=[_filter(FILTER, "f4", "10.0.0.0/8")],
        ),
        f"{S0}.bgp.filters",
        "bgp_filter_family",
    ),
    RuleCase(
        "global_hold_time_under_three_keepalives",
        _global(bgp={"enabled": True, "holdtime": "180", "keepalive": "60"}),
        _set("segments", 0, "bgp", "holdtime", value="100"),
        f"{S0}.bgp.holdtime",
        "relation_broken",
    ),
    RuleCase(
        "neighbour_hold_time_under_keepalive",
        _bgp(neighbors=[_neighbour(holdtime="60", keepalive="60")]),
        _set("segments", 0, "bgp", "neighbors", 0, "holdtime", value="30"),
        f"{NEIGHBOUR}.holdtime",
        "relation_broken",
    ),
    RuleCase(
        "local_ip_with_one_hop",
        _bgp(neighbors=[_neighbour(localIP="10.1.1.1", maxHop="2")]),
        _set("segments", 0, "bgp", "neighbors", 0, "maxHop", value="1"),
        f"{NEIGHBOUR}.localIP",
        "multihop_with_local_ip",
    ),
    RuleCase(
        "nsd_route_added",
        _nsd(layer="edge"),
        lambda raw: _at(raw, "segments", 0, "routes", "nsd").append(_route("10.6.0.0")),
        NSD_LIST,
        "fixed_list_item_added",
        "edge",
        stored=False,
    ),
    RuleCase(
        "nsd_route_removed",
        _nsd(layer="edge"),
        lambda raw: _at(raw, "segments", 0, "routes", "nsd").pop(),
        NSD_LIST,
        "fixed_list_item_removed",
        "edge",
        stored=False,
    ),
    RuleCase(
        "nsd_route_moved",
        _nsd(layer="edge"),
        lambda raw: _at(raw, "segments", 0, "routes", "nsd").reverse(),
        NSD_LIST,
        "fixed_list_order",
        "edge",
        stored=False,
    ),
    RuleCase(
        "nsd_route_kind_changed",
        _nsd(layer="edge"),
        _set("segments", 0, "routes", "nsd", 0, "nsdType", value="dataCenter"),
        NSD_LIST,
        "fixed_list_item_added",
        "edge",
        stored=False,
    ),
    RuleCase(
        "nsd_route_metric_changed",
        _nsd(layer="edge"),
        _set("segments", 0, "routes", "nsd", 0, "metric", value=9),
        NSD_LIST,
        "fixed_list_item_changed",
        "edge",
        stored=False,
    ),
    RuleCase(
        "zero_route_advertised",
        _nsd(_route("0.0.0.0", "32"), layer="edge"),
        _set("segments", 0, "routes", "nsd", 0, "advertise", value=True),
        f'{NSD_LIST}[{NSD},null,PRIMARY,"0.0.0.0","32"].advertise',
        "zero_route_not_advertised",
        "edge",
    ),
    RuleCase(
        "port_vlan_unknown",
        _lan([_network(1, "GE1")], [_port("GE1", 1)], layer="edge"),
        _set("lan", "interfaces", 0, "vlanIds", value=[2]),
        "lan.interfaces[GE1].vlanIds[2]",
        "reference_unknown",
        "edge",
    ),
    RuleCase(
        "access_port_two_vlans",
        _lan([_network(1, "GE1"), _network(2)], [_port("GE1", 1)], layer="edge"),
        _set("lan", "interfaces", 0, "vlanIds", value=[1, 2]),
        "lan.interfaces[GE1].vlanIds",
        "access_port_one_vlan",
        "edge",
    ),
    RuleCase(
        "wireless_port_two_vlans",
        _lan(
            [_network(1, "WLAN1"), _network(2)],
            [_port("WLAN1", 1, ssid="s", securityMode="Open")],
            layer="edge",
        ),
        _set("lan", "interfaces", 0, "vlanIds", value=[1, 2]),
        "lan.interfaces[WLAN1].vlanIds",
        "too_many_items",
        "edge",
    ),
    RuleCase(
        "untagged_vlan_not_on_the_trunk",
        _lan(
            [_network(1, "GE1"), _network(2, "GE1"), _network(3)],
            [_port("GE1", 1, 2, portMode="trunk", untaggedVlan=1)],
            layer="edge",
        ),
        _set("lan", "interfaces", 0, "untaggedVlan", value=3),
        "lan.interfaces[GE1].untaggedVlan",
        "relation_broken",
        "edge",
    ),
    RuleCase(
        "prefix_delegation_tag_missing",
        _ds(lan={"networks": [_network(1)]}),
        _set(
            "lan",
            "networks",
            0,
            "v6Detail",
            value={"addressing": {"type": "DHCP_PD"}},
        ),
        "lan.networks[1].v6Detail.addressing.tagLogicalId",
        "active_field_missing",
    ),
    RuleCase(
        "prefix_delegation_tag_missing_ipv6_on",
        _ds(lan={"networks": [_network(1, disableV6=False)]}),
        _set(
            "lan",
            "networks",
            0,
            "v6Detail",
            value={"addressing": {"type": "DHCP_PD"}},
        ),
        "lan.networks[1].v6Detail.addressing.tagLogicalId",
        "active_field_missing",
    ),
    RuleCase(
        "prefix_length_over_target",
        _ds(routedInterfaces=[_routed()], layer="edge"),
        _set(
            "routedInterfaces",
            0,
            "v6Detail",
            value={
                "dhcpServer": {
                    "prefixDelegation": {
                        "pdlist": [
                            {
                                "poolname": "p",
                                "prefix": "2001:db8::",
                                "prefixLen": 64,
                                "targetPrefixLen": 56,
                            }
                        ]
                    }
                }
            },
        ),
        "routedInterfaces[GE3].v6Detail.dhcpServer.prefixDelegation.pdlist[p].prefixLen",
        "relation_broken",
        "edge",
    ),
    RuleCase(
        "radius_without_global_authentication",
        _radius_lan(SERVICE),
        _set("segments", 0, "authentication", "service", value=""),
        "segments",
        "radius_needs_global_authentication",
    ),
    RuleCase(
        "static_route_probe_unknown",
        _edge_routes(icmpProbes=[_probe("p1")], static=[_static()], layer="edge"),
        _set("segments", 0, "routes", "static", 0, "icmpProbeLogicalId", value=OTHER),
        f'{S0}.routes.static["10.7.0.0","16","10.0.0.1",""].icmpProbeLogicalId',
        "reference_unknown",
        "edge",
    ),
    RuleCase(
        "static_route_vlan_without_source",
        _edge_routes(static=[_static()], layer="edge"),
        _set("segments", 0, "routes", "static", 0, "vlanId", value=5),
        f'{S0}.routes.static["10.7.0.0","16","10.0.0.1",""].sourceIp',
        "active_field_missing",
        "edge",
    ),
    RuleCase(
        "probe_vlan_without_source",
        _edge_routes(icmpProbes=[_probe("p1")], layer="edge"),
        _set("segments", 0, "routes", "icmpProbes", 0, "vlanId", value=5),
        f"{S0}.routes.icmpProbes[p1].sourceIp",
        "active_field_missing",
        "edge",
    ),
    RuleCase(
        "probes_not_unique",
        _edge_routes(
            icmpProbes=[_probe("p1"), _probe("p2", destinationIp="9.9.9.9")],
            layer="edge",
        ),
        _set(
            "segments", 0, "routes", "icmpProbes", 1, "destinationIp", value="8.8.8.8"
        ),
        f"{S0}.routes.icmpProbes[p2]",
        "not_unique",
        "edge",
    ),
    RuleCase(
        "bfd_peer_is_local",
        _global(
            bfd={"rules": [{"localAddress": "10.0.0.1", "peerAddress": "10.0.0.2"}]}
        ),
        _set("segments", 0, "bfd", "rules", 0, "localAddress", value="10.0.0.2"),
        f'{S0}.bfd.rules["10.0.0.2"].localAddress',
        "relation_broken",
    ),
    RuleCase(
        "multicast_on_without_groups",
        _global(multicast={"enabled": False, "rp": {"staticGroups": []}}),
        _set("segments", 0, "multicast", "enabled", value=True),
        f"{S0}.multicast.rp.staticGroups",
        "too_few_items",
    ),
    RuleCase(
        "syslog_roles_two",
        _syslog(_collector("10.0.0.5")),
        _set(
            "segments",
            0,
            "syslog",
            "collectors",
            0,
            "roles",
            value=["EDGE EVENT", "FIREWALL EVENT"],
        ),
        f'{S0}.syslog.collectors["10.0.0.5",UDP,514].roles',
        "too_many_items",
    ),
    RuleCase(
        "syslog_collectors_three",
        _syslog(_collector("10.0.0.5"), _collector("10.0.0.6")),
        lambda raw: _at(raw, "segments", 0, "syslog", "collectors").append(
            _collector("10.0.0.7")
        ),
        f"{S0}.syslog.collectors",
        "too_many_items",
    ),
    RuleCase(
        "netflow_on_without_collectors",
        _global(netflow={"enabled": False, "collectors": []}),
        _set("segments", 0, "netflow", "enabled", value=True),
        f"{S0}.netflow.enabled",
        "netflow_enabled_needs_collector",
    ),
    RuleCase(
        "dhcp_server_on_without_a_pool",
        _ds(routedInterfaces=[_routed(dhcpServer={"enabled": False})], layer="edge"),
        _set("routedInterfaces", 0, "dhcpServer", "enabled", value=True),
        "routedInterfaces[GE3].dhcpServer.enabled",
        "dhcp_server_enabled_needs_pool",
        "edge",
    ),
    RuleCase(
        "subinterface_dhcp_server_on_without_a_pool",
        _ds(
            routedInterfaces=[
                _routed(
                    subinterfaces=[
                        {
                            "subinterfaceId": 10,
                            "segmentId": 0,
                            "subinterfaceType": "SUB_INTERFACE",
                            "dhcpServer": {"enabled": False},
                        }
                    ]
                )
            ],
            layer="edge",
        ),
        _set(
            "routedInterfaces",
            0,
            "subinterfaces",
            0,
            "dhcpServer",
            "enabled",
            value=True,
        ),
        "routedInterfaces[GE3].subinterfaces[10].dhcpServer.enabled",
        "dhcp_server_enabled_needs_pool",
        "edge",
    ),
    RuleCase(
        "ntp_md5_without_keys",
        _ds(ntpServer={"enabled": True, "authentication": "NONE", "keys": []}),
        _set("ntpServer", "authentication", value="MD5"),
        "ntpServer.keys",
        "too_few_items",
    ),
    RuleCase(
        "loopback_address_repeated",
        _ds(
            loopbackInterfaces={
                "LO1": {"cidrIp": "10.0.0.1"},
                "LO2": {"cidrIp": "10.0.0.2"},
            },
            layer="edge",
        ),
        _set("loopbackInterfaces", "LO2", "cidrIp", value="10.0.0.1"),
        "loopbackInterfaces.LO2",
        "not_unique",
        "edge",
    ),
    RuleCase(
        "interconnect_with_dynamic_branch_to_branch",
        _interconnect(
            edgeToEdge=True, edgeToEdgeDetail={"dynamic": {"enabled": False}}
        ),
        _set(
            "segments", 0, "vpn", "edgeToEdgeDetail", "dynamic", "enabled", value=True
        ),
        f"{S0}.hubInterconnect",
        "interconnect_needs_hub_and_no_dynamic",
    ),
    RuleCase(
        "models_block_of_no_family",
        _models(edge6X0=_block("GE3")),
        _set("models", "edge9X9", value=_block("GE3")),
        "models",
        "models_block_known",
    ),
    RuleCase(
        "models_port_its_family_lacks",
        _models(edge6X0=_block("GE3")),
        lambda raw: _at(raw, "models", "edge6X0", "routedInterfaces").append(
            {"name": "GE99"}
        ),
        "models",
        "models_block_ports",
    ),
    RuleCase(
        "models_wired_port_typed_wireless",
        _models(edge510=_block("GE3")),
        _set(
            "models",
            "edge510",
            "lan",
            "interfaces",
            value=[{"name": "GE1", "type": "wireless", "vlanIds": [1]}],
        ),
        "models",
        "models_block_ports",
    ),
)


def _scope(layer: Layer) -> Scope:
    return Scope(layer, "deviceSettings")


def _judged(stored: Raw, ends: Raw, layer: Layer) -> set[tuple[str, str, str]]:
    found = judge_save(layer, {"deviceSettings": stored}, {"deviceSettings": ends})
    return {(render(f.path, DS, "wire"), f.rule, f.severity) for f in found}


def _repair_rules(stored: Raw, layer: Layer) -> set[str]:
    sets = running_sets({"deviceSettings": stored}, None, None)
    return {
        str(r.reason["rule"]) if r.kind == "rule_broken" else r.kind
        for r in stored_repairs(DS, stored, _scope(layer), sets=sets)
        if isinstance(r.reason, dict)
    }


@pytest.mark.parametrize("case", RULES, ids=lambda c: c.name)
def test_a_document_breaking_the_rule_is_refused(case: RuleCase) -> None:
    found = _judged(case.valid, case.broken, case.scope)
    assert (case.path, case.rule, "refusal") in found


@pytest.mark.parametrize("case", [c for c in RULES if c.stored], ids=lambda c: c.name)
def test_stored_data_breaking_the_rule_is_a_warning_and_a_repair(
    case: RuleCase,
) -> None:
    found = _judged(case.broken, case.broken, case.scope)
    assert (case.path, case.rule, "warning") in found
    assert case.rule in _repair_rules(case.broken, case.scope)


@pytest.mark.parametrize("case", RULES, ids=lambda c: c.name)
def test_the_valid_module_breaks_nothing(case: RuleCase) -> None:
    assert _judged(case.valid, case.valid, case.scope) == set()
    assert stored_repairs(DS, case.valid, _scope(case.scope)) == ()


POOL_RULE: Final = "dhcp_server_enabled_needs_pool"


@pytest.mark.parametrize(
    ("servers", "found"), [(["10.0.0.9"], set[str]()), ([], {POOL_RULE})]
)
def test_a_dhcp_server_whose_relay_has_servers_needs_no_pool(
    servers: list[str], found: set[str]
) -> None:
    server = {
        "enabled": True,
        "baseDhcpAddr": "",
        "numDhcpAddr": 242,
        "dhcpRelay": {"servers": servers},
    }

    stored = _ds(routedInterfaces=[_routed(dhcpServer=server)], layer="edge")
    off = _ds(
        routedInterfaces=[_routed(dhcpServer={**server, "enabled": False})],
        layer="edge",
    )
    assert _repair_rules(stored, "edge") & {POOL_RULE} == found
    assert {f[1] for f in _judged(off, stored, "edge")} == found


def test_an_edited_nsd_cost_is_valid() -> None:

    edited = _nsd(layer="edge")
    edited["segments"][0]["routes"]["nsd"][0]["cost"] = 9
    assert _judged(_nsd(layer="edge"), edited, "edge") == set()


def test_a_stored_metric_other_than_its_cost_is_no_finding() -> None:
    stored = _nsd(_route(metric=1, cost=9), layer="edge")
    assert _judged(stored, stored, "edge") == set()


def test_stored_nsd_routes_repeated_under_the_key_are_a_repair() -> None:
    stored = _nsd(_route(cost=5), _route(cost=6), layer="edge")
    assert _repair_rules(stored, "edge") == {"fixed_list_item_repeated"}
    assert _judged(stored, stored, "edge") == set()


def test_an_unrelated_edit_over_broken_stored_data_refuses_nothing() -> None:
    stored = _ds(
        _seg(
            0,
            syslog={
                "enabled": True,
                "collectors": [_collector("10.0.0.5", roles=[])],
            },
        ),
        _seg(1, dns={"sourceInterface": "GE3"}),
        ntp={"enabled": False, "servers": [{"server": "time.example.com"}]},
    )
    stored["segments"][0]["bgp"] = {
        "enabled": True,
        "holdtime": "60",
        "keepalive": "60",
    }
    units = {"deviceSettings": Unit("deviceSettings", 10, 5, stored, {})}
    documents: dict[str, Json] = {"deviceSettings": {"ntp": {"enabled": True}}}
    facts = Facts(segments={0: SegmentFact(30, "S0"), 1: SegmentFact(31, "S1")})
    found = plan_configuration(
        "profile", 100, units, documents, facts, Context(_scope("profile"))
    )
    assert refusals(found.findings) == ()
    warned = {f.rule for f in found.findings if f.severity == "warning"}
    assert warned - {"ref_row_disagrees"} == {
        "global_segment_only",
        "relation_broken",
        "too_few_items",
    }
    (step,) = [s for round_ in found.rounds for s in round_]
    assert isinstance(step, ModuleStep)
    assert isinstance(step.data, dict)
    assert step.data["ntp"] == {**stored["ntp"], "enabled": True}


def test_a_wrong_layer_fix_leaves_no_wrong_layer_repair() -> None:
    stored = _ds(_seg(0, "edge", ospf=_areas(1)), layer="edge")
    (repair,) = stored_repairs(DS, stored, _scope("edge"))
    assert (repair.kind, repair.reason) == ("wrong_layer", {"field": "ospf"})
    fixed = plan_row("deviceSettings", stored, repair.fix, Context(_scope("edge")))
    assert stored_repairs(DS, fixed.payload, _scope("edge")) == ()


def test_odd_stored_values_read_and_are_repairs() -> None:
    neighbour = _neighbour(defaultRouteFilterIds="")
    stored = _bgp(
        neighbors=[neighbour],
        networks=[{"cidrIp": "10.5.0.0", "cidrPrefix": 24, "segmentId": "0"}],
    )
    stored["models"] = {"edge9X9": {"lan": {"interfaces": []}}}
    plan = plan_row("deviceSettings", stored, {}, Context(_scope("profile")))
    assert plan.payload == stored
    block, repair = [r for r in plan.repairs if r.kind == "rule_broken"]
    assert repair.reason == {
        "rule": "reference_unknown",
        "set": "bgp_filter",
        "value": "",
        "list": "segments[].bgp.filters",
    }
    assert render(repair.path, DS, "wire") == f"{NEIGHBOUR}.defaultRouteFilterIds"
    assert block.reason == {"rule": "models_block_known", "block": "edge9X9"}


def test_a_wireless_port_in_a_family_block_is_no_finding() -> None:
    wireless = _port("WLAN1", 1, type="wireless", ssid="s")
    block = {**_block("GE3"), "lan": {"interfaces": [wireless]}}
    stored = _ds(lan={"networks": [_network(1)]}, models={"edge510": _block("GE3")})
    edited = {**stored, "models": {"edge510": block}}
    assert _judged(stored, edited, "profile") == set()


def test_a_cell_port_the_vco_stores_in_an_edge510_block_is_valid() -> None:
    stored = _models(edge510=_block("GE3"))
    edited = _models(edge510=_block("GE3", "CELL1"))
    assert _judged(stored, edited, "profile") == set()
    assert stored_repairs(DS, edited, _scope("profile")) == ()


def test_a_port_in_neither_list_of_an_edge510_block_is_refused() -> None:
    edited = _models(edge510=_block("GE3", "CELL2"))
    found = _judged(_models(edge510=_block("GE3")), edited, "profile")
    assert found == {("models", "models_block_ports", "refusal")}


@pytest.mark.parametrize("layer", ["edge", "profile"])
def test_prefix_delegation_without_a_tag_on_a_network_with_ipv6_off_is_valid(
    layer: Layer,
) -> None:
    stored = _ds(lan={"networks": [_network(1, disableV6=True)]}, layer=layer)
    edited = copy.deepcopy(stored)
    edited["lan"]["networks"][0]["v6Detail"] = {"addressing": {"type": "DHCP_PD"}}
    assert _judged(stored, edited, layer) == set()


@pytest.mark.parametrize("layer", ["edge", "profile"])
def test_a_prefix_length_over_its_target_on_a_network_with_ipv6_off_is_refused(
    layer: Layer,
) -> None:
    stored = _ds(lan={"networks": [_network(1, disableV6=True)]}, layer=layer)
    edited = copy.deepcopy(stored)
    entry = {
        "poolname": "p",
        "prefix": "2001:db8::",
        "prefixLen": 64,
        "targetPrefixLen": 56,
    }
    edited["lan"]["networks"][0]["v6Detail"] = {
        "dhcpServer": {"prefixDelegation": {"pdlist": [entry]}}
    }
    found = _judged(stored, edited, layer)
    assert any(rule == "relation_broken" for _, rule, _ in found)


def test_ds_root_keyword_updates_the_base_section() -> None:
    base = ui_bases.ui_module("deviceSettings")
    raw = _ds(lan={"managementTraffic": {}})
    assert raw["lan"]["networks"] == base["lan"]["networks"]
    assert raw["lan"]["managementTraffic"] == {}
    renamed = _ds(lan={"networks": []})
    assert renamed["lan"]["networks"] == []
    assert renamed["lan"]["interfaces"] == base["lan"]["interfaces"]
