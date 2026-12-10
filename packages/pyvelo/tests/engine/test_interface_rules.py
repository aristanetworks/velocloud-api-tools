import copy
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Final, Literal, cast

import pytest
import ui_bases
from pyvelo.engine import checks
from pyvelo.engine.configuration import (
    Unit,
    judge_save,
    plan_configuration,
    running_sets,
)
from pyvelo.engine.facts import Facts
from pyvelo.engine.findings import refusals
from pyvelo.engine.inventory import interface_segments
from pyvelo.engine.json import ABSENT, Json
from pyvelo.engine.paths import FieldStep, render
from pyvelo.engine.places import Scope
from pyvelo.engine.records import Context
from pyvelo.engine.repairs import Repair, stored_repairs
from pyvelo.engine.schema import MODULE_ROOTS, schema_of
from pyvelo.engine.segment_ids import interface_segment
from pyvelo.engine.validate import Sets, provided, violations

from .document_support import EDGE_QOS, PROFILE_QOS, built_rule, qos

DS: Final = schema_of(MODULE_ROOTS["deviceSettings"])
EDGE: Final = Scope("edge", "deviceSettings")
MODEL: Final = "edge6X0"
SERVICE: Final = "66666666-6666-4666-8666-666666666666"
COLLECTOR: Final = "77777777-7777-4777-8777-777777777777"

type Layer = Literal["edge", "profile"]
type Raw = dict[str, Any]


def _typical() -> tuple[Raw, Raw]:
    profile = ui_bases.ui_profile()["deviceSettings"]
    edge = ui_bases.ui_edge(MODEL)["deviceSettings"]
    block = profile["models"][MODEL]
    edge["lan"]["interfaces"] = copy.deepcopy(block["lan"]["interfaces"])
    network = copy.deepcopy(edge["lan"]["networks"][0])
    edge["lan"]["networks"].append(
        {**network, "name": "v3952", "vlanId": 3952, "interfaces": []}
    )
    ge4 = next(r for r in edge["routedInterfaces"] if r["name"] == "GE4")
    ge4["override"] = True
    ge4["subinterfaces"] = [
        {"subinterfaceId": 1, "segmentId": 0, "subinterfaceType": "SUB_INTERFACE"}
    ]
    ge5 = next(r for r in block["routedInterfaces"] if r["name"] == "GE5")
    ge5["subinterfaces"] = [
        {"subinterfaceId": 2, "segmentId": 0, "subinterfaceType": "SUB_INTERFACE"}
    ]
    return profile, edge


PROFILE_DS, EDGE_DS = _typical()
PROFILE: Final[dict[str, Any]] = {"deviceSettings": PROFILE_DS}
OTHER_SEGMENT: Final = cast("int", EDGE_DS["segments"][1]["segment"]["segmentId"])
S0: Final = 'segments["Global Segment"]'
STATIC: Final = f'{S0}.routes.static["10.7.0.0","16","10.0.0.1",GE3]'
V6_KEY: Final = '"2001:db8:7::","48","2001:db8::1",GE3'
STATIC_V6: Final = f"{S0}.routes.staticV6[{V6_KEY}]"


@dataclass(frozen=True)
class RuleCase:
    name: str
    valid: Raw
    edit: Callable[[Raw], object]
    path: str
    rule: str
    scope: Layer = "edge"
    repaired: bool = True
    module: str = "deviceSettings"

    @property
    def broken(self) -> Raw:
        raw = copy.deepcopy(self.valid)
        _ = self.edit(raw)
        return raw


def _at(raw: Raw, *steps: str | int) -> Any:
    held: Any = raw
    for step in steps:
        held = held[step]
    return held


def _set(*steps: str | int, value: Any) -> Callable[[Raw], None]:
    def edit(raw: Raw) -> None:
        _at(raw, *steps[:-1])[steps[-1]] = value

    return edit


def _row(raw: Raw, name: str, *lists: str) -> Raw:
    held = _at(raw, *lists)
    return next(r for r in held if r["name"] == name)


def _edit_row(name: str, *lists: str, **fields: Any) -> Callable[[Raw], None]:
    def edit(raw: Raw) -> None:
        _row(raw, name, *lists).update(fields)

    return edit


def _global(raw: Raw) -> Raw:
    return raw["segments"][0]


_SECONDARY_ADDRESS: Final = {
    "type": "STATIC",
    "cidrIp": "10.88.0.2",
    "cidrPrefix": 24,
    "netmask": "255.255.255.0",
    "gateway": None,
}
_PPPOE: Final = {"type": "PPPOE", "username": "user", "password": "secret"}
_CELL_BLOCK: Final = ("models", "edge7105g", "routedInterfaces")


def _edge(
    *,
    sections: Raw | None = None,
    slaves: dict[str, list[str]] | None = None,
    **root: Any,
) -> Raw:
    raw = copy.deepcopy(EDGE_DS)
    raw["loopbackInterfaces"] = {
        "LO1": {"cidrIp": "10.255.1.1", "segmentId": 0},
        "LO2": {"cidrIp": "10.255.2.1", "segmentId": OTHER_SEGMENT},
    }
    ge3 = _row(raw, "GE3", "routedInterfaces")
    ge3["override"] = True
    ge3["vlanId"] = 88
    ge3["subinterfaces"] = [
        {
            "subinterfaceId": 10,
            "segmentId": interface_segment(ge3),
            "subinterfaceType": "SECONDARY_IP",
            "vlanId": 57,
            "addressing": _SECONDARY_ADDRESS,
        }
    ]
    for lag, names in (slaves or {}).items():
        _row(raw, lag, "routedInterfaces")["slaveInterfaces"] = [
            {"name": n} for n in names
        ]
    _global(raw).update(sections or {})
    raw.update(root)
    return raw


def _profile(bgp_neighbor_source: str | None = None, **block: Any) -> Raw:
    raw = copy.deepcopy(PROFILE_DS)
    if bgp_neighbor_source is not None:
        neighbour = _neighbour(sourceInterface=bgp_neighbor_source)
        _global(raw)["bgp"] = {"enabled": True, "neighbors": [neighbour]}
    raw["models"][MODEL].update(block)
    return raw


def _neighbour(ip: str = "10.0.0.1", **held: Any) -> Raw:
    return {"neighborIp": ip, "neighborAS": "65001", **held}


def _static(
    destination: str = "10.7.0.0",
    prefix: str = "16",
    gateway: str = "10.0.0.1",
    **held: Any,
) -> Raw:
    return {
        "destination": destination,
        "netmask": "255.255.0.0",
        "cidrPrefix": prefix,
        "gateway": gateway,
        "wanInterface": "GE3",
        "subinterfaceId": 10,
        **held,
    }


def _routes(**lists: Any) -> Raw:
    routes = copy.deepcopy(_global(EDGE_DS)["routes"])
    routes.update(lists)
    return {"routes": routes}


def _source(section: str, value: str) -> Callable[[Raw], None]:
    def edit(raw: Raw) -> None:
        _global(raw)[section]["sourceInterface"] = value

    return edit


def _collector(section: str, index: int, value: str) -> Callable[[Raw], None]:
    def edit(raw: Raw) -> None:
        _global(raw)[section]["collectors"][index]["sourceInterface"] = value

    return edit


def _wired(name: str) -> Raw:
    return {"name": name, "type": "wired", "portMode": "trunk", "vlanIds": []}


def _member_row(name: str) -> Callable[[Raw], None]:
    def edit(raw: Raw) -> None:
        raw["routedInterfaces"].append({**_row(raw, "GE6", *_NAME), "name": name})
        _row(raw, "LAG1", *_NAME)["slaveInterfaces"] = [{"name": name}]

    return edit


def _edit_sub(
    name: str, number: int, *, drop: str | None = None, **fields: Any
) -> Callable[[Raw], None]:
    def edit(raw: Raw) -> None:
        rows = _row(raw, name, "routedInterfaces")["subinterfaces"]
        sub = next(s for s in rows if s["subinterfaceId"] == number)
        sub.update(fields)
        if drop is not None:
            del sub[drop]

    return edit


def _append(item: Raw, *steps: str) -> Callable[[Raw], None]:
    def edit(raw: Raw) -> None:
        _at(raw, *steps).append(item)

    return edit


_SYSLOG: Final = {
    "syslog": {
        "enabled": True,
        "collectors": [
            {"host": "10.0.0.5", "protocol": "UDP", "port": 514, "sourceInterface": ""}
        ],
    }
}
_NETFLOW: Final = {
    "netflow": {
        "enabled": True,
        "collectors": [
            {
                "logicalId": COLLECTOR,
                "name": "c",
                "type": "NETFLOW_COLLECTOR",
                "sourceInterface": "GE3",
            }
        ],
    }
}
_AUTHENTICATION: Final = {
    "authentication": {
        "ref": "deviceSettings:authentication",
        "service": SERVICE,
        "sourceInterface": "LO1",
    }
}
_BGP: Final = {
    "bgp": {"enabled": True, "neighbors": [_neighbour(sourceInterface="LO1")]}
}
_BGP_V6: Final = {
    "bgp": {
        "enabled": True,
        "v6Detail": {"neighbors": [_neighbour("2001:db8::1", sourceInterface="LO1")]},
    }
}
NEIGHBOUR: Final = f'{S0}.bgp.neighbors["10.0.0.1"].sourceInterface'
V6_NEIGHBOUR: Final = f'{S0}.bgp.v6Detail.neighbors["2001:db8::1"].sourceInterface'
_NAME: Final = ("routedInterfaces",)
_BLOCK: Final = ("models", MODEL, "routedInterfaces")

PROBE: Final = "88888888-8888-4888-8888-888888888888"
OTHER_PROBE: Final = "99999999-9999-4999-8999-999999999999"
QOS_RULE: Final = 'segments["Global Segment"].rules[r]'
FW_OUT: Final = 'segments["Global Segment"].outbound[r]'


def _probe(logical_id: str, name: str) -> Raw:
    return {
        "name": name,
        "logicalId": logical_id,
        "destinationIp": "10.9.9.9",
        "frequencySeconds": 5,
        "threshold": 3,
        "vlanId": -1,
    }


def _probed() -> Raw:
    raw = _edge()
    for segment, probe in ((0, _probe(PROBE, "p0")), (1, _probe(OTHER_PROBE, "p1"))):
        routes = raw["segments"][segment].setdefault("routes", {})
        routes["icmpProbes"] = [*routes.get("icmpProbes", []), probe]
    return raw


BESIDE: Final = _probed()


def _rule_matching(
    name: str = "r", layer: Layer = "edge", route: Raw | None = None, **match: Any
) -> Raw:
    wire = {"s_interface": "sInterface", "d_interface": "dInterface"}
    held = {wire.get(k, k): v for k, v in match.items()}
    rule: Raw = {"name": name, "match": held}
    if route is not None:
        rule["action"] = {"edge2EdgeRouteAction": route}
    scope = EDGE_QOS if layer == "edge" else PROFILE_QOS
    return cast("Raw", qos(built_rule(rule, scope)))


def _route(**route: Any) -> Raw:
    return _rule_matching(route=route)


def _segment_descriptor(segment_id: int, name: str) -> Raw:
    return {"segmentId": segment_id, "name": name, "type": "REGULAR"}


def _inbound(**action: Any) -> Raw:
    return {
        "name": "r",
        "match": {"dvlan": -1},
        "action": {"type": "port_forwarding", **action},
    }


def _firewall(
    outbound: Raw | None = None,
    inbound: Raw | None = None,
    inbound_v6: Raw | None = None,
) -> Raw:
    segment: Raw = {"segment": _segment_descriptor(0, "Global Segment")}
    if outbound is not None:
        segment["outbound"] = [{"name": "r", "match": outbound, "action": {}}]
        segment["outbound"][0]["action"] = {"allow_or_deny": "allow"}
    raw: Raw = {"segments": [segment]}
    if inbound is not None:
        raw["inbound"] = [inbound]
    if inbound_v6 is not None:
        raw["inboundV6"] = [inbound_v6]
    return raw


def _qos_rule(raw: Raw) -> Raw:
    return raw["segments"][0]["rules"][0]


def _qos_match(**match: Any) -> Callable[[Raw], None]:
    return lambda raw: _qos_rule(raw)["match"].update(match)


def _qos_route(**route: Any) -> Callable[[Raw], None]:
    def edit(raw: Raw) -> None:
        _qos_rule(raw)["action"]["edge2EdgeRouteAction"].update(route)

    return edit


def _inbound_action(**action: Any) -> Callable[[Raw], None]:
    return lambda raw: raw["inbound"][0]["action"].update(action)


_ROUTE: Final = f"{QOS_RULE}.action.edge2EdgeRouteAction"
_SELECTORS: Final = (
    RuleCase(
        "qos_unknown_source_interface",
        _rule_matching(s_interface="GE3"),
        _qos_match(sInterface="GE99"),
        f"{QOS_RULE}.match.sInterface",
        "reference_unknown",
        repaired=False,
        module="QOS",
    ),
    RuleCase(
        "qos_route_unknown_subinterface",
        _route(interface="GE4", subinterfaceId=1),
        _qos_route(subinterfaceId=9),
        f"{_ROUTE}.interface",
        "reference_unknown",
        repaired=False,
        module="QOS",
    ),
    RuleCase(
        "qos_route_unknown_vlan",
        _route(vlanId=57),
        _qos_route(vlanId=4000),
        f"{_ROUTE}.vlanId",
        "reference_unknown",
        repaired=False,
        module="QOS",
    ),
    RuleCase(
        "qos_unknown_svlan",
        _rule_matching(svlan=3952),
        _qos_match(svlan=9),
        f"{QOS_RULE}.match.svlan",
        "reference_unknown",
        repaired=False,
        module="QOS",
    ),
    RuleCase(
        "qos_route_probe_of_another_segment",
        _route(icmpLogicalId=PROBE),
        _qos_route(icmpLogicalId=OTHER_PROBE),
        f"{_ROUTE}.icmpLogicalId",
        "reference_unknown",
        repaired=False,
        module="QOS",
    ),
    RuleCase(
        "firewall_unknown_destination_interface",
        _firewall(outbound={"dInterface": "GE3"}),
        lambda raw: raw["segments"][0]["outbound"][0]["match"].update(
            dInterface="GE99"
        ),
        f"{FW_OUT}.match.dInterface",
        "reference_unknown",
        repaired=False,
        module="firewall",
    ),
    RuleCase(
        "firewall_inbound_unknown_interface",
        _firewall(inbound=_inbound(interface="GE4", subinterfaceId=1)),
        _inbound_action(interface="GE99"),
        "inbound[r].action.interface",
        "reference_unknown",
        repaired=False,
        module="firewall",
    ),
    RuleCase(
        "firewall_inbound_unknown_segment",
        _firewall(inbound=_inbound(interface="GE3", segmentId=OTHER_SEGMENT)),
        _inbound_action(segmentId=99),
        "inbound[r].action.segmentId",
        "reference_unknown",
        repaired=False,
        module="firewall",
    ),
    RuleCase(
        "firewall_unknown_dvlan",
        _firewall(inbound_v6=_inbound(interface="GE3")),
        lambda raw: raw["inboundV6"][0]["match"].update(dvlan=9),
        "inboundV6[r].match.dvlan",
        "reference_unknown",
        repaired=False,
        module="firewall",
    ),
)


RULES: Final = (
    RuleCase(
        "edge_port_of_another_family",
        _edge(),
        _append({"name": "GE9", "segmentId": -1}, "routedInterfaces"),
        "routedInterfaces[GE9].name",
        "reference_unknown",
        repaired=False,
    ),
    RuleCase(
        "edge_lan_port_of_another_family",
        _edge(),
        _append(_wired("GE9"), "lan", "interfaces"),
        "lan.interfaces[GE9].name",
        "reference_unknown",
        repaired=False,
    ),
    RuleCase(
        "bgp_neighbour_unknown_loopback",
        _edge(sections=_BGP),
        lambda raw: _global(raw)["bgp"]["neighbors"][0].update(sourceInterface="LO9"),
        NEIGHBOUR,
        "reference_unknown",
    ),
    RuleCase(
        "bgp_neighbour_loopback_of_another_segment",
        _edge(sections=_BGP),
        lambda raw: _global(raw)["bgp"]["neighbors"][0].update(sourceInterface="LO2"),
        NEIGHBOUR,
        "reference_unknown",
    ),
    RuleCase(
        "bgp_v6_neighbour_unknown_loopback",
        _edge(sections=_BGP_V6),
        lambda raw: _global(raw)["bgp"]["v6Detail"]["neighbors"][0].update(
            sourceInterface="LO9"
        ),
        V6_NEIGHBOUR,
        "reference_unknown",
    ),
    RuleCase(
        "syslog_unknown_source",
        _edge(sections=_SYSLOG),
        _collector("syslog", 0, "GE99"),
        f'{S0}.syslog.collectors["10.0.0.5",UDP,514].sourceInterface',
        "reference_unknown",
    ),
    RuleCase(
        "netflow_unknown_source",
        _edge(sections=_NETFLOW),
        _collector("netflow", 0, "GE99"),
        f"{S0}.netflow.collectors[{COLLECTOR}].sourceInterface",
        "reference_unknown",
    ),
    RuleCase(
        "authentication_unknown_source",
        _edge(sections=_AUTHENTICATION),
        _source("authentication", "LO9"),
        f"{S0}.authentication.sourceInterface",
        "reference_unknown",
    ),
    RuleCase(
        "dns_unknown_source",
        _edge(sections={"dns": {"sourceInterface": "GE3"}}),
        _source("dns", "GE99"),
        f"{S0}.dns.sourceInterface",
        "reference_unknown",
    ),
    RuleCase(
        "ntp_unknown_source",
        _edge(ntp={"enabled": True, "sourceInterface": "LO1"}),
        _set("ntp", "sourceInterface", value="GE99"),
        "ntp.sourceInterface",
        "reference_unknown",
    ),
    RuleCase(
        "management_traffic_unknown_source",
        _edge(),
        _set("lan", "managementTraffic", value={"sourceInterface": "GE99"}),
        "lan.managementTraffic.sourceInterface",
        "reference_unknown",
    ),
    RuleCase(
        "static_route_unknown_subinterface",
        _edge(sections=_routes(static=[_static()])),
        lambda raw: _global(raw)["routes"]["static"][0].update(subinterfaceId=11),
        f"{STATIC}.wanInterface",
        "reference_unknown",
    ),
    RuleCase(
        "static_v6_route_unknown_subinterface",
        _edge(
            sections=_routes(
                staticV6=[
                    _static("2001:db8:7::", "48", "2001:db8::1", subinterfaceId=-1)
                ]
            )
        ),
        lambda raw: _global(raw)["routes"]["staticV6"][0].update(subinterfaceId=12),
        f"{STATIC_V6}.wanInterface",
        "reference_unknown",
    ),
    RuleCase(
        "ha_unknown_interface",
        _edge(ha={"enabled": True, "interface": "GE4"}),
        _set("ha", "interface", value="GE99"),
        "ha.interface",
        "reference_unknown",
    ),
    RuleCase(
        "lag_member_unknown",
        _edge(slaves={"LAG1": ["GE5"]}),
        _edit_row("LAG1", *_NAME, slaveInterfaces=[{"name": "GE99"}]),
        "routedInterfaces[LAG1].slaveInterfaces[GE99].name",
        "reference_unknown",
    ),
    RuleCase(
        "lag_member_is_a_lag",
        _edge(slaves={"LAG1": ["GE5"]}),
        _edit_row("LAG1", *_NAME, slaveInterfaces=[{"name": "LAG2"}]),
        "routedInterfaces",
        "lag_member_not_a_port",
    ),
    RuleCase(
        "lag_member_is_cell1",
        _edge(slaves={"LAG1": ["GE5"]}),
        _member_row("CELL1"),
        "routedInterfaces",
        "lag_member_not_a_port",
    ),
    RuleCase(
        "lag_member_is_usb1",
        _edge(slaves={"LAG1": ["GE5"]}),
        _member_row("USB1"),
        "routedInterfaces",
        "lag_member_not_a_port",
    ),
    RuleCase(
        "lag_member_is_internet1",
        _edge(slaves={"LAG1": ["GE5"]}),
        _member_row("INTERNET1"),
        "routedInterfaces",
        "lag_member_not_a_port",
    ),
    RuleCase(
        "lag_member_disabled",
        _edge(slaves={"LAG1": ["GE5"]}),
        _edit_row("GE5", *_NAME, disabled=True),
        "routedInterfaces",
        "lag_member_disabled",
    ),
    RuleCase(
        "disabled_lag_with_members",
        _edge(slaves={"LAG1": ["GE5"]}),
        _edit_row("LAG1", *_NAME, disabled=True),
        "routedInterfaces",
        "disabled_lag_has_members",
    ),
    RuleCase(
        "lag_member_addressed_statically",
        _edge(slaves={"LAG1": ["GE5"]}),
        _edit_row("GE5", *_NAME, addressing=dict(_SECONDARY_ADDRESS)),
        "routedInterfaces",
        "lag_member_addressed",
    ),
    RuleCase(
        "lag_member_with_subinterface",
        _edge(slaves={"LAG1": ["GE5"]}),
        _edit_row(
            "GE5",
            *_NAME,
            subinterfaces=[
                {
                    "subinterfaceId": 1,
                    "segmentId": 0,
                    "subinterfaceType": "SECONDARY_IP",
                    "addressing": dict(_SECONDARY_ADDRESS),
                }
            ],
        ),
        "routedInterfaces",
        "lag_member_addressed",
    ),
    RuleCase(
        "lag_addressed_by_pppoe",
        _edge(),
        _edit_row("LAG1", *_NAME, addressing=_PPPOE),
        "routedInterfaces[LAG1].addressing",
        "lag_addressing_pppoe",
    ),
    RuleCase(
        "subinterface_addressed_by_pppoe",
        _edge(),
        _edit_sub("GE4", 1, addressing=_PPPOE),
        "routedInterfaces[GE4].subinterfaces[1].addressing",
        "subinterface_addressing_pppoe",
    ),
    RuleCase(
        "secondary_ip_addressed_by_dhcp",
        _edge(),
        _edit_sub("GE3", 10, addressing={"type": "DHCP"}),
        "routedInterfaces[GE3].subinterfaces[10].addressing",
        "secondary_ip_static_only",
    ),
    RuleCase(
        "secondary_ip_without_addressing",
        _edge(),
        _edit_sub("GE3", 10, drop="addressing"),
        "routedInterfaces[GE3].subinterfaces[10].subinterfaceType",
        "secondary_ip_static_only",
    ),
    RuleCase(
        "cell_addressed_statically",
        _profile(),
        _edit_row("CELL1", *_CELL_BLOCK, addressing=dict(_SECONDARY_ADDRESS)),
        "models.edge7105g.routedInterfaces[CELL1].addressing",
        "cell_addressing_dhcp_only",
        "profile",
    ),
    RuleCase(
        "profile_ntp_source_named",
        _profile(),
        lambda raw: raw.update(
            ntp={"enabled": True, "servers": [], "sourceInterface": "GE3"}
        ),
        "ntp.sourceInterface",
        "profile_ntp_source_auto",
        "profile",
    ),
    RuleCase(
        "lag_member_in_two_lags",
        _edge(slaves={"LAG1": ["GE5"], "LAG2": ["GE6"]}),
        _edit_row("LAG2", *_NAME, slaveInterfaces=[{"name": "GE5"}]),
        "routedInterfaces",
        "lag_member_twice",
    ),
    RuleCase(
        "profile_lag_with_members",
        _profile(),
        _edit_row("LAG1", *_BLOCK, slaveInterfaces=[{"name": "GE5"}]),
        f"models.{MODEL}.routedInterfaces[LAG1].slaveInterfaces",
        "wrong_layer",
        "profile",
    ),
    RuleCase(
        "profile_routed_interface_override",
        _profile(),
        _edit_row("GE4", *_BLOCK, override=True),
        f"models.{MODEL}.routedInterfaces[GE4].override",
        "wrong_layer",
        "profile",
    ),
    RuleCase(
        "port_routed_and_switched",
        _edge(),
        _append(_wired("GE3"), "lan", "interfaces"),
        "routedInterfaces",
        "port_in_two_lists",
    ),
    RuleCase(
        "block_port_routed_and_switched",
        _profile(),
        _append(_wired("GE3"), "models", MODEL, "lan", "interfaces"),
        f"models.{MODEL}.routedInterfaces",
        "port_in_two_lists",
        "profile",
    ),
    *_SELECTORS,
)


def _config(ds: Raw | None = None, **modules: Raw) -> dict[str, Any]:
    held: dict[str, Any] = {"deviceSettings": copy.deepcopy(ds or BESIDE)}
    held.update({{"qos": "QOS"}.get(k, k): v for k, v in modules.items()})
    return held


def _judged(
    stored: Raw, ends: Raw, layer: Layer, module: str = "deviceSettings"
) -> set[tuple[str, str, str]]:
    profile = PROFILE if layer == "edge" else None
    beside = {} if module == "deviceSettings" else {"deviceSettings": BESIDE}
    found = judge_save(
        layer,
        {**beside, module: stored},
        {**beside, module: ends},
        profile,
        model=MODEL,
    )
    root = schema_of(MODULE_ROOTS[module])
    return {
        (render(f.path, root, "wire"), f.rule, f.severity)
        for f in found
        if f.unit.steps[0] == FieldStep(module)
    }


def _running(settings: Raw) -> Sets:
    return running_sets({"deviceSettings": settings}, PROFILE, MODEL)


def _repairs(stored: Raw, layer: Layer, module: str) -> tuple[Repair, ...]:
    root = schema_of(MODULE_ROOTS[module])
    sets = _running(stored if module == "deviceSettings" else BESIDE)
    sets = sets if layer == "edge" else None
    return stored_repairs(root, stored, Scope(layer, module), sets=sets)


def _repair_rules(stored: Raw, layer: Layer, module: str) -> set[str]:
    return {
        str(r.reason["rule"]) if r.kind == "rule_broken" else r.kind
        for r in _repairs(stored, layer, module)
        if isinstance(r.reason, dict)
    }


@pytest.mark.parametrize("case", RULES, ids=lambda c: c.name)
def test_a_document_breaking_the_rule_is_refused(case: RuleCase) -> None:
    found = _judged(case.valid, case.broken, case.scope, case.module)
    assert (case.path, case.rule, "refusal") in found


@pytest.mark.parametrize("case", RULES, ids=lambda c: c.name)
def test_stored_data_breaking_the_rule_is_a_warning_and_a_repair(
    case: RuleCase,
) -> None:
    found = _judged(case.broken, case.broken, case.scope, case.module)
    assert (case.path, case.rule, "warning") in found
    if case.repaired:
        assert case.rule in _repair_rules(case.broken, case.scope, case.module)


@pytest.mark.parametrize("case", RULES, ids=lambda c: c.name)
def test_the_valid_module_breaks_nothing(case: RuleCase) -> None:
    assert _judged(case.valid, case.valid, case.scope, case.module) == set()
    assert _repairs(case.valid, case.scope, case.module) == ()


def _ge(name: str, **held: Any) -> Raw:
    return {"name": name, **held}


def _ds(routed: list[Raw], lan_interfaces: list[str]) -> Raw:
    segment = {"segmentId": 0, "name": "Global Segment", "type": "REGULAR"}
    return {
        "segments": [{"segment": segment}],
        "routedInterfaces": routed,
        "lan": {"interfaces": [{"name": n} for n in lan_interfaces]},
    }


def test_a_profile_bgp_neighbour_naming_a_loopback_is_no_finding() -> None:
    profile = _profile(bgp_neighbor_source="LO1")
    assert (
        judge_save("profile", {"deviceSettings": profile}, {"deviceSettings": profile})
        == ()
    )


def test_a_disabled_port_in_both_lists_is_no_finding() -> None:
    raw = _ds(routed=[_ge("GE4", disabled=True)], lan_interfaces=["GE4"])
    assert violations(DS, raw, EDGE, stored=ABSENT) == ()


def test_a_ha_port_only_the_profile_block_holds_is_not_run_by_the_edge() -> None:
    raw = _edge(ha={"enabled": True, "interface": "GE4"})
    raw["routedInterfaces"] = [r for r in raw["routedInterfaces"] if r["name"] != "GE4"]
    assert _judged(raw, raw, "edge") == {
        ("ha.interface", "reference_unknown", "warning")
    }


def test_the_violations_name_the_port() -> None:
    raw = _edge(slaves={"LAG1": ["GE5", "LAG2"], "LAG2": ["GE5"]})
    raw["lan"]["interfaces"].append(_wired("GE3"))
    found = violations(DS, raw, EDGE, stored=ABSENT)
    assert all(v.data.get("why") for v in found if v.rule == "lag_member_not_a_port")
    kinds = [v.data.get("kind") for v in found if v.rule == "lag_member_not_a_port"]
    assert kinds == ["LAG"]
    assert {(v.rule, v.data.get("name")) for v in found} == {
        ("lag_member_not_a_port", "LAG2"),
        ("lag_member_twice", "GE5"),
        ("port_in_two_lists", "GE3"),
    }


def _profile_config(models: dict[str, list[str]], **modules: Raw) -> dict[str, Any]:
    raw = copy.deepcopy(PROFILE_DS)
    raw["models"] = {
        model: {
            "routedInterfaces": [{"name": n, "segmentId": -1} for n in names],
            "lan": {"interfaces": []},
        }
        for model, names in models.items()
    }
    return _config(raw, **modules)


def test_a_stored_broken_selector_is_a_warning_beside_an_unrelated_edit() -> None:
    stored = _config(qos=_rule_matching(s_interface="GE8"))
    ends = _config(qos=_rule_matching(s_interface="GE8", dport_low=80))
    found = judge_save("edge", stored, ends, PROFILE, model=MODEL)
    assert [(f.rule, f.severity) for f in found] == [("reference_unknown", "warning")]


def test_a_profile_rule_naming_a_port_of_any_block_is_valid() -> None:
    profile = _profile_config(
        models={"edge510": ["GE1"], "edge5X0": ["LAN7"]},
        qos=_rule_matching(s_interface="LAN7"),
    )
    assert judge_save("profile", profile, profile) == ()


@pytest.mark.parametrize("vlan", [57, 88, 3952])
def test_a_route_naming_a_subinterface_routed_or_network_vlan_is_valid(
    vlan: int,
) -> None:
    raw = _route(vlanId=vlan)
    assert _judged(raw, raw, "edge", "QOS") == set()


def test_a_vlan_of_minus_one_is_never_a_member() -> None:
    raw = _edge()
    _row(raw, "GE3", "routedInterfaces")["vlanId"] = -1
    _row(raw, "GE3", "routedInterfaces")["subinterfaces"][0]["vlanId"] = -1
    assert -1 not in provided(DS, raw, EDGE)[("vlan", None)]


def _ha_on(port: str) -> Raw:
    segment = {"segmentId": 0, "name": "Global Segment", "type": "REGULAR"}
    return {
        "segments": [{"segment": segment}],
        "routedInterfaces": [{"name": "GE3"}],
        "lan": {"interfaces": []},
        "ha": {"enabled": True, "interface": port},
    }


def _unknown_repairs(raw: Raw, sets: Sets | None) -> list[str]:
    return [
        render(r.path, DS, "wire")
        for r in stored_repairs(DS, raw, EDGE, sets=sets)
        if isinstance(r.reason, dict) and r.reason.get("rule") == "reference_unknown"
    ]


def test_a_ha_port_only_the_profile_block_holds_is_no_repair() -> None:
    assert _unknown_repairs(_ha_on("GE1"), _running(_ha_on("GE1"))) == []


def test_an_edge_read_without_its_profile_gets_no_unknown_reference_repair() -> None:
    assert _unknown_repairs(_ha_on("GE1"), None) == []


def test_a_ha_port_named_nowhere_is_a_repair_once_the_profile_is_read() -> None:
    raw = _ha_on("GE99")
    assert _unknown_repairs(raw, _running(raw)) == ["ha.interface"]


def _subinterface_plan(
    segment: int | None, edits: Raw, kind: str = "SUB_INTERFACE", parent: int = 0
) -> Any:
    raw = _edge()
    ge3 = _row(raw, "GE3", "routedInterfaces")
    ge3["segmentId"] = parent
    sub = ge3["subinterfaces"][0]
    sub.pop("segmentId")
    sub.update(override=True, subinterfaceType=kind)
    if segment is not None:
        sub["segmentId"] = segment
    units = {"deviceSettings": Unit("deviceSettings", 10, 5, raw, {})}
    return plan_configuration(
        "edge", 100, units, {"deviceSettings": edits}, Facts(), Context()
    )


def _sub_segment(segment: int) -> Raw:
    return {
        "routed_interfaces": {"GE3": {"subinterfaces": {"10": {"segment_id": segment}}}}
    }


def test_a_sub_interface_set_to_segment_id_minus_one_is_still_refused() -> None:
    plan = _subinterface_plan(0, _sub_segment(-1))
    (found,) = refusals(plan.findings)
    assert found.rule == "subinterface_needs_segment"
    assert found.data == {
        "interface": "GE3",
        "subinterface": 10,
        "why": (
            "Subinterface GE3:10 has segmentId -1, which only a parent interface"
            " may have. Bind it to a segment."
        ),
    }


def test_a_stored_unbound_subinterface_is_a_warning() -> None:
    plan = _subinterface_plan(-1, {})
    found = [f for f in plan.findings if f.rule == "subinterface_needs_segment"]
    assert [(f.rule, f.severity) for f in found] == [
        ("subinterface_needs_segment", "warning")
    ]


def test_a_subinterface_without_a_segment_id_is_found() -> None:
    held: Json = {
        "routedInterfaces": [{"name": "GE3", "subinterfaces": [{"subinterfaceId": 10}]}]
    }
    ((name, _),) = checks.subinterface_needs_segment(held)
    assert name == "subinterface_needs_segment"


def test_a_subinterface_without_a_segment_id_is_refused() -> None:
    added = {"_op": "add", "subinterface_type": "SUB_INTERFACE"}
    edits = {"routed_interfaces": {"GE3": {"subinterfaces": {"20": added}}}}
    plan = _subinterface_plan(0, edits)
    assert [(f.rule, f.data["subinterface"]) for f in refusals(plan.findings)] == [
        ("subinterface_needs_segment", 20)
    ]


def test_a_bound_subinterface_of_an_unbound_parent_is_accepted() -> None:
    parent: dict[str, Json] = {
        "name": "GE3",
        "segmentId": -1,
        "wanOverlay": "AUTO_DISCOVERED",
    }
    parent["subinterfaces"] = [{"subinterfaceId": 10, "segmentId": 2}]
    held: Json = {"routedInterfaces": [parent]}
    assert checks.subinterface_needs_segment(held) == ()


def test_a_profile_model_subinterface_set_to_segment_id_minus_one_is_refused() -> None:
    broken = copy.deepcopy(PROFILE_DS)
    rows = broken["models"][MODEL]["routedInterfaces"]
    sub = next(
        s
        for r in rows
        for s in r.get("subinterfaces", ())
        if s["subinterfaceType"] == "SUB_INTERFACE"
    )
    sub["segmentId"] = -1
    found = _judged(PROFILE_DS, broken, "profile")
    assert {(r, v) for _, r, v in found} == {("subinterface_needs_segment", "refusal")}


def test_a_secondary_ip_set_to_another_segment_is_refused() -> None:
    plan = _subinterface_plan(
        None, _sub_segment(0), "SECONDARY_IP", parent=OTHER_SEGMENT
    )
    (found,) = refusals(plan.findings)
    assert found.rule == "secondary_ip_follows_parent"
    assert found.data == {
        "interface": "GE3",
        "subinterface": 10,
        "segment": 0,
        "parent_segment": OTHER_SEGMENT,
        "why": (
            "Subinterface GE3:10 is a secondary IP, so it takes its parent's"
            f" segment {OTHER_SEGMENT}; it cannot be set."
        ),
    }


def test_a_stored_secondary_ip_on_another_segment_is_a_warning() -> None:
    plan = _subinterface_plan(0, {}, "SECONDARY_IP", parent=OTHER_SEGMENT)
    found = [f for f in plan.findings if f.rule == "secondary_ip_follows_parent"]
    assert [(f.rule, f.severity) for f in found] == [
        ("secondary_ip_follows_parent", "warning")
    ]


def test_a_secondary_ip_without_a_segment_id_is_accepted() -> None:
    plan = _subinterface_plan(None, {}, "SECONDARY_IP", parent=OTHER_SEGMENT)
    assert not {
        f.rule
        for f in plan.findings
        if f.rule in {"subinterface_needs_segment", "secondary_ip_follows_parent"}
    }


def test_a_secondary_ip_under_an_unbound_parent_set_to_zero_is_accepted() -> None:
    plan = _subinterface_plan(None, _sub_segment(0), "SECONDARY_IP", parent=-1)
    assert refusals(plan.findings) == ()


def test_a_secondary_ip_is_a_member_of_its_parents_segment() -> None:
    sub: dict[str, Json] = {
        "subinterfaceId": 5,
        "subinterfaceType": "SECONDARY_IP",
        "segmentId": 2,
    }
    settings: Json = {
        "routedInterfaces": [{"name": "GE2", "segmentId": 3, "subinterfaces": [sub]}]
    }
    assert interface_segments(settings) == {
        "ge2": frozenset({3}),
        "ge2:5": frozenset({3}),
    }


def test_an_unknown_ospf_area_on_a_secondary_ip_names_its_parents_segment() -> None:
    sub: dict[str, Json] = {
        "subinterfaceId": 5,
        "subinterfaceType": "SECONDARY_IP",
        "segmentId": -1,
        "ospf": {"enabled": True, "area": [9]},
    }
    settings: Json = {
        "segments": [
            {"segment": {"segmentId": n}, "ospf": {"areas": [{"id": 1}]}}
            for n in (0, OTHER_SEGMENT)
        ],
        "routedInterfaces": [
            {"name": "GE2", "segmentId": OTHER_SEGMENT, "subinterfaces": [sub]}
        ],
    }
    ((rule, data),) = checks.ospf_area_known(settings, None)
    assert rule == "ospf_area_known"
    assert data["segment"] == OTHER_SEGMENT
    assert "segmentId -1" not in str(data["why"])


def _secondary_dhcp_plan(edits: Raw) -> Any:
    raw = _edge()
    ge3 = _row(raw, "GE3", "routedInterfaces")
    ge3["subinterfaces"][0]["addressing"] = {"type": "DHCP"}
    ge3["subinterfaces"].append(
        {
            "subinterfaceId": 11,
            "segmentId": 0,
            "subinterfaceType": "SUB_INTERFACE",
            "vlanId": 58,
        }
    )
    units = {"deviceSettings": Unit("deviceSettings", 10, 5, raw, {})}
    return plan_configuration(
        "edge", 100, units, {"deviceSettings": edits}, Facts(), Context()
    )


def _secondary_findings(edits: Raw) -> list[tuple[str, str]]:
    plan = _secondary_dhcp_plan(edits)
    return [
        (f.rule, f.severity)
        for f in plan.findings
        if f.rule == "secondary_ip_static_only"
    ]


def test_a_stored_dhcp_secondary_ip_warns_beside_a_sibling_subinterface_edit() -> None:
    edits = {"routed_interfaces": {"GE3": {"subinterfaces": {"11": {"vlan_id": 59}}}}}
    assert _secondary_findings(edits) == [("secondary_ip_static_only", "warning")]


def test_a_document_stating_a_dhcp_secondary_ips_addressing_is_refused() -> None:
    stated = {"addressing": {"type_": "DHCP"}}
    edits = {"routed_interfaces": {"GE3": {"subinterfaces": {"10": stated}}}}
    assert _secondary_findings(edits) == [("secondary_ip_static_only", "refusal")]


def test_a_secondary_ip_without_addressing_reports_the_dhcp_default() -> None:
    row: Json = {"subinterfaceId": 10, "subinterfaceType": "SECONDARY_IP"}
    ((rule, data),) = checks.secondary_ip_unaddressed(row)
    assert (rule, data["subinterface"], data["type"]) == (
        "secondary_ip_static_only",
        10,
        "DHCP",
    )
    assert set(data) == {"subinterface", "type", "why"}
    assert checks.secondary_ip_static_only(row) == ()
