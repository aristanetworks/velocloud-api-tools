from typing import Any, Final

import pytest
from lab_vco import LabVco
from pyvelo.core import Origin
from pyvelo.manage.bindings.base import Names
from pyvelo.manage.snapshot import NOTHING_READ, EdgeWire, ProfileWire
from pyvelo.view import facts
from pyvelo.view.facts import Fact
from pyvelo.view.layers import Subject
from pyvelo.view.not_covered import NOT_COVERED
from view_helpers import changed

SEGMENT = {"name": "Voice", "segmentId": 1}
EDGE, PROFILE = Origin.EDGE, Origin.PROFILE
SWITCHES: Final = {one.key: one for one in (*facts.ROUTING, *facts.SERVICES)}


def subject(edge: Any = None, profile: Any = None) -> Subject:
    def modules(data: Any) -> Any:
        return {"deviceSettings": {"data": data or {}}}

    return Subject(
        EdgeWire({"name": "e"}, modules(edge), None),
        ProfileWire({"name": "p"}, modules(profile)),
        Names.of(NOTHING_READ),
        {},
    )


def segment(**held: Any) -> dict[str, Any]:
    return {"segments": [{"segment": SEGMENT, **held}]}


def test_static_routes_are_read_from_both_layers() -> None:
    route = {
        "destination": "10.50.0.0",
        "cidrPrefix": "16",
        "gateway": "10.2.10.9",
        "wanInterface": "GE3",
        "subinterfaceId": 100,
        "sourceIp": "10.2.10.1",
        "cost": 5,
        "preferred": False,
        "advertise": False,
        "description": "to the\nlab",
        "icmpProbeLogicalId": "x",
        "vlanId": 7,
    }
    plain = {"destination": "0.0.0.0", "cidrPrefix": 0, "gateway": "10.0.0.1"}
    found = facts.static_routes(
        subject(
            segment(routes={"static": [route]}), segment(routes={"static": [plain]})
        )
    )
    assert found == (
        Fact(
            "static route",
            EDGE,
            "10.50.0.0/16 via 10.2.10.9 on GE3 subinterface 100 vlan 7"
            " source 10.2.10.1 cost 5, not preferred,"
            ' not advertised, only while its ICMP probe answers, "to the\\nlab"',
            "Voice",
        ),
        Fact("static route", PROFILE, "0.0.0.0/0 via 10.0.0.1", "Voice"),
    )


def test_ipv6_and_nsd_routes_count_as_static_routes() -> None:
    v6 = {"destination": "2001:db8::", "cidrPrefix": "32", "gateway": "2001:db8::1"}
    nsd = {"destination": "10.9.0.0", "cidrPrefix": "16", "name": "dc-tunnel"}
    found = facts.static_routes(
        subject(segment(routes={"staticV6": [v6], "nsd": [nsd]}))
    )
    assert [one.text for one in found] == [
        "2001:db8::/32 via 2001:db8::1",
        "10.9.0.0/16 through NSD dc-tunnel",
    ]


STATIC: Final[dict[str, Any]] = {
    "destination": "10.50.0.0",
    "cidrPrefix": "16",
    "netmask": "255.255.0.0",
    "sourceIp": "10.2.10.1",
    "gateway": "10.2.10.9",
    "cost": 1,
    "preferred": True,
    "advertise": True,
    "description": "to the lab",
    "wanInterface": "GE3",
    "icmpProbeLogicalId": None,
    "vlanId": 7,
    "subinterfaceId": 100,
}
NSD: Final[dict[str, Any]] = {
    "name": "dc-tunnel",
    "nsd": "dc",
    "destination": "10.60.0.0",
    "cidrPrefix": "16",
    "cost": 7,
    "preferred": False,
    "advertise": False,
}
VIA_EDGE: Final[dict[str, Any]] = {**NSD, "gateway": "PRIMARY"}
VIA_GATEWAY: Final[dict[str, Any]] = {
    **NSD,
    "nextHop": ["10.0.0.1", "10.0.0.2"],
    "gatewayName": "gateway-1",
}
STATIC_KEYS: Final = frozenset(STATIC)
NSD_KEYS: Final = frozenset(NSD) | {
    "cidrIp",
    "ipVersion",
    "isStatic",
    "netMask",
    "nsdLogicalId",
    "nsdType",
}
VIA_EDGE_KEYS: Final = NSD_KEYS | {"gateway", "metric", "tunnelProtocol"}
VIA_GATEWAY_KEYS: Final = NSD_KEYS | {"gatewayLogicalId", "gatewayName", "nextHop"}
STATED_TWICE: Final = frozenset({"netmask", "netMask", "cidrIp", "ipVersion"})
IDS_OF_WHAT_IS_NAMED: Final = frozenset({"nsdLogicalId", "gatewayLogicalId"})


def route_text(kind: str, row: dict[str, Any]) -> str:
    [found] = facts.static_routes(subject(segment(routes={kind: [row]})))
    return found.text


@pytest.mark.parametrize(
    ("kind", "keys", "row"),
    [
        ("static", STATIC_KEYS, STATIC),
        ("staticV6", STATIC_KEYS, STATIC),
        ("nsd", VIA_EDGE_KEYS, VIA_EDGE),
        ("nsd", VIA_GATEWAY_KEYS, VIA_GATEWAY),
        ("nsdV6", VIA_GATEWAY_KEYS, VIA_GATEWAY),
    ],
)
def test_each_field_of_a_route_is_printed_or_said_to_be_left_out(
    kind: str, keys: frozenset[str], row: dict[str, Any]
) -> None:
    before = route_text(kind, row)
    silent = {
        key
        for key in keys
        if route_text(kind, {**row, key: changed(row.get(key))}) == before
    }
    assert silent == keys & (
        STATED_TWICE | IDS_OF_WHAT_IS_NAMED | facts.NSD_ROUTE_LEFT_OUT.keys()
    )


def test_what_a_route_leaves_out_is_said_to_be_not_covered() -> None:
    [gap] = [one.what for one in NOT_COVERED if "routes through an NSD" in one.what]
    assert facts.NSD_ROUTE_LEFT_OUT
    assert all(what in gap for what in facts.NSD_ROUTE_LEFT_OUT.values())


def test_a_route_whose_gateway_has_only_an_id_says_so() -> None:
    row = {**NSD, "gatewayLogicalId": "made-up-1", "nextHop": []}
    assert "name dc-tunnel gateway without a name cost 7" in route_text("nsd", row)


def test_a_route_through_an_nsd_gives_its_gateway_cost_and_use() -> None:
    assert route_text("nsd", VIA_EDGE) == (
        "10.60.0.0/16 through NSD dc name dc-tunnel gateway PRIMARY cost 7,"
        " not preferred, not advertised"
    )
    assert route_text("nsd", VIA_GATEWAY) == (
        "10.60.0.0/16 through NSD dc name dc-tunnel gateway gateway-1"
        " next hops 10.0.0.1 10.0.0.2 cost 7, not preferred, not advertised"
    )


@pytest.mark.parametrize("key", ["bgp", "ospf", "ntp", "syslog", "netflow"])
def test_a_segment_switch_is_given_for_each_layer_that_stores_it(key: str) -> None:
    on, off = {"enabled": True}, {"enabled": False}
    switch = SWITCHES[key]
    found = switch.read(subject(segment(**{key: on}), segment(**{key: off})))
    assert found == (
        Fact(switch.name, EDGE, "ON", "Voice", on=True),
        Fact(switch.name, PROFILE, "off", "Voice", on=False),
    )
    assert switch.read(subject()) == ()


def test_an_edge_block_is_given_as_stored_whatever_its_override_says() -> None:
    block = {"enabled": True, "override": False}
    [found] = SWITCHES["syslog"].read(subject(segment(syslog=block)))
    assert found.text == "ON"


def test_ospf_for_ipv6_alone_is_on() -> None:
    block = {"enabled": False, "v6Detail": {"enabled": True}}
    [found] = SWITCHES["ospf"].read(subject(profile=segment(ospf=block)))
    assert (found.text, found.on) == ("ON for IPv6 only", True)


def test_the_servers_and_collectors_of_a_service_are_named() -> None:
    [ntp] = SWITCHES["ntp"].read(
        subject(profile=segment(ntp={"enabled": True, "servers": [{"server": "n1"}]}))
    )
    assert ntp.text == "ON, servers n1"
    collectors = [{"host": "10.0.0.5"}, {"host": "10.0.0.6"}]
    [syslog] = SWITCHES["syslog"].read(
        subject(profile=segment(syslog={"enabled": True, "collectors": collectors}))
    )
    assert syslog.text == "ON, collectors 10.0.0.5, 10.0.0.6"
    [netflow] = SWITCHES["netflow"].read(
        subject(
            profile=segment(
                netflow={"enabled": True, "collectors": [{}], "version": 10}
            )
        )
    )
    assert netflow.text == "ON, 1 collector"


def test_high_availability_names_its_port() -> None:
    on = {"enabled": True, "interface": "GE1"}
    [found] = SWITCHES["ha"].read(subject({"ha": on}))
    assert found == Fact("HA", EDGE, "ON, interface GE1", on=True)
    [off] = SWITCHES["ha"].read(subject({"ha": {"enabled": False}}, {"ha": {}}))
    assert (off.text, off.on) == ("off", False)


def test_the_snmp_versions_that_are_on_are_named_without_the_community() -> None:
    v2c = {"enabled": True, "community": "public", "allowedIp": ["10.0.0.9"]}
    block = {"port": 161, "snmpv2c": v2c, "snmpv3": {"enabled": False}}
    [found] = SWITCHES["snmp"].read(subject(profile=segment(snmp=block)))
    assert found == Fact(
        "SNMP", PROFILE, "v2c ON for 10.0.0.9, v3 off, port 161", "Voice", on=True
    )


def test_a_block_outside_the_segments_is_read_too() -> None:
    [found] = SWITCHES["ntp"].read(subject({"ntp": {"enabled": True, "servers": []}}))
    assert found == Fact("NTP", EDGE, "ON", on=True)


def test_the_captures_state_every_switch() -> None:
    vco = LabVco("19-spoke1-activated")
    profile: Any = vco.profiles["ut1-spoke"]["modules"]
    edge: Any = vco.edges["ut1-spoke-2"]["modules"]
    about = subject(edge["deviceSettings"]["data"], profile["deviceSettings"]["data"])
    assert len(SWITCHES) == 7
    for switch in SWITCHES.values():
        assert [one.on for one in switch.read(about)] == [False]
