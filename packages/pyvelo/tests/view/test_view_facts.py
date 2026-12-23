from collections.abc import Callable
from typing import Any

import pytest
from lab_vco import LabVco
from pyvelo.core import Origin
from pyvelo.manage.bindings.base import Names
from pyvelo.manage.snapshot import NOTHING_READ, EdgeWire, ProfileWire
from pyvelo.view import facts
from pyvelo.view.facts import Fact
from pyvelo.view.layers import Subject

SEGMENT = {"name": "Voice", "segmentId": 1}
EDGE, PROFILE = Origin.EDGE, Origin.PROFILE


def subject(edge: Any = None, profile: Any = None) -> Subject:
    def modules(data: Any) -> Any:
        return {"deviceSettings": {"data": data or {}}}

    return Subject(
        EdgeWire({"name": "e"}, modules(edge), None),
        ProfileWire({"name": "p"}, modules(profile)),
        Names.of(NOTHING_READ),
    )


def segment(**held: Any) -> dict[str, Any]:
    return {"segments": [{"segment": SEGMENT, **held}]}


def test_static_routes_are_read_from_both_layers() -> None:
    route = {
        "destination": "10.50.0.0",
        "cidrPrefix": "16",
        "gateway": "10.2.10.9",
        "wanInterface": "GE3",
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
            "10.50.0.0/16 via 10.2.10.9 on GE3 vlan 7 cost 5, not preferred,"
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


@pytest.mark.parametrize(
    ("read", "key", "name"),
    [
        (facts.bgp, "bgp", "BGP"),
        (facts.ospf, "ospf", "OSPF"),
        (facts.ntp, "ntp", "NTP"),
        (facts.syslog, "syslog", "syslog"),
        (facts.netflow, "netflow", "NetFlow"),
    ],
)
def test_a_segment_switch_is_given_for_each_layer_that_stores_it(
    read: Callable[[Subject], tuple[Fact, ...]], key: str, name: str
) -> None:
    on, off = {"enabled": True}, {"enabled": False}
    found = read(subject(segment(**{key: on}), segment(**{key: off})))
    assert found == (
        Fact(name, EDGE, "ON", "Voice", on=True),
        Fact(name, PROFILE, "off", "Voice", on=False),
    )
    assert read(subject()) == ()


def test_an_edge_block_is_given_as_stored_whatever_its_override_says() -> None:
    block = {"enabled": True, "override": False}
    [found] = facts.syslog(subject(segment(syslog=block)))
    assert found.text == "ON"


def test_ospf_for_ipv6_alone_is_on() -> None:
    block = {"enabled": False, "v6Detail": {"enabled": True}}
    [found] = facts.ospf(subject(profile=segment(ospf=block)))
    assert (found.text, found.on) == ("ON for IPv6 only", True)


def test_the_servers_and_collectors_of_a_service_are_named() -> None:
    [ntp] = facts.ntp(
        subject(profile=segment(ntp={"enabled": True, "servers": [{"server": "n1"}]}))
    )
    assert ntp.text == "ON, servers n1"
    collectors = [{"host": "10.0.0.5"}, {"host": "10.0.0.6"}]
    [syslog] = facts.syslog(
        subject(profile=segment(syslog={"enabled": True, "collectors": collectors}))
    )
    assert syslog.text == "ON, collectors 10.0.0.5, 10.0.0.6"
    [netflow] = facts.netflow(
        subject(
            profile=segment(
                netflow={"enabled": True, "collectors": [{}], "version": 10}
            )
        )
    )
    assert netflow.text == "ON, 1 collector"


def test_high_availability_names_its_port() -> None:
    on = {"enabled": True, "interface": "GE1"}
    [found] = facts.high_availability(subject({"ha": on}))
    assert found == Fact("HA", EDGE, "ON, interface GE1", on=True)
    [off] = facts.high_availability(subject({"ha": {"enabled": False}}, {"ha": {}}))
    assert (off.text, off.on) == ("off", False)


def test_the_snmp_versions_that_are_on_are_named_without_the_community() -> None:
    v2c = {"enabled": True, "community": "public", "allowedIp": ["10.0.0.9"]}
    block = {"port": 161, "snmpv2c": v2c, "snmpv3": {"enabled": False}}
    [found] = facts.snmp(subject(profile=segment(snmp=block)))
    assert found == Fact(
        "SNMP", PROFILE, "v2c ON for 10.0.0.9, v3 off, port 161", "Voice", on=True
    )


def test_a_block_outside_the_segments_is_read_too() -> None:
    [found] = facts.ntp(subject({"ntp": {"enabled": True, "servers": []}}))
    assert found == Fact("NTP", EDGE, "ON", on=True)


def test_the_captures_state_every_switch() -> None:
    vco = LabVco("19-spoke1-activated")
    profile: Any = vco.profiles["ut1-spoke"]["modules"]
    edge: Any = vco.edges["ut1-spoke-2"]["modules"]
    about = subject(edge["deviceSettings"]["data"], profile["deviceSettings"]["data"])
    for read in (
        facts.bgp,
        facts.ospf,
        facts.high_availability,
        facts.snmp,
        facts.ntp,
        facts.syslog,
        facts.netflow,
    ):
        assert [one.on for one in read(about)] == [False]
