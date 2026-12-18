import dataclasses
from collections.abc import Mapping
from datetime import timedelta
from ipaddress import IPv4Address, IPv4Interface
from typing import Final, NamedTuple

import pytest
from lab_stages import VLAN_UI, edge_at, edited, readable
from put_context import desired_at
from pyvelo.config.bindings.base import Unrepresentable
from pyvelo.config.bindings.desired import PutError
from pyvelo.config.bindings.edge_vlans_get import EDGE_VLANS
from pyvelo.config.bindings.helpers import as_object
from pyvelo.config.bindings.puts import EDGE_VLANS_PUT
from pyvelo.config.bindings.vlan_dhcp_get import NO_RELAY
from pyvelo.config.bindings.vlans_get import networks, vlan_id_of
from pyvelo.config.model.edge import EdgeVlan, FixedIp
from pyvelo.config.model.vlan import DhcpOff, DhcpRelay, DhcpServer, Shared, Vlan
from pyvelo.config.snapshot import EdgeWire
from pyvelo.core.json import ABSENT, Json, Value
from vlan_cases import (
    BASE,
    NAME,
    RELAY,
    RELAY_STORED,
    ReadCase,
    WriteCase,
    check_read,
    check_write,
    dhcp_table,
    row_changed,
    with_dhcp,
)

ROWS: Final = (
    "ping response",
    "DNS proxy",
    "advertise",
    "DHCP server",
    "DHCP relay",
    "DHCP off",
    "profile fixed IPs",
)
EDGE_ROWS: Final = (
    "edge fixed IPs",
    "edge fixed IPs under relay or off",
    "edge row vs profile",
    "edge prefix after a UI save",
    "edge first address",
)
SHARED: Final = Vlan(
    vlan_id=30, addressing=Shared(mode="shared", address=IPv4Interface("10.9.30.1/24"))
)

OFF: Final = DhcpOff(mode="off")


def _off(field: str) -> dict[str, Vlan]:
    return {NAME: BASE.model_copy(update={field: False})}


PRINTER_ROW: Final[dict[str, Json]] = {
    "macAddress": "00:00:5e:00:53:01",
    "lanIp": "10.71.1.20",
    "description": "printer",
}
CAMERA_ROW: Final[dict[str, Json]] = {
    "macAddress": "00:00:5E:00:53:02",
    "lanIp": "10.71.1.21",
    "description": "",
}


READS: Final = (
    ReadCase("ping response", {"pingResponse": True}, {"ping_response": True}),
    ReadCase("ping response", {"pingResponse": False}, {"ping_response": False}),
    ReadCase("ping response", {"pingResponse": None}, {"ping_response": False}),
    ReadCase("ping response", {"pingResponse": ABSENT}, {"ping_response": False}),
    ReadCase(
        "ping response",
        {"pingResponse": "yes"},
        ": pingResponse: Input should be a valid boolean",
    ),
    ReadCase("DNS proxy", {"dnsProxy": True}, {"dns_proxy": True}),
    ReadCase("DNS proxy", {"dnsProxy": False}, {"dns_proxy": False}),
    ReadCase("DNS proxy", {"dnsProxy": ABSENT}, ": dnsProxy: Field required"),
    ReadCase(
        "DNS proxy", {"dnsProxy": 1}, ": dnsProxy: Input should be a valid boolean"
    ),
    ReadCase("advertise", {"advertise": True}, {"advertise": True}),
    ReadCase("advertise", {"advertise": False}, {"advertise": False}),
    ReadCase("advertise", {"advertise": ABSENT}, ": advertise: Field required"),
    ReadCase(
        "advertise", {"advertise": None}, ": advertise: Input should be a valid boolean"
    ),
    ReadCase("DHCP server", dhcp_table(), {"dhcp": DhcpServer(mode="server")}),
    ReadCase(
        "DHCP server", dhcp_table({"servers": []}), {"dhcp": DhcpServer(mode="server")}
    ),
    ReadCase("DHCP server", dhcp_table(ABSENT), {"dhcp": DhcpServer(mode="server")}),
    ReadCase(
        "DHCP server",
        dhcp_table(lease=3600),
        {"dhcp": DhcpServer(mode="server", lease=timedelta(hours=1))},
    ),
    ReadCase(
        "DHCP server",
        dhcp_table({"enabled": False, "servers": ["10.0.0.67"]}),
        ": dhcp.dhcpRelay.enabled is false but dhcp.dhcpRelay.servers is 10.0.0.67",
    ),
    ReadCase(
        "DHCP server",
        dhcp_table({**NO_RELAY, "sourceFromSecondaryIp": True}),
        ": dhcp.dhcpRelay: sourceFromSecondaryIp is true, not false",
    ),
    ReadCase("DHCP server", dhcp_table(lease=0), ": dhcp.leaseTimeSeconds is 0"),
    ReadCase(
        "DHCP relay",
        dhcp_table(RELAY_STORED),
        {"dhcp": RELAY},
    ),
    ReadCase(
        "DHCP relay",
        dhcp_table(
            {"servers": ["10.0.0.67", "10.0.0.68"], "sourceFromSecondaryIp": True}
        ),
        {
            "dhcp": DhcpRelay(
                mode="relay",
                servers=(IPv4Address("10.0.0.67"), IPv4Address("10.0.0.68")),
                source_from_secondary=True,
            )
        },
    ),
    ReadCase(
        "DHCP relay",
        dhcp_table({"enabled": True, "servers": ["10.0.0.67"]}),
        {"dhcp": RELAY},
    ),
    ReadCase(
        "DHCP relay",
        dhcp_table({"servers": ["10.0.0.67"]}, lease=None, options=[{"option": 6}]),
        {"dhcp": RELAY},
    ),
    ReadCase(
        "DHCP relay",
        dhcp_table({**NO_RELAY, "enabled": True}),
        ": dhcp.dhcpRelay: enabled is true, not false",
    ),
    ReadCase(
        "DHCP relay",
        dhcp_table({"servers": ["relay.example.net"]}),
        ": dhcp.dhcpRelay.servers: Expected 4 octets in 'relay.example.net'",
    ),
    ReadCase(
        "DHCP relay",
        dhcp_table({"servers": ["10.0.0.67", "10.0.0.67"]}),
        ": servers: listed more than once: 10.0.0.67; list each once",
    ),
    ReadCase(
        "DHCP relay",
        dhcp_table({"servers": "10.0.0.67"}),
        ": dhcp.dhcpRelay.servers: Input should be a valid list",
    ),
    ReadCase("DHCP off", dhcp_table(enabled=False), {"dhcp": OFF}),
    ReadCase(
        "DHCP off",
        dhcp_table(enabled=False, lease=None, options=[{"option": 6}]),
        {"dhcp": OFF},
    ),
    ReadCase(
        "DHCP off",
        dhcp_table({"servers": ["10.0.0.67"]}, enabled=False),
        ": DHCP is off but dhcp.dhcpRelay.servers is 10.0.0.67",
    ),
    ReadCase("profile fixed IPs", {"fixedIp": []}, {}),
    ReadCase("profile fixed IPs", {"fixedIp": None}, {}),
    ReadCase("profile fixed IPs", {"fixedIp": ABSENT}, {}),
    ReadCase(
        "profile fixed IPs",
        {"fixedIp": [{"lanIp": "10.0.0.20"}]},
        ': fixedIp is [{"lanIp":"10.0.0.20"}]; fixed IPs are set per edge',
    ),
)
WRITES: Final = (
    WriteCase("ping response", _off("ping_response"), {NAME: {"pingResponse": False}}),
    WriteCase("DNS proxy", _off("dns_proxy"), {NAME: {"dnsProxy": False}}),
    WriteCase("advertise", _off("advertise"), {NAME: {"advertise": False}}),
    WriteCase(
        "advertise",
        {NAME: BASE, "sh": SHARED},
        {"sh": {"advertise": True, "pingResponse": True, "dnsProxy": True}},
    ),
    WriteCase(
        "advertise",
        {NAME: BASE, "sh": SHARED.model_copy(update={"advertise": False})},
        {"sh": {"advertise": False}},
    ),
    WriteCase(
        "DHCP server",
        with_dhcp(DhcpServer(mode="server", lease=timedelta(hours=1))),
        {NAME: dhcp_table(lease=3600)},
    ),
    WriteCase(
        "DHCP server",
        with_dhcp(DhcpServer(mode="server")),
        {NAME: dhcp_table()},
        stored=dhcp_table({"servers": ["10.0.0.67"]}, options=[{"option": 6}]),
    ),
    WriteCase(
        "DHCP relay",
        with_dhcp(RELAY.model_copy(update={"source_from_secondary": True})),
        {NAME: dhcp_table({"servers": ["10.0.0.67"], "sourceFromSecondaryIp": True})},
    ),
    WriteCase(
        "DHCP relay",
        with_dhcp(RELAY),
        {
            NAME: dhcp_table(
                {"servers": ["10.0.0.67"], "sourceFromSecondaryIp": False},
                lease=3600,
                options=[{"option": 6}],
            )
        },
        stored=dhcp_table(lease=3600, options=[{"option": 6}]),
    ),
    WriteCase("DHCP off", with_dhcp(OFF), {NAME: dhcp_table(enabled=False)}),
    WriteCase(
        "DHCP off",
        with_dhcp(OFF),
        {NAME: dhcp_table(enabled=False, lease=3600, options=[{"option": 6}])},
        stored=dhcp_table(
            {"servers": ["10.0.0.67"]}, lease=3600, options=[{"option": 6}]
        ),
    ),
    WriteCase("profile fixed IPs", {NAME: BASE, "sh": SHARED}, {"sh": {"fixedIp": []}}),
)

EDGE_STAGE: Final = "10-fixed-ip"
EDGE_WIRE: Final = edge_at(EDGE_STAGE, "chk-vlan-e", VLAN_UI)
EDGE_ADDRESS: Final = IPv4Interface("10.71.1.1/24")
PRINTER: Final = FixedIp(
    mac="00:00:5e:00:53:01", address=IPv4Address("10.71.1.20"), description="printer"
)
CAMERA: Final = FixedIp(mac="00:00:5E:00:53:02", address=IPv4Address("10.71.1.21"))
ADDRESSED: Final = EdgeVlan(address=EDGE_ADDRESS)
WITH_PRINTER: Final = EdgeVlan(address=EDGE_ADDRESS, fixed=(PRINTER,))
UNADDRESSED: Final[dict[str, Value]] = {"cidrIp": None, "fixedIp": []}
NO_NOTE: Final = {"description": ""}
CAMERA_NO_NOTE_ROW: Final[dict[str, Json]] = {
    "macAddress": "00:00:5E:00:53:02",
    "lanIp": "10.71.1.21",
}
SHARED_VLAN_ID: Final = 30
OSPF: Final[dict[str, Json]] = {"enabled": False}
DHCP: Final = as_object(dhcp_table()["dhcp"])
INHERITED: Final[dict[str, Json]] = {
    "override": False,
    "ospf": OSPF | {"override": False},
    "dhcp": DHCP | {"override": False},
}
FIRST: Final[dict[str, Value]] = {
    "cidrIp": None,
    "fixedIp": ABSENT,
    "override": ABSENT,
    "ospf": ABSENT,
    **dhcp_table(),
}


class EdgeReadCase(NamedTuple):
    row: str
    wire: Mapping[str, Value]
    reads: EdgeVlan | None | str
    vlan_id: int = 1
    profile: Mapping[str, Value] = {}


class EdgeWriteCase(NamedTuple):
    row: str
    vlan: EdgeVlan | None
    writes: Mapping[str, Value]
    stored: Mapping[str, Value] = {}
    profile: Mapping[str, Value] = {}


EDGE_READS: Final = (
    EdgeReadCase("edge fixed IPs", {}, WITH_PRINTER),
    EdgeReadCase(
        "edge fixed IPs",
        {"fixedIp": [PRINTER_ROW, CAMERA_ROW]},
        EdgeVlan(address=EDGE_ADDRESS, fixed=(PRINTER, CAMERA)),
    ),
    EdgeReadCase("edge fixed IPs", {"fixedIp": []}, ADDRESSED),
    EdgeReadCase("edge fixed IPs", {"fixedIp": None}, ADDRESSED),
    EdgeReadCase("edge fixed IPs", {"fixedIp": ABSENT}, ADDRESSED),
    EdgeReadCase(
        "edge fixed IPs",
        {"fixedIp": [PRINTER_ROW | {"hostname": "printer"}]},
        " fixedIp[0]: has key hostname",
    ),
    EdgeReadCase(
        "edge fixed IPs",
        {"fixedIp": [{"macAddress": "00:00:5e:00:53:01", "lanIp": "10.71.1.20"}]},
        EdgeVlan(address=EDGE_ADDRESS, fixed=(PRINTER.model_copy(update=NO_NOTE),)),
    ),
    EdgeReadCase(
        "edge fixed IPs", {"fixedIp": "none"}, ': fixedIp is "none", not a list'
    ),
    EdgeReadCase(
        "edge fixed IPs", {"fixedIp": [7]}, " fixedIp[0]: 7 is not a fixed IP"
    ),
    EdgeReadCase(
        "edge fixed IPs",
        {"fixedIp": [PRINTER_ROW | {"macAddress": "00:00:5e:00:53"}]},
        " fixedIp[0]: mac: String should match pattern"
        " '^[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5}$'",
    ),
    EdgeReadCase(
        "edge fixed IPs",
        {"fixedIp": [PRINTER_ROW | {"lanIp": "10.72.1.20"}]},
        ': fixed["0"]: 10.72.1.20 is outside 10.71.1.0/24;'
        " write an address in the network",
    ),
    *(
        EdgeReadCase(
            "edge fixed IPs",
            {"fixedIp": [PRINTER_ROW | {"lanIp": address}]},
            f': fixed["0"]: {address} is {what}; write another address',
        )
        for address, what in (
            ("10.71.1.1", "the edge's own address on the VLAN"),
            ("10.71.1.0", "the network address of 10.71.1.0/24"),
            ("10.71.1.255", "the broadcast address of 10.71.1.0/24"),
        )
    ),
    EdgeReadCase(
        "edge fixed IPs",
        {"fixedIp": [PRINTER_ROW, CAMERA_ROW | {"macAddress": "00:00:5E:00:53:01"}]},
        ": fixed: MACs listed more than once: 00:00:5e:00:53:01; list each once",
    ),
    EdgeReadCase(
        "edge fixed IPs",
        {"fixedIp": [PRINTER_ROW, CAMERA_ROW | {"lanIp": "10.71.1.20"}]},
        ": fixed: addresses listed more than once: 10.71.1.20; list each once",
    ),
    EdgeReadCase(
        "edge fixed IPs",
        UNADDRESSED | {"fixedIp": list[Json]([PRINTER_ROW])},
        ": fixed IPs need the edge's address",
    ),
    EdgeReadCase(
        "edge fixed IPs",
        {"fixedIp": [PRINTER_ROW]},
        ": fixed IPs on a shared VLAN are not supported yet",
        SHARED_VLAN_ID,
    ),
    *(
        EdgeReadCase(
            "edge row vs profile",
            fragment,
            ": the row differs from the profile's;"
            " the next profile write will rewrite it",
        )
        for fragment in (
            {"pingResponse": False},
            dhcp_table(enabled=False),
            dhcp_table(),
        )
    ),
    EdgeReadCase(
        "edge row vs profile",
        {"ospf": {"enabled": True, "override": False}},
        ": the row differs from the profile's; the next profile write will rewrite it",
        profile={"ospf": ABSENT},
    ),
    EdgeReadCase(
        "edge row vs profile",
        {"ospf": {"enabled": False, "override": False}},
        WITH_PRINTER,
        profile={"ospf": ABSENT},
    ),
    EdgeReadCase(
        "edge row vs profile",
        {"ospf": {"enabled": False, "override": True}},
        ": the row differs from the profile's; the next profile write will rewrite it",
        profile={"ospf": ABSENT},
    ),
    EdgeReadCase(
        "edge fixed IPs under relay or off",
        {"fixedIp": [PRINTER_ROW]},
        ADDRESSED,
        profile=dhcp_table(RELAY_STORED),
    ),
    EdgeReadCase(
        "edge fixed IPs under relay or off",
        {"fixedIp": [7]},
        ADDRESSED,
        profile=dhcp_table(enabled=False),
    ),
    EdgeReadCase(
        "edge fixed IPs under relay or off",
        UNADDRESSED | {"fixedIp": list[Json]([PRINTER_ROW])},
        None,
        profile=dhcp_table(RELAY_STORED),
    ),
    EdgeReadCase("edge prefix after a UI save", UNADDRESSED | {"cidrPrefix": 24}, None),
    EdgeReadCase(
        "edge prefix after a UI save", UNADDRESSED | {"cidrPrefix": None}, None
    ),
    EdgeReadCase(
        "edge prefix after a UI save",
        UNADDRESSED | {"cidrPrefix": 16},
        ": cidrPrefix is 16 but there is no cidrIp",
    ),
    EdgeReadCase(
        "edge first address",
        INHERITED | {"fixedIp": []},
        ADDRESSED,
        profile=dhcp_table() | {"ospf": OSPF},
    ),
)
EDGE_WRITES: Final = (
    EdgeWriteCase(
        "edge fixed IPs",
        EdgeVlan(address=EDGE_ADDRESS, fixed=(PRINTER, CAMERA)),
        {"fixedIp": [PRINTER_ROW, CAMERA_ROW]},
    ),
    EdgeWriteCase("edge fixed IPs", ADDRESSED, {"fixedIp": []}),
    EdgeWriteCase("edge fixed IPs", None, {"cidrIp": None, "fixedIp": []}),
    EdgeWriteCase(
        "edge fixed IPs",
        None,
        {"fixedIp": ABSENT},
        stored={"cidrIp": None, "fixedIp": ABSENT},
    ),
    EdgeWriteCase(
        "edge fixed IPs",
        EdgeVlan(address=EDGE_ADDRESS, fixed=(CAMERA,)),
        {"fixedIp": [CAMERA_NO_NOTE_ROW]},
        stored={"fixedIp": [CAMERA_NO_NOTE_ROW]},
    ),
    EdgeWriteCase(
        "edge fixed IPs under relay or off",
        ADDRESSED,
        {"fixedIp": [PRINTER_ROW]},
        profile=dhcp_table(RELAY_STORED),
    ),
    EdgeWriteCase(
        "edge fixed IPs under relay or off",
        None,
        {"cidrIp": None, "fixedIp": [PRINTER_ROW]},
        profile=dhcp_table(enabled=False),
    ),
    EdgeWriteCase(
        "edge row vs profile",
        WITH_PRINTER,
        {"override": False, "pingResponse": True},
    ),
    EdgeWriteCase(
        "edge prefix after a UI save",
        None,
        {"cidrPrefix": 24},
        stored=UNADDRESSED | {"cidrPrefix": 24},
    ),
    EdgeWriteCase(
        "edge prefix after a UI save",
        None,
        {"cidrPrefix": None},
        stored=UNADDRESSED | {"cidrPrefix": None},
    ),
    EdgeWriteCase(
        "edge prefix after a UI save",
        None,
        {"cidrPrefix": None},
        stored=UNADDRESSED | {"cidrPrefix": 16},
    ),
    EdgeWriteCase(
        "edge first address",
        ADDRESSED,
        INHERITED | {"fixedIp": []},
        stored=FIRST,
        profile=dhcp_table() | {"ospf": OSPF},
    ),
    EdgeWriteCase(
        "edge first address",
        WITH_PRINTER,
        {"override": False, "ospf": ABSENT, "fixedIp": [PRINTER_ROW]},
        stored=FIRST,
        profile=dhcp_table() | {"ospf": ABSENT},
    ),
    EdgeWriteCase(
        "edge first address",
        ADDRESSED,
        {"dhcp": DHCP, "override": False, "ospf": OSPF | {"override": False}},
        stored=dhcp_table(),
        profile=dhcp_table(),
    ),
)


def test_every_case_table_row_has_a_read_and_a_write_case() -> None:
    assert sorted({c.row for c in READS}) == sorted(ROWS)
    assert sorted({c.row for c in WRITES}) == sorted(ROWS)
    assert sorted({c.row for c in EDGE_READS}) == sorted(EDGE_ROWS)
    assert sorted({c.row for c in EDGE_WRITES}) == sorted(EDGE_ROWS)


@pytest.mark.parametrize("case", READS, ids=lambda c: f"{c.row}-{c.wire}")
def test_vlan_row_reads(case: ReadCase) -> None:
    check_read(case)


@pytest.mark.parametrize("case", WRITES, ids=lambda c: f"{c.row}-{c.writes}")
def test_vlan_writes(case: WriteCase) -> None:
    check_write(case)


def _edge_wire(
    vlan_id: int, wire: Mapping[str, Value], profile: Mapping[str, Value]
) -> EdgeWire:
    edge = edited(EDGE_WIRE[0], row_changed(vlan_id, {**profile, **wire}))
    assert edge.profile is not None
    made = edited(edge.profile, row_changed(vlan_id, profile))
    return dataclasses.replace(edge, profile=made)


@pytest.mark.parametrize("case", EDGE_READS, ids=lambda c: f"{c.row}-{c.wire}")
def test_edge_vlan_row_reads(case: EdgeReadCase) -> None:
    wire = _edge_wire(case.vlan_id, case.wire, case.profile)
    found = EDGE_VLANS.get(wire, EDGE_WIRE[1])
    if isinstance(case.reads, str):
        label = "Corporate" if case.vlan_id == 1 else "sh"
        reason = f"VLAN {case.vlan_id} {label!r}{case.reads}"
        assert found == Unrepresentable(reason)
    else:
        assert found == ({} if case.reads is None else {NAME: case.reads})


@pytest.mark.parametrize("case", EDGE_WRITES, ids=lambda c: f"{c.row}-{c.writes}")
def test_edge_vlan_writes(case: EdgeWriteCase) -> None:
    wire = _edge_wire(1, case.stored, case.profile)
    value = {} if case.vlan is None else {NAME: case.vlan}
    written = EDGE_VLANS_PUT.put(wire, value, desired_at(EDGE_STAGE, VLAN_UI))
    (row,) = (r for r in networks(written) if vlan_id_of(r) == 1)
    assert {k: row.get(k, ABSENT) for k in case.writes} == case.writes
    assert readable(EDGE_VLANS.get(written, EDGE_WIRE[1])) == value


def test_an_edge_write_refuses_fixed_ips_under_relay() -> None:
    wire = _edge_wire(1, {}, dhcp_table(RELAY_STORED))
    with pytest.raises(PutError, match="fixed IPs need the profile's DHCP server"):
        EDGE_VLANS_PUT.put(wire, {NAME: WITH_PRINTER}, desired_at(EDGE_STAGE, VLAN_UI))
