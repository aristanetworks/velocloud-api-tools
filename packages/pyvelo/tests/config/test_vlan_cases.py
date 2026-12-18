import dataclasses
from collections.abc import Mapping, Sequence
from datetime import timedelta
from ipaddress import IPv4Address, IPv4Interface
from typing import Final, NamedTuple

import pytest
from lab_stages import VLAN_UI, Change, edge_at, edited, profile_at, readable
from put_context import desired_at
from pyvelo.config.bindings.base import Unrepresentable
from pyvelo.config.bindings.desired import PutError
from pyvelo.config.bindings.edge_vlans_get import EDGE_VLANS
from pyvelo.config.bindings.helpers import rows_at, segment_ids
from pyvelo.config.bindings.puts import EDGE_VLANS_PUT
from pyvelo.config.bindings.vlan_dhcp_get import NO_RELAY
from pyvelo.config.bindings.vlans_get import VLANS, networks, read_vlan, vlan_id_of
from pyvelo.config.bindings.vlans_put import put_vlans
from pyvelo.config.model.edge import EdgeVlan, FixedIp
from pyvelo.config.model.vlan import (
    Dhcp,
    DhcpAddressesOption,
    DhcpNamesOption,
    DhcpNumberOption,
    DhcpOff,
    DhcpOption,
    DhcpRelay,
    DhcpServer,
    DhcpTextOption,
    Shared,
    Vlan,
)
from pyvelo.config.snapshot import EdgeWire
from pyvelo.core.json import ABSENT, Absent, Json, Value
from pyvelo.wire.dhcp_options import DhcpOptionType, dhcp_preset

STAGE: Final = "00-setup"
PROFILE: Final = "chk-vlan-p"
NAME: Final = "Corporate"
ROWS: Final = (
    "ping response",
    "DNS proxy",
    "advertise",
    "DHCP server",
    "DHCP relay",
    "DHCP off",
    "options",
    "profile fixed IPs",
)
EDGE_ROWS: Final = (
    "edge fixed IPs",
    "edge fixed IPs under relay or off",
    "edge row vs profile",
    "edge prefix after a UI save",
)
WIRE: Final = profile_at(STAGE, PROFILE, VLAN_UI)
BASE: Final = readable(VLANS.get(*WIRE))[NAME]
SHARED: Final = Vlan(
    vlan_id=30, addressing=Shared(mode="shared", address=IPv4Interface("10.9.30.1/24"))
)

RELAY_STORED: Final[dict[str, Json]] = {
    "servers": ["10.0.0.67"],
    "sourceFromSecondaryIp": False,
}
RELAY: Final = DhcpRelay(mode="relay", servers=(IPv4Address("10.0.0.67"),))
OFF: Final = DhcpOff(mode="off")
DNS: Final = DhcpAddressesOption(
    code=6, type="ipv4", value=(IPv4Address("10.0.0.53"), IPv4Address("10.0.0.54"))
)
OFFSET: Final = DhcpNumberOption(code=2, type="int", value=3600)
VENDOR: Final = DhcpTextOption(code=43, type="bytes", value="0a:0b:0c")
CUSTOM_NUMBER: Final = DhcpNumberOption(code=224, type="number", value=5)
SEARCH: Final = DhcpNamesOption(code=119, type="dnssearchname", value=("example.net",))


class ReadCase(NamedTuple):
    row: str
    wire: Mapping[str, Value]
    reads: Mapping[str, bool | Dhcp] | str


class WriteCase(NamedTuple):
    row: str
    vlans: Mapping[str, Vlan]
    writes: Mapping[str, Mapping[str, Json]]
    stored: Mapping[str, Value] = {}


def _off(field: str) -> dict[str, Vlan]:
    return {NAME: BASE.model_copy(update={field: False})}


def _dhcp(
    relay: Mapping[str, Json] | Absent = NO_RELAY,
    *,
    enabled: bool = True,
    lease: Json = 86400,
    options: Sequence[Json] = (),
) -> dict[str, Json]:
    table: dict[str, Json] = {
        "enabled": enabled,
        "leaseTimeSeconds": lease,
        "options": list(options),
    }
    if not isinstance(relay, Absent):
        table["dhcpRelay"] = dict(relay)
    return {"dhcp": table}


def _with_dhcp(dhcp: Dhcp) -> dict[str, Vlan]:
    return {NAME: BASE.model_copy(update={"dhcp": dhcp})}


def _option(
    code: int, kind: DhcpOptionType, value: Json, **more: Json
) -> dict[str, Json]:
    preset = dhcp_preset(code)
    meta: dict[str, Json] = (
        {} if preset is None else {"metaData": dict(preset.meta_data)}
    )
    return {"option": code, "type": kind, "value": value} | meta | more


def _served(*options: DhcpOption) -> DhcpServer:
    return DhcpServer(mode="server", options=options)


DNS_ROW: Final = _option(6, "ipv4", ["10.0.0.53", "10.0.0.54"])
OFFSET_ROW: Final = _option(2, "int", "3600")
VENDOR_ROW: Final = _option(43, "bytes", "0a:0b:0c")
CUSTOM_ROW: Final = _option(224, "number", "5")
SEARCH_ROW: Final = _option(119, "dnssearchname", ["example.net"])
CUSTOM_ADDRESSES: Final = DhcpAddressesOption(
    code=150, type="ipv4", value=(IPv4Address("10.0.0.150"),)
)
CUSTOM_ADDRESSES_ROW: Final = _option(150, "ipv4", ["10.0.0.150"])
CUSTOM_INT: Final = DhcpNumberOption(code=225, type="int", value=7)
CUSTOM_INT_ROW: Final = _option(225, "int", "7")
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
    ReadCase("DHCP server", _dhcp(), {"dhcp": DhcpServer(mode="server")}),
    ReadCase(
        "DHCP server", _dhcp({"servers": []}), {"dhcp": DhcpServer(mode="server")}
    ),
    ReadCase("DHCP server", _dhcp(ABSENT), {"dhcp": DhcpServer(mode="server")}),
    ReadCase(
        "DHCP server",
        _dhcp(lease=3600),
        {"dhcp": DhcpServer(mode="server", lease=timedelta(hours=1))},
    ),
    ReadCase(
        "DHCP server",
        _dhcp({"enabled": False, "servers": ["10.0.0.67"]}),
        ": dhcp.dhcpRelay.enabled is false but dhcp.dhcpRelay.servers is 10.0.0.67",
    ),
    ReadCase(
        "DHCP server",
        _dhcp({**NO_RELAY, "sourceFromSecondaryIp": True}),
        ": dhcp.dhcpRelay: sourceFromSecondaryIp is true, not false",
    ),
    ReadCase("DHCP server", _dhcp(lease=0), ": dhcp.leaseTimeSeconds is 0"),
    ReadCase(
        "DHCP relay",
        _dhcp(RELAY_STORED),
        {"dhcp": RELAY},
    ),
    ReadCase(
        "DHCP relay",
        _dhcp({"servers": ["10.0.0.67", "10.0.0.68"], "sourceFromSecondaryIp": True}),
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
        _dhcp({"enabled": True, "servers": ["10.0.0.67"]}),
        {"dhcp": RELAY},
    ),
    ReadCase(
        "DHCP relay",
        _dhcp({"servers": ["10.0.0.67"]}, lease=None, options=[{"option": 6}]),
        {"dhcp": RELAY},
    ),
    ReadCase(
        "DHCP relay",
        _dhcp({**NO_RELAY, "enabled": True}),
        ": dhcp.dhcpRelay: enabled is true, not false",
    ),
    ReadCase(
        "DHCP relay",
        _dhcp({"servers": ["relay.example.net"]}),
        ": dhcp.dhcpRelay.servers: Expected 4 octets in 'relay.example.net'",
    ),
    ReadCase(
        "DHCP relay",
        _dhcp({"servers": ["10.0.0.67", "10.0.0.67"]}),
        ": servers: listed more than once: 10.0.0.67; list each once",
    ),
    ReadCase(
        "DHCP relay",
        _dhcp({"servers": "10.0.0.67"}),
        ": dhcp.dhcpRelay.servers: Input should be a valid list",
    ),
    ReadCase("DHCP off", _dhcp(enabled=False), {"dhcp": OFF}),
    ReadCase(
        "DHCP off",
        _dhcp(enabled=False, lease=None, options=[{"option": 6}]),
        {"dhcp": OFF},
    ),
    ReadCase(
        "DHCP off",
        _dhcp({"servers": ["10.0.0.67"]}, enabled=False),
        ": DHCP is off but dhcp.dhcpRelay.servers is 10.0.0.67",
    ),
    ReadCase(
        "options",
        _dhcp(options=[DNS_ROW, OFFSET_ROW, VENDOR_ROW, CUSTOM_ROW, SEARCH_ROW]),
        {"dhcp": _served(DNS, OFFSET, VENDOR, CUSTOM_NUMBER, SEARCH)},
    ),
    ReadCase(
        "options",
        _dhcp(options=[_option(224, "number", 5)]),
        {"dhcp": _served(CUSTOM_NUMBER)},
    ),
    ReadCase(
        "options",
        _dhcp(options=[CUSTOM_ADDRESSES_ROW, CUSTOM_INT_ROW]),
        {"dhcp": _served(CUSTOM_ADDRESSES, CUSTOM_INT)},
    ),
    ReadCase(
        "options",
        _dhcp(options=[{"option": 6, "type": "ipv4", "value": ["10.0.0.53"]}]),
        " dhcp.options[0]: metaData is absent, not"
        ' {"dataType":"ipv4","description":"List of DNS server addresses",'
        '"display":true,"list":true,"name":"DNS Servers","option":6}',
    ),
    ReadCase(
        "options",
        _dhcp(options=[_option(6, "ipv4", ["10.0.0.300"])]),
        ' dhcp.options[0]: ipv4.value["0"]: Input is not a valid IPv4 address;'
        " ipv4.value: Tuple should have at least 1 item after validation, not 0",
    ),
    ReadCase(
        "options",
        _dhcp(options=[_option(43, "bytes", "0a0b")]),
        " dhcp.options[0]: option 43: '0a0b' is not hex octets such as 0a:0b:0c",
    ),
    ReadCase(
        "options",
        _dhcp(options=[_option(15, "name", ["example.net", ""])]),
        " dhcp.options[0]: option 15: a name is empty",
    ),
    ReadCase(
        "options",
        _dhcp(options=[_option(66, "text", "")]),
        " dhcp.options[0]: option 66: the text is empty",
    ),
    ReadCase(
        "options",
        _dhcp(options=[_option(224, "number", "-1")]),
        " dhcp.options[0]: option 224: -1 is negative",
    ),
    ReadCase(
        "options",
        _dhcp(options=[_option(43, "bytes", "0a", type="hex")]),
        " dhcp.options[0]: Input tag 'hex' found using 'type' does not match any of"
        " the expected tags: 'ipv4', 'name', 'dnssearchname', 'int', 'number',"
        " 'text', 'bytes'",
    ),
    ReadCase(
        "options",
        _dhcp(options=[_option(6, "ipv4", "10.0.0.53")]),
        " dhcp.options[0]: ipv4.value: Input should be a valid tuple",
    ),
    ReadCase(
        "options",
        _dhcp(options=[_option(224, "number", "05")]),
        ' dhcp.options[0]: value is "05", not "5"',
    ),
    ReadCase(
        "options",
        _dhcp(options=[_option(224, "number", value=True)]),
        ' dhcp.options[0]: value is true, not "1"',
    ),
    ReadCase(
        "options",
        _dhcp(options=[_option(66, "bytes", "0a", metaData=DNS_ROW["metaData"])]),
        " dhcp.options[0]: option 66 is the preset TFTP Server;"
        " its type is text, not bytes",
    ),
    ReadCase(
        "options",
        _dhcp(options=[_option(6, "ipv4", ["10.0.0.53"], metaData={"option": 6})]),
        ' dhcp.options[0]: metaData is {"option":6}, not'
        ' {"dataType":"ipv4","description":"List of DNS server addresses",'
        '"display":true,"list":true,"name":"DNS Servers","option":6}',
    ),
    ReadCase(
        "options",
        _dhcp(options=[_option(43, "bytes", "0a", metaData={"option": 43})]),
        " dhcp.options[0]: metaData is not written for option 43",
    ),
    ReadCase(
        "options",
        _dhcp(options=[VENDOR_ROW, _option(43, "text", "x")]),
        ": options: option codes listed more than once: 43; list each once",
    ),
    ReadCase(
        "options",
        {
            "dhcp": {
                "enabled": True,
                "leaseTimeSeconds": 86400,
                "options": {"option": 6},
            }
        },
        ': dhcp.options is {"option":6}',
    ),
    ReadCase(
        "options",
        _dhcp(RELAY_STORED, options=[_option(43, "bytes", "0a", type="hex")]),
        {"dhcp": RELAY},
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
        _with_dhcp(DhcpServer(mode="server", lease=timedelta(hours=1))),
        {NAME: _dhcp(lease=3600)},
    ),
    WriteCase(
        "DHCP server",
        _with_dhcp(DhcpServer(mode="server")),
        {NAME: _dhcp()},
        stored=_dhcp({"servers": ["10.0.0.67"]}, options=[{"option": 6}]),
    ),
    WriteCase(
        "DHCP relay",
        _with_dhcp(RELAY.model_copy(update={"source_from_secondary": True})),
        {NAME: _dhcp({"servers": ["10.0.0.67"], "sourceFromSecondaryIp": True})},
    ),
    WriteCase(
        "DHCP relay",
        _with_dhcp(RELAY),
        {
            NAME: _dhcp(
                {"servers": ["10.0.0.67"], "sourceFromSecondaryIp": False},
                lease=3600,
                options=[{"option": 6}],
            )
        },
        stored=_dhcp(lease=3600, options=[{"option": 6}]),
    ),
    WriteCase("DHCP off", _with_dhcp(OFF), {NAME: _dhcp(enabled=False)}),
    WriteCase(
        "DHCP off",
        _with_dhcp(OFF),
        {NAME: _dhcp(enabled=False, lease=3600, options=[{"option": 6}])},
        stored=_dhcp({"servers": ["10.0.0.67"]}, lease=3600, options=[{"option": 6}]),
    ),
    WriteCase(
        "options",
        _with_dhcp(_served(DNS, OFFSET, VENDOR, CUSTOM_NUMBER, SEARCH)),
        {
            NAME: _dhcp(
                options=[DNS_ROW, OFFSET_ROW, VENDOR_ROW, CUSTOM_ROW, SEARCH_ROW]
            )
        },
        stored=_dhcp(options=[VENDOR_ROW]),
    ),
    WriteCase(
        "options",
        _with_dhcp(_served(CUSTOM_ADDRESSES, CUSTOM_INT)),
        {NAME: _dhcp(options=[CUSTOM_ADDRESSES_ROW, CUSTOM_INT_ROW])},
    ),
    WriteCase(
        "options",
        _with_dhcp(RELAY),
        {NAME: _dhcp(RELAY_STORED, options=[DNS_ROW])},
        stored=_dhcp(options=[DNS_ROW]),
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
        for fragment in ({"pingResponse": False}, _dhcp(enabled=False), _dhcp())
    ),
    EdgeReadCase(
        "edge fixed IPs under relay or off",
        {"fixedIp": [PRINTER_ROW]},
        ADDRESSED,
        profile=_dhcp(RELAY_STORED),
    ),
    EdgeReadCase(
        "edge fixed IPs under relay or off",
        {"fixedIp": [7]},
        ADDRESSED,
        profile=_dhcp(enabled=False),
    ),
    EdgeReadCase(
        "edge fixed IPs under relay or off",
        UNADDRESSED | {"fixedIp": list[Json]([PRINTER_ROW])},
        None,
        profile=_dhcp(RELAY_STORED),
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
        profile=_dhcp(RELAY_STORED),
    ),
    EdgeWriteCase(
        "edge fixed IPs under relay or off",
        None,
        {"cidrIp": None, "fixedIp": [PRINTER_ROW]},
        profile=_dhcp(enabled=False),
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
)


def _row(fragment: Mapping[str, Value]) -> dict[str, Json]:
    (row,) = networks(WIRE[0])
    return _changed(row, fragment)


def _changed(row: dict[str, Json], fragment: Mapping[str, Value]) -> dict[str, Json]:
    kept = {k: v for k, v in row.items() if k not in fragment}
    return kept | {k: v for k, v in fragment.items() if not isinstance(v, Absent)}


def _row_changed(vlan_id: int, fragment: Mapping[str, Value]) -> Change:
    def change(modules: Mapping[str, dict[str, Json]]) -> None:
        for row in rows_at(modules["deviceSettings"], "data", "lan", "networks"):
            if vlan_id_of(row) == vlan_id:
                stored = _changed(row, fragment)
                row.clear()
                row.update(stored)

    return change


def test_every_case_table_row_has_a_read_and_a_write_case() -> None:
    assert sorted({c.row for c in READS}) == sorted(ROWS)
    assert sorted({c.row for c in WRITES}) == sorted(ROWS)
    assert sorted({c.row for c in EDGE_READS}) == sorted(EDGE_ROWS)
    assert sorted({c.row for c in EDGE_WRITES}) == sorted(EDGE_ROWS)


@pytest.mark.parametrize("case", READS, ids=lambda c: f"{c.row}-{c.wire}")
def test_vlan_row_reads(case: ReadCase) -> None:
    found = read_vlan(_row(case.wire), segment_ids(WIRE[0]))
    if isinstance(case.reads, str):
        assert found == Unrepresentable(f"vlan {NAME!r}{case.reads}")
    else:
        assert found == (NAME, BASE.model_copy(update=case.reads))


@pytest.mark.parametrize("case", WRITES, ids=lambda c: f"{c.row}-{c.writes}")
def test_vlan_writes(case: WriteCase) -> None:
    stored = edited(WIRE[0], _row_changed(1, case.stored))
    written = put_vlans(stored, case.vlans, desired_at(STAGE, VLAN_UI))
    rows = {row["name"]: row for row in networks(written)}
    found = {
        name: {k: rows[name][k] for k in keys} for name, keys in case.writes.items()
    }
    assert found == case.writes
    assert readable(VLANS.get(written, WIRE[1])) == case.vlans


def test_server_with_options_after_relay_writes_the_dhcp_table_the_ui_stores() -> None:
    before, _ = profile_at("05-relay-secondary", PROFILE, VLAN_UI)
    after = profile_at("06-options", PROFILE, VLAN_UI)
    written = put_vlans(
        before, readable(VLANS.get(*after)), desired_at("05-relay-secondary", VLAN_UI)
    )
    assert networks(written)[0]["dhcp"] == networks(after[0])[0]["dhcp"]


def _edge_wire(
    vlan_id: int, wire: Mapping[str, Value], profile: Mapping[str, Value]
) -> EdgeWire:
    edge = edited(EDGE_WIRE[0], _row_changed(vlan_id, {**profile, **wire}))
    assert edge.profile is not None
    made = edited(edge.profile, _row_changed(vlan_id, profile))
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
    wire = _edge_wire(1, {}, _dhcp(RELAY_STORED))
    with pytest.raises(PutError, match="fixed IPs need the profile's DHCP server"):
        EDGE_VLANS_PUT.put(wire, {NAME: WITH_PRINTER}, desired_at(EDGE_STAGE, VLAN_UI))
