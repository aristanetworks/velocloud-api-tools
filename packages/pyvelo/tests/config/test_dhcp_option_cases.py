import re
from ipaddress import IPv4Address
from typing import Final, get_args

import pytest
from lab_stages import VLAN_UI, profile_at, readable
from put_context import desired_at
from pydantic import ValidationError
from pyvelo.config.bindings.vlans_get import VLANS, networks
from pyvelo.config.bindings.vlans_put import put_vlans
from pyvelo.config.model.dhcp_option import (
    DHCP_OPTION_ADAPTER,
    DhcpAddressesOption,
    DhcpAddressOption,
    DhcpDomainOption,
    DhcpFlagOption,
    DhcpNamesOption,
    DhcpNumberOption,
    DhcpOption,
    DhcpTextOption,
)
from pyvelo.config.model.vlan import DhcpOff, DhcpServer
from pyvelo.core.json import Json
from pyvelo.wire import dhcp_options
from pyvelo.wire.dhcp_options import (
    OPTION_TAGS,
    AddressesTag,
    AddressTag,
    DhcpOptionTag,
    DhcpOptionType,
    DomainTag,
    FlagTag,
    NumberTag,
    catalog_option,
)
from vlan_cases import (
    NAME,
    PROFILE,
    RELAY,
    RELAY_STORED,
    ReadCase,
    WriteCase,
    check_read,
    check_write,
    dhcp_table,
    with_dhcp,
)

OFF: Final = DhcpOff(mode="off")
ROWS: Final = (
    "options",
    "catalog option",
    "unknown option",
    "refused option",
    "stored type unlike the catalog",
)

DNS: Final = DhcpAddressesOption(
    code=6,
    type="addresses",
    value=(IPv4Address("10.0.0.53"), IPv4Address("10.0.0.54")),
)
OFFSET: Final = DhcpNumberOption(code=2, type="int32", value=3600)
VENDOR: Final = DhcpTextOption(code=43, type="bytes", value="0a:0b:0c")
CUSTOM_NUMBER: Final = DhcpNumberOption(code=224, type="number", value=5)
SEARCH: Final = DhcpNamesOption(code=119, type="domains", value=("example.net",))


def _option(
    code: int, kind: DhcpOptionType, value: Json, **more: Json
) -> dict[str, Json]:
    known = catalog_option(code)
    preset = None if known is None else known.meta_data
    meta: dict[str, Json] = {} if preset is None else {"metaData": dict(preset)}
    return {"option": code, "type": kind, "value": value} | meta | more


def _served(*options: DhcpOption) -> DhcpServer:
    return DhcpServer(mode="server", options=options)


DNS_ROW: Final = _option(6, "ipv4", ["10.0.0.53", "10.0.0.54"])
OFFSET_ROW: Final = _option(2, "int", "3600")
VENDOR_ROW: Final = _option(43, "bytes", "0a:0b:0c")
CUSTOM_ROW: Final = _option(224, "number", "5")
SEARCH_ROW: Final = _option(119, "dnssearchname", ["example.net"])
CUSTOM_ADDRESSES: Final = DhcpAddressesOption(
    code=151, type="ipv4", value=(IPv4Address("10.0.0.151"),)
)
CUSTOM_ADDRESSES_ROW: Final = _option(151, "ipv4", ["10.0.0.151"])
CUSTOM_INT: Final = DhcpNumberOption(code=225, type="int", value=7)
CUSTOM_INT_ROW: Final = _option(225, "int", "7")
CUSTOM_NAMES: Final = DhcpNamesOption(code=226, type="name", value=("a.example",))
CUSTOM_NAMES_ROW: Final = _option(226, "name", ["a.example"])
CUSTOM_TEXT: Final = DhcpTextOption(code=227, type="text", value="any\ttext")
CUSTOM_TEXT_ROW: Final = _option(227, "text", "any\ttext")
TFTP: Final = DhcpAddressesOption(
    code=150, type="addresses", value=(IPv4Address("10.0.0.150"),)
)
TFTP_ROW: Final = _option(150, "ipv4", ["10.0.0.150"])
BROADCAST: Final = DhcpAddressOption(
    code=28, type="address", value=IPv4Address("10.0.0.255")
)
BROADCAST_ROW: Final = _option(28, "ipv4", ["10.0.0.255"])
NIS: Final = DhcpDomainOption(code=40, type="domain", value="nis.example")
NIS_ROW: Final = _option(40, "name", ["nis.example"])
MTU: Final = DhcpNumberOption(code=26, type="uint16", value=1400)
MTU_ROW: Final = _option(26, "number", "1400")
NODE_TYPE: Final = DhcpNumberOption(code=46, type="uint8", value=8)
NODE_TYPE_ROW: Final = _option(46, "number", "8")
FORWARDING: Final = DhcpFlagOption(code=19, type="flag", value=True)
FORWARDING_ROW: Final = _option(19, "number", "1")
DISCOVERY: Final = DhcpFlagOption(code=31, type="flag", value=False)
DISCOVERY_ROW: Final = _option(31, "number", "0")
SCOPE: Final = DhcpTextOption(code=47, type="text", value="scope")
SCOPE_ROW: Final = _option(47, "text", "scope")
SWAP: Final = DhcpAddressOption(code=16, type="address", value=IPv4Address("10.0.0.16"))
SWAP_ROW: Final = _option(16, "ipv4", ["10.0.0.16"])
SOURCE_ROUTING: Final = DhcpFlagOption(code=20, type="flag", value=False)
SOURCE_ROUTING_ROW: Final = _option(20, "number", "0")
REASSEMBLY: Final = DhcpNumberOption(code=22, type="uint16", value=576)
REASSEMBLY_ROW: Final = _option(22, "number", "576")
TCP_TTL: Final = DhcpNumberOption(code=37, type="uint8", value=64)
TCP_TTL_ROW: Final = _option(37, "number", "64")
FONT_SERVERS: Final = DhcpAddressesOption(
    code=48, type="addresses", value=(IPv4Address("10.0.0.48"),)
)
FONT_SERVERS_ROW: Final = _option(48, "ipv4", ["10.0.0.48"])
VCO_CHECKED: Final = (SWAP, SOURCE_ROUTING, REASSEMBLY, TCP_TTL, FONT_SERVERS)
VCO_CHECKED_ROWS: Final = (
    SWAP_ROW,
    SOURCE_ROUTING_ROW,
    REASSEMBLY_ROW,
    TCP_TTL_ROW,
    FONT_SERVERS_ROW,
)
ROUTER_ROW: Final = _option(3, "ipv4", ["10.0.0.1"])
READS: Final = (
    ReadCase(
        "options",
        dhcp_table(options=[_option(2, "int", "-3600")]),
        {"dhcp": _served(OFFSET.model_copy(update={"value": -3600}))},
    ),
    ReadCase(
        "options",
        dhcp_table(options=[_option(2, "int", "-2147483647")]),
        {"dhcp": _served(OFFSET.model_copy(update={"value": -2147483647}))},
    ),
    ReadCase(
        "options",
        dhcp_table(options=[_option(2, "int", "-2147483648")]),
        " dhcp.options[0]: option 2: -2147483648 is not within"
        " -2147483647 to 2147483647",
    ),
    ReadCase(
        "options",
        dhcp_table(options=[_option(15, "name", ["a.example", "b.example"])]),
        " dhcp.options[0]: option 15: value is"
        ' ["a.example","b.example"], not a one-item list',
    ),
    ReadCase(
        "catalog option",
        dhcp_table(options=list(VCO_CHECKED_ROWS)),
        {"dhcp": _served(*VCO_CHECKED)},
    ),
    ReadCase(
        "catalog option",
        dhcp_table(options=[_option(23, "number", "0")]),
        " dhcp.options[0]: option 23: 0 is not within 1 to 255",
    ),
    ReadCase(
        "catalog option",
        dhcp_table(options=[_option(23, "number", "256")]),
        " dhcp.options[0]: option 23: 256 is not within 1 to 255",
    ),
    ReadCase(
        "catalog option",
        dhcp_table(options=[_option(22, "number", "575")]),
        " dhcp.options[0]: option 22: 575 is not within 576 to 65535",
    ),
    ReadCase(
        "unknown option",
        dhcp_table(options=[_option(225, "int", "2147483647")]),
        {"dhcp": _served(CUSTOM_INT.model_copy(update={"value": 2147483647}))},
    ),
    ReadCase(
        "unknown option",
        dhcp_table(options=[_option(225, "int", "-2147483648")]),
        " dhcp.options[0]: option 225: -2147483648 is not within"
        " -2147483647 to 2147483647",
    ),
    ReadCase(
        "unknown option",
        dhcp_table(options=[_option(224, "number", "4294967295")]),
        {"dhcp": _served(CUSTOM_NUMBER.model_copy(update={"value": 4294967295}))},
    ),
    ReadCase(
        "unknown option",
        dhcp_table(options=[_option(224, "number", "4294967296")]),
        " dhcp.options[0]: option 224: 4294967296 is not within 0 to 4294967295",
    ),
    ReadCase(
        "options",
        dhcp_table(options=[DNS_ROW, OFFSET_ROW, VENDOR_ROW, CUSTOM_ROW, SEARCH_ROW]),
        {"dhcp": _served(DNS, OFFSET, VENDOR, CUSTOM_NUMBER, SEARCH)},
    ),
    ReadCase(
        "options",
        dhcp_table(options=[_option(224, "number", 5)]),
        {"dhcp": _served(CUSTOM_NUMBER)},
    ),
    ReadCase(
        "options",
        dhcp_table(options=[CUSTOM_ADDRESSES_ROW, CUSTOM_INT_ROW]),
        {"dhcp": _served(CUSTOM_ADDRESSES, CUSTOM_INT)},
    ),
    ReadCase(
        "options",
        dhcp_table(options=[{"option": 6, "type": "ipv4", "value": ["10.0.0.53"]}]),
        " dhcp.options[0]: metaData is absent, not"
        ' {"dataType":"ipv4","description":"List of DNS server addresses",'
        '"display":true,"list":true,"name":"DNS Servers","option":6}',
    ),
    ReadCase(
        "options",
        dhcp_table(options=[_option(6, "ipv4", ["10.0.0.300"])]),
        " dhcp.options[0]: option 6: '10.0.0.300' is not an IPv4 address",
    ),
    ReadCase(
        "options",
        dhcp_table(options=[_option(224, "ipv4", ["10.0.0.1", "printer"])]),
        " dhcp.options[0]: option 224: 'printer' is not an IPv4 address",
    ),
    ReadCase(
        "options",
        dhcp_table(options=[_option(43, "bytes", "0a0b")]),
        " dhcp.options[0]: option 43: '0a0b' is not hex octets such as 0a:0b:0c",
    ),
    ReadCase(
        "options",
        dhcp_table(options=[_option(15, "name", [""])]),
        " dhcp.options[0]: option 15: '' is not a domain name",
    ),
    ReadCase(
        "options",
        dhcp_table(options=[_option(66, "text", "")]),
        " dhcp.options[0]: option 66: the text is empty",
    ),
    ReadCase(
        "options",
        dhcp_table(options=[_option(224, "number", "-1")]),
        " dhcp.options[0]: option 224: -1 is not within 0 to 4294967295",
    ),
    ReadCase(
        "options",
        dhcp_table(options=[_option(43, "bytes", "0a", type="hex")]),
        " dhcp.options[0]: option 43 is stored as hex; pyvelo writes bytes",
    ),
    ReadCase(
        "options",
        dhcp_table(options=[_option(6, "ipv4", "10.0.0.53")]),
        " dhcp.options[0]: option 6: value: Input should be a valid tuple",
    ),
    ReadCase(
        "options",
        dhcp_table(options=[_option(224, "number", "05")]),
        ' dhcp.options[0]: value is "05", not "5"',
    ),
    ReadCase(
        "options",
        dhcp_table(options=[_option(224, "number", value=True)]),
        " dhcp.options[0]: option 224: value: Input should be a valid integer",
    ),
    ReadCase(
        "options",
        dhcp_table(options=[_option(6, "ipv4", ["10.0.0.53"], metaData={"option": 6})]),
        ' dhcp.options[0]: metaData is {"option":6}, not'
        ' {"dataType":"ipv4","description":"List of DNS server addresses",'
        '"display":true,"list":true,"name":"DNS Servers","option":6}',
    ),
    ReadCase(
        "options",
        dhcp_table(options=[_option(43, "bytes", "0a", metaData={"option": 43})]),
        " dhcp.options[0]: metaData is not written for option 43",
    ),
    ReadCase(
        "options",
        dhcp_table(options=[VENDOR_ROW, VENDOR_ROW]),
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
        dhcp_table(RELAY_STORED, options=[_option(43, "bytes", "0a", type="hex")]),
        {"dhcp": RELAY},
    ),
    ReadCase(
        "catalog option",
        dhcp_table(
            options=[
                TFTP_ROW,
                BROADCAST_ROW,
                NIS_ROW,
                MTU_ROW,
                NODE_TYPE_ROW,
                FORWARDING_ROW,
                DISCOVERY_ROW,
                SCOPE_ROW,
            ]
        ),
        {
            "dhcp": _served(
                TFTP, BROADCAST, NIS, MTU, NODE_TYPE, FORWARDING, DISCOVERY, SCOPE
            )
        },
    ),
    ReadCase(
        "catalog option",
        dhcp_table(options=[_option(26, "number", "20")]),
        " dhcp.options[0]: option 26: 20 is not within 68 to 65535",
    ),
    ReadCase(
        "catalog option",
        dhcp_table(options=[_option(46, "number", "3")]),
        " dhcp.options[0]: option 46: 3 is not one of 1, 2, 4, 8",
    ),
    ReadCase(
        "catalog option",
        dhcp_table(options=[_option(28, "ipv4", ["10.0.0.255", "10.0.1.255"])]),
        " dhcp.options[0]: option 28: value is"
        ' ["10.0.0.255","10.0.1.255"], not a one-item list',
    ),
    ReadCase(
        "catalog option",
        dhcp_table(options=[_option(40, "name", ["nis_example"])]),
        " dhcp.options[0]: option 40: 'nis_example' is not a domain name",
    ),
    ReadCase(
        "catalog option",
        dhcp_table(options=[_option(19, "number", "2")]),
        " dhcp.options[0]: option 19: value: Input should be a valid boolean",
    ),
    ReadCase(
        "catalog option",
        dhcp_table(options=[_option(19, "number", "true")]),
        " dhcp.options[0]: option 19: value: Input should be a valid boolean",
    ),
    ReadCase(
        "catalog option",
        dhcp_table(options=[_option(47, "text", "a\tb")]),
        " dhcp.options[0]: option 47: 'a\\tb' is not printable text",
    ),
    ReadCase(
        "unknown option",
        dhcp_table(options=[CUSTOM_ADDRESSES_ROW, CUSTOM_NAMES_ROW, CUSTOM_TEXT_ROW]),
        {"dhcp": _served(CUSTOM_ADDRESSES, CUSTOM_NAMES, CUSTOM_TEXT)},
    ),
    ReadCase(
        "unknown option",
        dhcp_table(options=[_option(224, "name", ["a.example", ""])]),
        " dhcp.options[0]: option 224: a name is empty",
    ),
    ReadCase(
        "unknown option",
        dhcp_table(options=[_option(224, "number", "5", type="hex")]),
        " dhcp.options[0]: option 224: not in pyvelo's catalog; state its type"
        " as one the VCO stores: ipv4, name, dnssearchname, int, number, text, bytes",
    ),
    ReadCase(
        "unknown option",
        dhcp_table(options=[_option(224, "number", "5", type="uint8")]),
        " dhcp.options[0]: option 224: not in pyvelo's catalog; state its type"
        " as one the VCO stores: ipv4, name, dnssearchname, int, number, text, bytes",
    ),
    ReadCase(
        "refused option",
        dhcp_table(options=[ROUTER_ROW]),
        " dhcp.options[0]: option 3: Router: the Edge drops it;"
        " the VLAN's address is the clients' router",
    ),
    ReadCase(
        "refused option",
        dhcp_table(options=[_option(51, "number", "3600")]),
        " dhcp.options[0]: option 51: IP Address Lease Time: set by the DHCP"
        " exchange; state it as the VLAN's dhcp.lease",
    ),
    ReadCase(
        "refused option",
        dhcp_table(options=[_option(121, "bytes", "18:0a:00")]),
        " dhcp.options[0]: option 121: Classless Static Route: the Edge drops it",
    ),
    ReadCase(
        "refused option", dhcp_table(enabled=False, options=[ROUTER_ROW]), {"dhcp": OFF}
    ),
    ReadCase("options", dhcp_table(options=[OFFSET_ROW]), {"dhcp": _served(OFFSET)}),
    ReadCase(
        "stored type unlike the catalog",
        dhcp_table(options=[_option(150, "text", "10.0.0.150")]),
        " dhcp.options[0]: option 150 is stored as text; pyvelo writes ipv4",
    ),
    ReadCase(
        "stored type unlike the catalog",
        dhcp_table(options=[_option(6, "text", "10.0.0.53")]),
        " dhcp.options[0]: option 6 is stored as text; pyvelo writes ipv4",
    ),
    ReadCase(
        "stored type unlike the catalog",
        dhcp_table(options=[_option(2, "number", "3600")]),
        " dhcp.options[0]: option 2 is stored as number; pyvelo writes int",
    ),
    ReadCase(
        "stored type unlike the catalog",
        dhcp_table(options=[_option(66, "bytes", "0a")]),
        " dhcp.options[0]: option 66 is stored as bytes; pyvelo writes text",
    ),
)
WRITES: Final = (
    WriteCase(
        "catalog option",
        with_dhcp(_served(*VCO_CHECKED)),
        {NAME: dhcp_table(options=list(VCO_CHECKED_ROWS))},
    ),
    WriteCase(
        "options",
        with_dhcp(_served(DNS, OFFSET, VENDOR, CUSTOM_NUMBER, SEARCH)),
        {
            NAME: dhcp_table(
                options=[DNS_ROW, OFFSET_ROW, VENDOR_ROW, CUSTOM_ROW, SEARCH_ROW]
            )
        },
        stored=dhcp_table(options=[VENDOR_ROW]),
    ),
    WriteCase(
        "options",
        with_dhcp(_served(CUSTOM_ADDRESSES, CUSTOM_INT)),
        {NAME: dhcp_table(options=[CUSTOM_ADDRESSES_ROW, CUSTOM_INT_ROW])},
    ),
    WriteCase(
        "options",
        with_dhcp(RELAY),
        {NAME: dhcp_table(RELAY_STORED, options=[DNS_ROW])},
        stored=dhcp_table(options=[DNS_ROW]),
    ),
    WriteCase(
        "catalog option",
        with_dhcp(_served(TFTP, BROADCAST, NIS, MTU, FORWARDING, DISCOVERY)),
        {
            NAME: dhcp_table(
                options=[
                    TFTP_ROW,
                    BROADCAST_ROW,
                    NIS_ROW,
                    MTU_ROW,
                    FORWARDING_ROW,
                    DISCOVERY_ROW,
                ]
            )
        },
    ),
    WriteCase(
        "unknown option",
        with_dhcp(_served(CUSTOM_ADDRESSES, CUSTOM_NAMES, CUSTOM_TEXT, CUSTOM_NUMBER)),
        {
            NAME: dhcp_table(
                options=[
                    CUSTOM_ADDRESSES_ROW,
                    CUSTOM_NAMES_ROW,
                    CUSTOM_TEXT_ROW,
                    CUSTOM_ROW,
                ]
            )
        },
    ),
    WriteCase(
        "refused option",
        with_dhcp(_served(DNS)),
        {NAME: dhcp_table(options=[DNS_ROW])},
        stored=dhcp_table(options=[ROUTER_ROW]),
    ),
    WriteCase(
        "refused option",
        with_dhcp(RELAY),
        {NAME: dhcp_table(RELAY_STORED, options=[ROUTER_ROW])},
        stored=dhcp_table(options=[ROUTER_ROW]),
    ),
    WriteCase(
        "stored type unlike the catalog",
        with_dhcp(_served(TFTP)),
        {NAME: dhcp_table(options=[TFTP_ROW])},
        stored=dhcp_table(options=[_option(150, "text", "10.0.0.150")]),
    ),
)


def test_every_case_table_row_has_a_read_and_a_write_case() -> None:
    assert sorted({c.row for c in READS}) == sorted(ROWS)
    assert sorted({c.row for c in WRITES}) == sorted(ROWS)


def test_every_option_tag_has_rules_that_match_its_value_shape() -> None:
    one_item = {*get_args(AddressTag), *get_args(DomainTag)}
    addresses = {*get_args(AddressesTag), *get_args(AddressTag)}
    assert set(OPTION_TAGS) == set(get_args(DhcpOptionTag))
    integers = {t for t, r in OPTION_TAGS.items() if r.integers is not None}
    assert integers == set(get_args(NumberTag))
    assert {t for t, r in OPTION_TAGS.items() if r.one_item} == one_item
    assert {t for t, r in OPTION_TAGS.items() if r.addresses} == addresses
    assert {t for t, r in OPTION_TAGS.items() if r.flag} == set(get_args(FlagTag))


@pytest.mark.parametrize("case", READS, ids=lambda c: f"{c.row}-{c.wire}")
def test_option_reads(case: ReadCase) -> None:
    check_read(case)


@pytest.mark.parametrize("case", WRITES, ids=lambda c: f"{c.row}-{c.writes}")
def test_option_writes(case: WriteCase) -> None:
    check_write(case)


@pytest.mark.parametrize(
    ("fields", "option"),
    [
        ({"code": 26, "value": 1400}, MTU),
        ({"code": 28, "value": "10.0.0.255"}, BROADCAST),
        ({"code": 19, "value": True}, FORWARDING),
    ],
)
def test_a_catalog_option_may_leave_its_type_out(
    fields: dict[str, Json], option: DhcpOption
) -> None:
    assert DHCP_OPTION_ADAPTER.validate_python(fields) == option


@pytest.mark.parametrize(
    ("fields", "reason"),
    [
        (
            {"code": 6, "type": "ipv4", "value": ["10.0.0.53"]},
            "option 6: DNS Servers; its type is addresses, not ipv4",
        ),
        (
            {"code": 224, "value": 5},
            (
                "option 224: not in pyvelo's catalog; state its type as one the VCO"
                " stores: ipv4, name, dnssearchname, int, number, text, bytes"
            ),
        ),
        (
            {"code": 19, "value": "yes"},
            "option 19: value: Input should be a valid boolean",
        ),
        (
            {"code": 26, "value": True},
            "option 26: value: Input should be a valid integer",
        ),
        (
            {"code": 224, "type": "int", "value": -2147483648},
            "option 224: -2147483648 is not within -2147483647 to 2147483647",
        ),
        (
            {"code": 3, "value": ["10.0.0.1"]},
            (
                "option 3: Router: the Edge drops it;"
                " the VLAN's address is the clients' router"
            ),
        ),
    ],
)
def test_option_fields_refused(fields: dict[str, Json], reason: str) -> None:
    with pytest.raises(ValidationError, match=re.escape(reason)):
        DHCP_OPTION_ADAPTER.validate_python(fields)


def test_server_with_options_after_relay_writes_the_dhcp_table_the_ui_stores() -> None:
    before, _ = profile_at("05-relay-secondary", PROFILE, VLAN_UI)
    after = profile_at("06-options", PROFILE, VLAN_UI)
    written = put_vlans(
        before, readable(VLANS.get(*after)), desired_at("05-relay-secondary", VLAN_UI)
    )
    assert networks(written)[0]["dhcp"] == networks(after[0])[0]["dhcp"]


def test_the_json_schema_lets_a_catalog_option_leave_its_type_out() -> None:
    schema = DHCP_OPTION_ADAPTER.json_schema()
    untyped = [
        schema["$defs"][choice["$ref"].rsplit("/", 1)[-1]]
        for choice in schema["anyOf"]
        if "$ref" in choice
    ]
    assert [
        (u["required"], 26 in u["properties"]["code"]["enum"]) for u in untyped
    ] == [(["code", "value"], True)]
    assert 224 not in untyped[0]["properties"]["code"]["enum"]


@pytest.mark.parametrize(
    ("line", "reason"),
    [
        (
            {"name": "Default IP TTL", "kind": "uint8", "range": [1, 256]},
            "option 23 has a range or values outside its uint8",
        ),
        (
            {"name": "Time Offset", "kind": "int32", "range": [-(2**31), 0]},
            "option 23 has a range or values outside its int32",
        ),
        (
            {"name": "NetBIOS Scope", "kind": "text", "range": [1, 2]},
            "option 23 states range on a text",
        ),
        (
            {"name": "Router", "kind": "addresses", "refused": "dropped"},
            "option 23 is refused but states a kind",
        ),
    ],
)
def test_the_catalog_loader_refuses_malformed_lines(
    monkeypatch: pytest.MonkeyPatch, line: dict[str, Json], reason: str
) -> None:
    monkeypatch.setattr(dhcp_options, "resource_json", lambda *_: {"23": line})
    with pytest.raises(ValueError, match=re.escape(reason)):
        dhcp_options.dhcp_catalog.__wrapped__()
