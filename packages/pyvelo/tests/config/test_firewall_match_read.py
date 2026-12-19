import dataclasses
from typing import Final, Literal

import pytest
from pyvelo.config.bindings.base import Names, Unrepresentable
from pyvelo.config.bindings.firewall_get import read_rule
from pyvelo.config.model.profile import FirewallMatch, FirewallRule
from pyvelo.config.snapshot import NOTHING_READ
from pyvelo.core.json import Json

AG: Final = "a1b2c3d4-0000-4000-8000-00000000a001"
SG: Final = "a1b2c3d4-0000-4000-8000-00000000b001"
APP: Final = 9001
NAMES: Final = dataclasses.replace(
    Names.of(NOTHING_READ),
    address_groups={AG: "corp-users"},
    service_groups={SG: "web"},
    applications={APP: "Salesforce"},
)
DUAL: Final[dict[str, Json]] = {
    "appid": -1, "classid": -1, "dAddressGroup": None, "dInterface": "",
    "dPortGroup": None, "d_rule_type": "prefix", "dip": "any", "dipV6": "any",
    "dport_high": -1, "dport_low": -1, "dscp": -1, "dsm": "255.255.255.255",
    "dvlan": -1, "hostname": "", "ipVersion": "IPv4v6", "os_version": -1,
    "proto": -1, "sInterface": "", "s_rule_type": "prefix", "sip": "any",
    "sipV6": "any", "smac": "any", "sport_high": -1, "sport_low": -1,
    "ssm": "255.255.255.255", "svlan": -1, "vlan_type": "end-to-end",
}  # fmt: skip
IPV4: Final[dict[str, Json]] = {
    **{k: v for k, v in DUAL.items() if k not in ("sipV6", "dipV6")},
    "ipVersion": "IPv4",
}
UI_DUAL: Final[dict[str, Json]] = {
    k: v for k, v in DUAL.items() if k not in ("dAddressGroup", "dPortGroup")
}
DEFAULT_RULE_ABSENT: Final = (
    "dAddressGroup", "dInterface", "dPortGroup", "d_rule_type",
    "sInterface", "s_rule_type", "smac", "vlan_type",
)  # fmt: skip
ALLOW_ANY: Final[dict[str, Json]] = {
    **{k: v for k, v in DUAL.items() if k not in DEFAULT_RULE_ABSENT},
    "dsm": "any",
    "ssm": "any",
}


CORP: Final[Json] = {"address_group": "corp-users"}
WEB: Final[Json] = {"service_group": "web"}
HIGH_PORTS: Final[Json] = {"low": 1024, "high": 2048}
SOURCE_24: Final = {"sip": "10.62.1.0", "ssm": "255.255.255.0"}
BOTH: Final = "a side matches by groups or by address and ports, not both"


def row(match: dict[str, Json], **rule: Json) -> dict[str, Json]:
    return {
        "action": {"allow_or_deny": "deny"}, "comments": None,
        "hostedLoggingEnabled": False, "loggingEnabled": False, "match": match,
        "name": "r", "ruleLogicalId": "x", "securityServiceGroup": None,
        "syslogForwardingEnabled": False, **rule,
    }  # fmt: skip


def dual(**keys: Json) -> dict[str, Json]:
    return {**DUAL, **keys}


def ipv4(**keys: Json) -> dict[str, Json]:
    return {**IPV4, **keys}


def ui(**keys: Json) -> dict[str, Json]:
    return {**UI_DUAL, **keys}


def ports(side: Literal["s", "d"], low: int, high: int) -> dict[str, Json]:
    return {f"{side}port_low": low, f"{side}port_high": high}


READS: Final[list[tuple[dict[str, Json], dict[str, Json]]]] = [
    (dual(dPortGroup=SG), {"destination": WEB}),
    (dual(dAddressGroup=AG, dPortGroup=SG), {"destination": {**CORP, **WEB}}),
    (ipv4(proto=1), {"protocol": "icmp"}),
    (
        dual(proto=6, **ports("s", 1024, 2048)),
        {"protocol": "tcp", "source_ports": HIGH_PORTS},
    ),
    (
        dual(proto=6, **ports("d", 443, 443)),
        {"protocol": "tcp", "destination_ports": 443},
    ),
    (dual(proto=6), {"protocol": "tcp"}),
    (
        dual(proto=17, **ports("d", 5000, 5100)),
        {"protocol": "udp", "destination_ports": {"low": 5000, "high": 5100}},
    ),
    (dual(**ports("d", 443, 443)), {"destination_ports": 443}),
    (dual(sPortGroup=SG), {"source": WEB}),
    (dual(sAddressGroup=AG), {"source": CORP}),
    (ipv4(**SOURCE_24), {"source": "10.62.1.0/24"}),
    (dual(appid=APP), {"application": "Salesforce"}),
    (ui(proto=47), {"protocol": "gre"}),
    (
        ui(proto=6, **ports("d", 443, 443), **ports("s", 1024, 2048)),
        {"protocol": "tcp", "destination_ports": 443, "source_ports": HIGH_PORTS},
    ),
    (ui(sAddressGroup=AG, sPortGroup=None), {"source": CORP}),
    (ui(dAddressGroup=None, dPortGroup=SG), {"destination": WEB}),
    (ui(appid=APP), {"application": "Salesforce"}),
    (ALLOW_ANY, {}),
    (ipv4(sip="10.62.1.0", ssm="24"), {"source": "10.62.1.0/24"}),
    (ipv4(sip="10.62.1.0", ssm=24), {"source": "10.62.1.0/24"}),
    (ipv4(sip="10.62.1.7", ssm="255.255.255.0"), {"source": "10.62.1.0/24"}),
    (ipv4(dip="10.61.7.1", dsm="16"), {"destination": "10.61.0.0/16"}),
    (
        ipv4(**SOURCE_24, dAddressGroup=AG),
        {"source": "10.62.1.0/24", "destination": CORP},
    ),
    (ipv4(sAddressGroup=AG, proto=1), {"source": CORP, "protocol": "icmp"}),
]
HELD: Final[list[tuple[dict[str, Json], str]]] = [
    (dual(hostname="files.example"), 'hostname is "files.example", not ""'),
    (dual(sInterface="GE3"), 'sInterface is "GE3", not ""'),
    (dual(dInterface="GE3"), 'dInterface is "GE3", not ""'),
    (dual(svlan=10), "svlan is 10, not -1"),
    (dual(dvlan=10), "dvlan is 10, not -1"),
    (dual(smac="00:00:5e:00:53:01"), 'smac is "00:00:5e:00:53:01", not "any"'),
    (dual(dscp=46), "dscp is 46, not -1"),
    (dual(os_version=3), "os_version is 3, not -1"),
    (dual(proto=50), "proto is 50, not tcp, udp, gre, icmp or any"),
    (dual(proto=58), "proto is 58, not tcp, udp, gre, icmp or any"),
    (dual(sipV6="2001:db8::"), 'sipV6 is "2001:db8::", not "any"'),
    (dual(ipVersion="IPv6"), 'ipVersion is "IPv6", not "IPv4v6"'),
    (dual(appid=APP, classid=5), "classid is 5, not -1"),
    (
        ipv4(**SOURCE_24, sAddressGroup=AG),
        'the source names a group and also sip "10.62.1.0"',
    ),
    (
        ipv4(dip="10.61.0.0", dsm="255.255.0.0", dAddressGroup=AG),
        'the destination names a group and also dip "10.61.0.0"',
    ),
    (
        dual(dPortGroup=SG, proto=6, **ports("d", 22, 22)),
        f"destination names a group, and {BOTH}",
    ),
    (dual(sAddressGroup=AG, **ports("s", 22, 22)), f"source names a group, and {BOTH}"),
    (dual(proto=1), "protocol icmp on a rule for both IP versions"),
    (dual(**SOURCE_24), "an IPv4 prefix source on a rule for both IP versions"),
    (
        dual(dip="10.61.0.0", dsm="16"),
        "an IPv4 prefix destination on a rule for both IP versions",
    ),
    (ipv4(proto=6), "an IPv4-only rule reads only with an IPv4 prefix or icmp"),
    ({k: v for k, v in DUAL.items() if k != "appid"}, "appid is absent, not an ID"),
    (dual(proto=47, **ports("d", 443, 443)), "protocol gre has no ports"),
    (dual(appid=9002), "no application has ID 9002"),
    (
        dual(dPortGroup="a1b2c3d4-0000-4000-8000-00000000b002"),
        "no service group has logicalId",
    ),
    (
        ipv4(sip="10.62.1.0", ssm="255.0.255.0"),
        "a non-contiguous mask is not a supported form",
    ),
    (dual(fromTheFuture=1), "match: has key fromTheFuture"),
    (
        dual(**ports("d", 443, -1)),
        "destination ports: high: Input should be greater than or equal to 0",
    ),
]
HELD_RULES: Final[list[tuple[dict[str, Json], str]]] = [
    ({"comments": [{"author": "a", "date": "d", "message": "m"}]}, "comments is"),
    ({"loggingEnabled": True}, "loggingEnabled is true, not false"),
    ({"securityServiceGroup": {"logicalId": "x"}}, "securityServiceGroup is"),
]


@pytest.mark.parametrize(("match", "expected"), READS)
def test_a_stored_match_reads_as_the_model_states_it(
    match: dict[str, Json], expected: dict[str, Json]
) -> None:
    assert read_rule(row(match), NAMES) == FirewallRule(
        name="r", match=FirewallMatch.model_validate(expected), action="deny"
    )


@pytest.mark.parametrize(("match", "reason"), HELD)
def test_a_match_the_model_cannot_state_is_held_with_its_reason(
    match: dict[str, Json], reason: str
) -> None:
    found = read_rule(row(match), NAMES)
    assert isinstance(found, Unrepresentable)
    assert reason in found.reason


@pytest.mark.parametrize(("rule", "reason"), HELD_RULES)
def test_a_rule_with_a_field_pyvelo_does_not_read_is_held(
    rule: dict[str, Json], reason: str
) -> None:
    found = read_rule(row(DUAL, **rule), NAMES)
    assert isinstance(found, Unrepresentable)
    assert reason in found.reason
