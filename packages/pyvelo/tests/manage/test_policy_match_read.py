import dataclasses
from typing import Any, Final

import pytest
from lab_stages import edited, profile_at, readable
from pyvelo.core.json import Json
from pyvelo.manage.bindings.base import Read, Unrepresentable
from pyvelo.manage.bindings.business_policy_get import BUSINESS_POLICY, POLICY_IPV6
from pyvelo.manage.model.common import GLOBAL_SEGMENT
from pyvelo.manage.model.policy import BusinessPolicyRule, PolicyMatch
from rule_match_cases import AG, BOTH, CORP, HIGH_PORTS, SG, SOURCE_24, WEB, ports

STAGE: Final = "16-rules"
RULE: Final = "critical-app"
WIRE, STAGE_NAMES = profile_at(STAGE)
NAMES: Final = dataclasses.replace(
    STAGE_NAMES,
    address_groups={**STAGE_NAMES.address_groups, AG: "corp-users"},
    service_groups={SG: "web"},
)
DUAL: Final[dict[str, Json]] = {
    "appid": -1, "classid": -1, "dInterface": "", "d_rule_type": "prefix",
    "dip": "any", "dipV6": "any", "dip_prenat_enabled": 0, "dip_prenat_enabledV6": 0,
    "dport_high": -1, "dport_low": -1, "dscp": -1, "dsm": "255.255.255.255",
    "dvlan": -1, "hostname": "", "ipVersion": "IPv4v6", "os_version": -1,
    "proto": -1, "sInterface": "", "s_rule_type": "prefix", "sip": "any",
    "sipV6": "any", "sip_prenat_enabled": 0, "sip_prenat_enabledV6": 0,
    "sport_high": -1, "sport_low": -1, "ssm": "255.255.255.255", "svlan": -1,
}  # fmt: skip
IPV4: Final[dict[str, Json]] = {
    **{k: v for k, v in DUAL.items() if k not in POLICY_IPV6.match},
    "ipVersion": "IPv4",
}


def dual(**keys: Json) -> dict[str, Json]:
    return {**DUAL, **keys}


def ipv4(**keys: Json) -> dict[str, Json]:
    return {**IPV4, **keys}


def read(
    match: dict[str, Json], *, nat_v6: bool = False
) -> Read[tuple[BusinessPolicyRule, ...]]:
    def change(modules: Any) -> None:
        segment = modules["QOS"]["data"]["segments"][0]
        rule = next(r for r in segment["rules"] if r["name"] == RULE)
        rule["match"] = match
        if match.get("ipVersion") == "IPv4" and not nat_v6:
            del rule["action"]["natV6"]
        segment["rules"] = [rule]

    return readable(BUSINESS_POLICY.get(edited(WIRE, change), NAMES))[GLOBAL_SEGMENT]


READS: Final[list[tuple[dict[str, Json], dict[str, Json]]]] = [
    (dual(dPortGroup=SG), {"destination": WEB}),
    (dual(dAddressGroup=AG, dPortGroup=SG), {"destination": {**CORP, **WEB}}),
    (dual(sPortGroup=SG), {"source": WEB}),
    (dual(sAddressGroup=AG), {"source": CORP}),
    (ipv4(proto=1), {"protocol": "icmp", "ip_version": "ipv4"}),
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
    (dual(proto=47), {"protocol": "gre"}),
    (ipv4(**SOURCE_24), {"source": "10.62.1.0/24", "ip_version": "ipv4"}),
    (
        ipv4(sip="192.0.2.1", proto=6, **ports("d", 443, 443)),
        {
            "source": "192.0.2.1/32",
            "protocol": "tcp",
            "destination_ports": 443,
            "ip_version": "ipv4",
        },
    ),
    (ipv4(), {"ip_version": "ipv4"}),
    (
        ipv4(sAddressGroup=AG, proto=1),
        {"source": CORP, "protocol": "icmp", "ip_version": "ipv4"},
    ),
    (dual(appid=844, sAddressGroup=AG), {"application": "Salesforce", "source": CORP}),
]
HELD: Final[list[tuple[dict[str, Json], str]]] = [
    (dual(hostname="files.example"), 'hostname is "files.example", not ""'),
    (dual(sInterface="GE3"), 'sInterface is "GE3", not ""'),
    (dual(dInterface="GE3"), 'dInterface is "GE3", not ""'),
    (dual(svlan=10), "svlan is 10, not -1"),
    (dual(dvlan=10), "dvlan is 10, not -1"),
    (dual(dscp=46), "dscp is 46, not -1"),
    (dual(os_version=3), "os_version is 3, not -1"),
    (dual(proto=50), "proto is 50, not tcp, udp, gre, icmp or any"),
    (dual(proto=58), "proto is 58, not tcp, udp, gre, icmp or any"),
    (dual(ipVersion="IPv6"), 'ipVersion is "IPv6"'),
    (dual(sipV6="2001:db8::"), 'sipV6 is "2001:db8::", not "any"'),
    (dual(sip_prenat_enabled=1), "sip_prenat_enabled is 1, not 0"),
    (dual(dip_prenat_enabledV6=1), "dip_prenat_enabledV6 is 1, not 0"),
    (ipv4(sipV6="any"), "an IPv4 rule has sipV6"),
    (ipv4(sip_prenat_enabledV6=0), "an IPv4 rule has sip_prenat_enabledV6"),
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
    (dual(proto=1), "protocol icmp needs ip_version ipv4"),
    (dual(**SOURCE_24), "an IPv4 prefix source needs ip_version ipv4"),
    (dual(proto=47, **ports("d", 443, 443)), "protocol gre has no ports"),
    (
        dual(dPortGroup="a1b2c3d4-0000-4000-8000-00000000b002"),
        "no service group has logicalId",
    ),
    (dual(fromTheFuture=1), "match: has key fromTheFuture"),
]


@pytest.mark.parametrize(("match", "expected"), READS)
def test_a_stored_policy_match_reads_as_the_model_states_it(
    match: dict[str, Json], expected: dict[str, Json]
) -> None:
    (found,) = readable(read(match))
    assert found.match == PolicyMatch.model_validate(expected)


@pytest.mark.parametrize(("match", "reason"), HELD)
def test_a_policy_match_the_model_cannot_state_is_held_with_its_reason(
    match: dict[str, Json], reason: str
) -> None:
    found = read(match)
    assert isinstance(found, Unrepresentable)
    assert reason in found.reason


def test_an_ipv4_rule_with_ipv6_nat_is_held() -> None:
    found = read(ipv4(**SOURCE_24), nat_v6=True)
    assert isinstance(found, Unrepresentable)
    assert "an IPv4 rule has natV6" in found.reason
