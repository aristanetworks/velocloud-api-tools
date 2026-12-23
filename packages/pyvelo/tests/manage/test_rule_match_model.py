from ipaddress import IPv4Network
from typing import Final

import pytest
from model_problems import problems
from pyvelo.manage.markers import references
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.model.common import PortRange
from pyvelo.manage.model.policy import PolicyMatch
from pyvelo.manage.model.profile import FirewallMatch, Profile
from pyvelo.manage.model.rule_match import GroupRef, RuleMatch
from pyvelo.core.json import Json

MATCHES: Final = (FirewallMatch, PolicyMatch)
BOTH_SIDES: Final = "a side matches by groups or by address and ports, not both"


def group_side(side: str, field: str) -> str:
    return f"{field}: {side} names a group, and {BOTH_SIDES}; drop {field}"


def on_ipv4(model: type[RuleMatch], data: dict[str, Json]) -> dict[str, Json]:
    return {**data, "ip_version": "ipv4"} if model is PolicyMatch else data


@pytest.mark.parametrize(
    ("data", "destination"),
    [
        ({"destination": "10.0.0.0/8"}, IPv4Network("10.0.0.0/8")),
        ({"destination": {"address_group": "dc"}}, GroupRef(address_group="dc")),
    ],
)
def test_a_destination_written_today_loads_unchanged(
    data: dict[str, Json], destination: IPv4Network | GroupRef
) -> None:
    found = FirewallMatch.model_validate(data)
    assert found == FirewallMatch(destination=destination)
    assert found.model_dump(mode="json", exclude_defaults=True) == data


@pytest.mark.parametrize("model", MATCHES)
def test_a_match_of_nothing_is_any_traffic(model: type[RuleMatch]) -> None:
    found = model.model_validate({})
    assert found.model_dump(exclude_defaults=True) == {}
    assert found.sides == {"source": None, "destination": None}


def test_a_firewall_match_holds_every_field() -> None:
    found = FirewallMatch.model_validate(
        {
            "source": "10.62.1.0/24",
            "destination": "10.61.0.0/16",
            "protocol": "tcp",
            "source_ports": {"low": 1024, "high": 65535},
            "destination_ports": 22,
            "application": "Salesforce",
        }
    )
    assert found.source == IPv4Network("10.62.1.0/24")
    assert found.source_ports == PortRange(low=1024, high=65535)
    assert found.destination_ports == 22


@pytest.mark.parametrize(
    "data",
    [
        {"source": {"address_group": "corp"}, "protocol": "udp"},
        {"destination": {"address_group": "dc", "service_group": "web"}},
        {"source": {"service_group": "web"}, "destination": {"service_group": "web"}},
        {"destination_ports": 443},
        {"protocol": "udp", "source_ports": 53, "destination_ports": 53},
        {"protocol": "gre", "destination": "10.61.0.0/16"},
    ],
)
@pytest.mark.parametrize("model", MATCHES)
def test_a_shape_the_ui_makes_is_allowed(
    model: type[RuleMatch], data: dict[str, Json]
) -> None:
    stated = on_ipv4(model, data)
    found = model.model_validate(stated)
    assert found.model_dump(mode="json", exclude_defaults=True) == stated


@pytest.mark.parametrize(
    ("data", "expected"),
    [
        (
            {"source": {"address_group": "corp"}, "source_ports": 22},
            [group_side("source", "source_ports")],
        ),
        (
            {"destination": {"service_group": "web"}, "protocol": "tcp"},
            [group_side("destination", "protocol")],
        ),
        (
            {"destination": {"address_group": "dc"}, "destination_ports": 443},
            [group_side("destination", "destination_ports")],
        ),
        (
            {"protocol": "gre", "source_ports": 1, "destination_ports": 2},
            [
                "source_ports: protocol gre has no ports; drop source_ports",
                "destination_ports: protocol gre has no ports; drop destination_ports",
            ],
        ),
        (
            {"protocol": "icmp", "destination_ports": 7},
            ["destination_ports: protocol icmp has no ports; drop destination_ports"],
        ),
        (
            {"destination": {}},
            ["destination: name an address_group, a service_group or both"],
        ),
        (
            {"destination_ports": "8000-8100"},
            ["destination_ports: a range is a mapping; write {low: 8000, high: 8100}"],
        ),
        (
            {"source_ports": {"low": 80, "high": 80}},
            ["source_ports: a range of one value; write 80"],
        ),
        (
            {"destination_ports": 65536},
            ["destination_ports: Input should be less than or equal to 65535"],
        ),
        (
            {"protocol": "icmpv6"},
            ["protocol: Input should be 'tcp', 'udp', 'gre' or 'icmp'"],
        ),
    ],
)
@pytest.mark.parametrize("model", MATCHES)
def test_a_shape_the_ui_cannot_make_is_refused(
    model: type[RuleMatch], data: dict[str, Json], expected: list[str]
) -> None:
    assert problems(model, on_ipv4(model, data)) == expected


@pytest.mark.parametrize(
    ("data", "expected"),
    [
        ({"source": "10.62.0.0/16"}, ["an IPv4 prefix source needs ip_version ipv4"]),
        ({"protocol": "icmp"}, ["protocol icmp needs ip_version ipv4"]),
        (
            {"source": "10.62.0.0/16", "destination": "10.61.0.0/16"},
            [
                "an IPv4 prefix source needs ip_version ipv4",
                "an IPv4 prefix destination needs ip_version ipv4",
            ],
        ),
    ],
)
def test_a_policy_match_of_both_ip_versions_refuses_ipv4_only_criteria(
    data: dict[str, Json], expected: list[str]
) -> None:
    assert problems(PolicyMatch, data) == expected
    PolicyMatch.model_validate({**data, "ip_version": "ipv4"})


def test_a_rule_references_the_groups_its_match_names() -> None:
    profile = Profile.model_validate(
        {
            "kind": "Profile",
            "name": "branch",
            "segments": {
                "Global Segment": {
                    "firewall": [
                        {
                            "name": "corp-to-web",
                            "match": {
                                "source": {"address_group": "corp"},
                                "destination": {"service_group": "web"},
                            },
                            "action": "allow",
                        }
                    ],
                    "business_policy": [
                        {
                            "name": "voice",
                            "match": {"destination": {"service_group": "sip"}},
                            "action": {"priority": "high"},
                        }
                    ],
                }
            },
        }
    )
    assert references(profile) == {
        ResourceKey("AddressGroup", "corp"),
        ResourceKey("ServiceGroup", "web"),
        ResourceKey("ServiceGroup", "sip"),
    }
