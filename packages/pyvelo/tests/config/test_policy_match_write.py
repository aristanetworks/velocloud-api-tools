from typing import Final

import pytest
from lab_stages import profile_at, readable
from pyvelo.config.bindings.business_policy_get import BUSINESS_POLICY, POLICY_IPV6
from pyvelo.config.bindings.desired import PutError
from pyvelo.config.bindings.helpers import as_object, module_refs, rows_at
from pyvelo.config.bindings.puts import BUSINESS_POLICY_PUT
from pyvelo.config.bindings.rules_put import ADDRESS_GROUP_REF, SERVICE_GROUP_REF
from pyvelo.config.model.common import GLOBAL_SEGMENT
from pyvelo.config.model.policy import BusinessPolicyRule, PolicyAction, PolicyMatch
from pyvelo.config.model.rule_match import GroupRef
from pyvelo.config.snapshot import ProfileWire
from pyvelo.core.json import Json
from rule_match_cases import (
    DC_SERVERS,
    GROUP,
    HIGH_RANGE,
    NET_61,
    NET_62,
    SG,
    WEB_GROUP,
    context,
)

STAGE: Final = "16-rules"
MATCHES: Final[list[PolicyMatch]] = [
    PolicyMatch(source=DC_SERVERS, destination=WEB_GROUP),
    PolicyMatch(destination=GroupRef(address_group=GROUP, service_group="web")),
    PolicyMatch(source=WEB_GROUP, destination=NET_61, ip_version="ipv4"),
    PolicyMatch(source=NET_62, protocol="tcp", destination_ports=22, ip_version="ipv4"),
    PolicyMatch(protocol="udp", source_ports=HIGH_RANGE, destination_ports=53),
    PolicyMatch(destination_ports=HIGH_RANGE),
    PolicyMatch(protocol="gre"),
    PolicyMatch(protocol="icmp", ip_version="ipv4"),
    PolicyMatch(source=DC_SERVERS, protocol="icmp", ip_version="ipv4"),
    PolicyMatch(protocol="tcp", ip_version="ipv4"),
    PolicyMatch(application="Box", source=DC_SERVERS),
    PolicyMatch(category="Web", protocol="tcp", destination_ports=443),
]  # fmt: skip


def rule(match: PolicyMatch, name: str = "r1") -> BusinessPolicyRule:
    return BusinessPolicyRule(
        name=name, match=match, action=PolicyAction(priority="low")
    )


def written(*rules: BusinessPolicyRule, wire: ProfileWire | None = None) -> ProfileWire:
    start = profile_at(STAGE)[0] if wire is None else wire
    return BUSINESS_POLICY_PUT.put(start, {GLOBAL_SEGMENT: rules}, context(STAGE))


def rule_row(wire: ProfileWire, name: str = "r1") -> dict[str, Json]:
    segment = rows_at(wire.modules["QOS"], "data", "segments")[0]
    return next(r for r in rows_at(segment, "rules") if r["name"] == name)


def rule_match(wire: ProfileWire, name: str = "r1") -> dict[str, Json]:
    return as_object(rule_row(wire, name)["match"])


def key_sets(row: dict[str, Json]) -> tuple[set[str], set[str]]:
    return set(as_object(row["match"])), set(as_object(row["action"]))


def read_back(wire: ProfileWire) -> tuple[BusinessPolicyRule, ...]:
    found = readable(BUSINESS_POLICY.get(wire, context(STAGE).names))
    return readable(found[GLOBAL_SEGMENT])


@pytest.mark.parametrize("match", MATCHES, ids=repr)
def test_a_written_policy_rule_reads_back_as_written(match: PolicyMatch) -> None:
    assert read_back(written(rule(match))) == (rule(match),)


@pytest.mark.parametrize("match", MATCHES, ids=repr)
def test_rewriting_a_policy_rule_over_another_reads_back_as_the_new_rule(
    match: PolicyMatch,
) -> None:
    other = MATCHES[(MATCHES.index(match) + 3) % len(MATCHES)]
    wire = written(rule(match), wire=written(rule(other)))
    assert read_back(wire) == (rule(match),)


def test_a_rule_rewritten_from_ipv4_to_both_versions_has_a_new_rules_keys() -> None:
    ipv4 = rule(PolicyMatch(source=NET_62, ip_version="ipv4"))
    found = rule_row(written(rule(PolicyMatch()), wire=written(ipv4)))
    assert key_sets(found) == key_sets(rule_row(written(rule(PolicyMatch()))))


def test_a_group_side_writes_only_the_named_group_as_the_ui_does() -> None:
    found = rule_match(
        written(rule(PolicyMatch(source=DC_SERVERS, destination=WEB_GROUP)))
    )
    group_id = context(STAGE).address_groups[GROUP]["logicalId"]
    assert (found["sAddressGroup"], found["dPortGroup"]) == (group_id, SG)
    assert "sPortGroup" not in found
    assert "dAddressGroup" not in found
    assert (found["sip"], found["ssm"], found["dip"]) == (
        "any",
        "255.255.255.255",
        "any",
    )


def test_protocol_and_ports_write_the_ui_values() -> None:
    match = PolicyMatch(protocol="udp", source_ports=HIGH_RANGE, destination_ports=53)
    found = rule_match(written(rule(match)))
    keys = ("proto", "sport_low", "sport_high", "dport_low", "dport_high")
    assert [found[k] for k in keys] == [17, 1024, 2048, 53, 53]
    assert rule_match(written(rule(PolicyMatch(protocol="gre"))))["proto"] == 47


@pytest.mark.parametrize(
    "match",
    [
        PolicyMatch(source=NET_62, ip_version="ipv4"),
        PolicyMatch(destination=NET_61, ip_version="ipv4"),
        PolicyMatch(protocol="icmp", ip_version="ipv4"),
    ],
    ids=repr,
)
def test_an_ipv4_policy_rule_holds_no_ipv6_keys(match: PolicyMatch) -> None:
    found = rule_row(written(rule(match)))
    assert as_object(found["match"])["ipVersion"] == "IPv4"
    assert [k for k in POLICY_IPV6.match if k in as_object(found["match"])] == []
    assert [k for k in POLICY_IPV6.action if k in as_object(found["action"])] == []


def test_rewriting_a_full_policy_rule_to_any_traffic_resets_every_match_key() -> None:
    full = PolicyMatch(
        source=NET_62,
        protocol="tcp",
        source_ports=HIGH_RANGE,
        destination_ports=22,
        ip_version="ipv4",
    )
    found = rule_match(written(rule(PolicyMatch()), wire=written(rule(full))))
    keys = ("sip", "ssm", "proto", "sport_low", "dport_high", "ipVersion", "sipV6")
    assert [found[k] for k in keys] == [
        "any", "255.255.255.255", -1, -1, -1, "IPv4v6", "any",
    ]  # fmt: skip


def test_each_group_a_qos_module_uses_gets_one_ref_row_in_its_family() -> None:
    wire = written(
        rule(PolicyMatch(source=DC_SERVERS, destination=WEB_GROUP)),
        rule(PolicyMatch(destination=DC_SERVERS), "r2"),
        rule(PolicyMatch(source=WEB_GROUP), "r3"),
    )
    module = wire.modules["QOS"]
    group = context(STAGE).address_groups[GROUP]
    assert [r["logicalId"] for r in module_refs(module, ADDRESS_GROUP_REF)] == [
        group["logicalId"]
    ]
    assert [r["logicalId"] for r in module_refs(module, SERVICE_GROUP_REF)] == [SG]
    dropped = written(wire=wire).modules["QOS"]
    assert module_refs(dropped, SERVICE_GROUP_REF) == []


def test_a_policy_rule_naming_a_missing_service_group_is_refused() -> None:
    with pytest.raises(PutError, match="no service group named 'nope'"):
        written(rule(PolicyMatch(destination=GroupRef(service_group="nope"))))
