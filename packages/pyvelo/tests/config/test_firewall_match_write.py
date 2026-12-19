import dataclasses
from ipaddress import IPv4Network
from typing import Final

import pytest
from lab_stages import edited, profile_at, readable
from put_context import desired_at
from pyvelo.config.bindings.desired import Desired, PutError
from pyvelo.config.bindings.firewall_get import FIREWALL
from pyvelo.config.bindings.helpers import as_object, module_refs, rows_at
from pyvelo.config.bindings.puts import FIREWALL_PUT
from pyvelo.config.bindings.rules_put import ADDRESS_GROUP_REF, SERVICE_GROUP_REF
from pyvelo.config.model.common import GLOBAL_SEGMENT, PortRange
from pyvelo.config.model.profile import FirewallMatch, FirewallRule, GroupRef
from pyvelo.config.snapshot import ProfileWire
from pyvelo.core.json import Json

STAGE: Final = "15-css-profile"
GROUP: Final = "ut1-dc-servers"
WEB_ID: Final = "a1b2c3d4-0000-4000-8000-00000000b001"
WEB_ROW: Final[dict[str, Json]] = {
    "id": 9101, "logicalId": WEB_ID, "name": "web", "object": "PROPERTY",
    "type": "port_group", "data": [{"proto": 6, "port_low": 443, "port_high": 443}],
}  # fmt: skip
CORP: Final = GroupRef(address_group=GROUP)
WEB: Final = GroupRef(service_group="web")
NET_62: Final = IPv4Network("10.62.1.0/24")
NET_61: Final = IPv4Network("10.61.0.0/16")
HIGH: Final = PortRange(low=1024, high=2048)
ALLOW_ANY: Final = FirewallRule(name="AllowAny", match=FirewallMatch(), action="allow")
MATCHES: Final[list[FirewallMatch]] = [
    FirewallMatch(source=CORP, destination=WEB),
    FirewallMatch(destination=GroupRef(address_group=GROUP, service_group="web")),
    FirewallMatch(source=WEB, destination=NET_61),
    FirewallMatch(source=NET_62, destination=NET_61, protocol="tcp", source_ports=22),
    FirewallMatch(protocol="udp", source_ports=HIGH, destination_ports=53),
    FirewallMatch(source_ports=HIGH),
    FirewallMatch(protocol="gre"),
    FirewallMatch(protocol="icmp"),
    FirewallMatch(source=CORP, protocol="icmp"),
    FirewallMatch(application="Box"),
    FirewallMatch(source=NET_62, application="Box"),
]  # fmt: skip


def context() -> Desired:
    ctx = desired_at(STAGE)
    names = dataclasses.replace(ctx.names, service_groups={WEB_ID: "web"})
    return dataclasses.replace(ctx, service_groups={"web": WEB_ROW}, names=names)


def written(*rules: FirewallRule, wire: ProfileWire | None = None) -> ProfileWire:
    start = profile_at(STAGE)[0] if wire is None else wire
    return FIREWALL_PUT.put(start, {GLOBAL_SEGMENT: (*rules, ALLOW_ANY)}, context())


def rule_match(wire: ProfileWire, name: str = "r1") -> dict[str, Json]:
    segment = rows_at(wire.modules["firewall"], "data", "segments")[0]
    row = next(r for r in rows_at(segment, "outbound") if r["name"] == name)
    return as_object(row["match"])


def deny(match: FirewallMatch, name: str = "r1") -> FirewallRule:
    return FirewallRule(name=name, match=match, action="deny")


def read_back(wire: ProfileWire) -> tuple[FirewallRule, ...]:
    return readable(readable(FIREWALL.get(wire, context().names))[GLOBAL_SEGMENT])


@pytest.mark.parametrize("match", MATCHES, ids=repr)
def test_a_written_rule_reads_back_as_written(match: FirewallMatch) -> None:
    assert read_back(written(deny(match))) == (deny(match), ALLOW_ANY)


@pytest.mark.parametrize("match", MATCHES, ids=repr)
def test_rewriting_a_rule_over_another_reads_back_as_the_new_rule(
    match: FirewallMatch,
) -> None:
    other = MATCHES[(MATCHES.index(match) + 3) % len(MATCHES)]
    wire = written(deny(match), wire=written(deny(other)))
    assert read_back(wire) == (deny(match), ALLOW_ANY)


def test_rewriting_a_full_rule_to_any_traffic_resets_every_match_key() -> None:
    full = FirewallMatch(
        source=NET_62, protocol="tcp", source_ports=HIGH, destination_ports=22
    )
    wire = written(deny(full.model_copy(update={"application": "Box"})))
    found = rule_match(written(deny(FirewallMatch()), wire=wire))
    assert {k: found[k] for k in ("sip", "ssm", "proto", "appid", "ipVersion")} == {
        "sip": "any", "ssm": "255.255.255.255", "proto": -1, "appid": -1,
        "ipVersion": "IPv4v6",
    }  # fmt: skip
    ports = ("sport_low", "sport_high", "dport_low", "dport_high")
    assert [found[k] for k in ports] == [-1, -1, -1, -1]
    assert (found["sipV6"], found["dipV6"]) == ("any", "any")


@pytest.mark.parametrize("source", [None, CORP], ids=repr)
def test_a_rewritten_side_writes_rule_type_prefix_as_the_ui_does(
    source: GroupRef | None,
) -> None:
    wire = written(deny(FirewallMatch(source=NET_62, destination=NET_61)))
    rule_match(wire).update(s_rule_type="wildcard", d_rule_type="wildcard")
    found = rule_match(written(deny(FirewallMatch(source=source)), wire=wire))
    assert (found["s_rule_type"], found["d_rule_type"]) == ("prefix", "prefix")


def test_a_group_side_writes_the_unset_group_as_null_as_the_ui_does() -> None:
    found = rule_match(written(deny(FirewallMatch(source=CORP, destination=WEB))))
    group_id = context().address_groups[GROUP]["logicalId"]
    assert {k: found[k] for k in ("sAddressGroup", "sPortGroup", "sip", "ssm")} == {
        "sAddressGroup": group_id, "sPortGroup": None, "sip": "any",
        "ssm": "255.255.255.255",
    }  # fmt: skip
    assert (found["dAddressGroup"], found["dPortGroup"]) == (None, WEB_ID)


def test_a_prefix_side_writes_a_dotted_mask_on_an_ipv4_rule() -> None:
    found = rule_match(written(deny(FirewallMatch(source=NET_62))))
    assert {k: found.get(k) for k in ("sip", "ssm", "s_rule_type", "ipVersion")} == {
        "sip": "10.62.1.0", "ssm": "255.255.255.0", "s_rule_type": "prefix",
        "ipVersion": "IPv4",
    }  # fmt: skip
    assert "sipV6" not in found
    assert "dipV6" not in found


def test_protocol_ports_and_application_write_the_ui_values() -> None:
    match = FirewallMatch(protocol="tcp", source_ports=HIGH, destination_ports=443)
    found = rule_match(written(deny(match.model_copy(update={"application": "Box"}))))
    keys = ("proto", "sport_low", "sport_high", "dport_low", "dport_high")
    assert [found[k] for k in keys] == [6, 1024, 2048, 443, 443]
    assert (found["appid"], found["classid"]) == (context().application("Box"), -1)
    assert rule_match(written(deny(FirewallMatch(protocol="gre"))))["proto"] == 47


def test_icmp_makes_the_rule_ipv4() -> None:
    found = rule_match(written(deny(FirewallMatch(protocol="icmp"))))
    assert (found["proto"], found["ipVersion"]) == (1, "IPv4")
    assert "dipV6" not in found


def test_each_group_a_module_uses_gets_one_ref_row_in_its_family() -> None:
    wire = written(
        deny(FirewallMatch(source=CORP, destination=WEB)),
        deny(FirewallMatch(destination=GroupRef(address_group=GROUP)), "r2"),
        deny(FirewallMatch(source=WEB), "r3"),
    )
    module = wire.modules["firewall"]
    group = context().address_groups[GROUP]
    assert [r["logicalId"] for r in module_refs(module, ADDRESS_GROUP_REF)] == [
        group["logicalId"]
    ]
    (web,) = module_refs(module, SERVICE_GROUP_REF)
    assert {k: web[k] for k in ("ref", "logicalId", "name", "type", "data")} == {
        "ref": SERVICE_GROUP_REF, "logicalId": WEB_ID, "name": "web",
        "type": "port_group", "data": WEB_ROW["data"],
    }  # fmt: skip


def test_dropping_the_last_rule_on_a_service_group_drops_its_ref_row() -> None:
    wire = written(deny(FirewallMatch(destination=WEB)))
    assert module_refs(wire.modules["firewall"], SERVICE_GROUP_REF) != []
    dropped = written(wire=wire).modules["firewall"]
    assert module_refs(dropped, SERVICE_GROUP_REF) == []


@pytest.mark.parametrize(
    ("match", "reason"),
    [
        (
            FirewallMatch(destination=GroupRef(service_group="nope")),
            "no service group named 'nope'",
        ),
        (
            FirewallMatch(source=GroupRef(address_group="nope")),
            "no address group named 'nope'",
        ),
        (FirewallMatch(application="No Such App"), "no application named"),
    ],
)
def test_a_rule_naming_what_the_vco_lacks_is_refused(
    match: FirewallMatch, reason: str
) -> None:
    with pytest.raises(PutError, match=reason):
        written(deny(match))


def test_a_rule_using_an_unknown_service_group_id_is_refused() -> None:
    def change(modules: dict[str, dict[str, Json]]) -> None:
        stale: Json = [{"name": "old", "match": {"dPortGroup": "00000000-dead"}}]
        as_object(modules["firewall"]["data"])["inbound"] = stale

    stale = edited(profile_at(STAGE)[0], change)
    with pytest.raises(
        PutError, match="no service group has logicalId '00000000-dead'"
    ):
        written(wire=stale)
