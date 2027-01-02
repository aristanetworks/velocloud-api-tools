from typing import Final

import pytest
from lab_stages import edited, profile_at, readable
from pyvelo.core.json import Json
from pyvelo.manage.bindings.desired import PutError
from pyvelo.manage.bindings.firewall_get import FIREWALL
from pyvelo.manage.bindings.helpers import as_object, module_refs, rows_at
from pyvelo.manage.bindings.puts import FIREWALL_PUT
from pyvelo.manage.bindings.rules_get import ADDRESS_GROUP_REF, SERVICE_GROUP_REF
from pyvelo.manage.model.common import GLOBAL_SEGMENT
from pyvelo.manage.model.profile import FirewallMatch, FirewallRule, GroupRef
from pyvelo.manage.snapshot import ProfileWire
from rule_match_cases import (
    DC_SERVERS,
    GROUP,
    HIGH_RANGE,
    NET_61,
    NET_62,
    SG,
    WEB_GROUP,
    WEB_ROW,
    context,
    key_sets,
)

STAGE: Final = "15-css-profile"
ICMP_V4: Final = FirewallMatch(source=NET_62, protocol="icmp")
ALLOW_ANY: Final = FirewallRule(name="AllowAny", match=FirewallMatch(), action="allow")
MATCHES: Final[list[FirewallMatch]] = [
    FirewallMatch(source=DC_SERVERS, destination=WEB_GROUP),
    FirewallMatch(destination=GroupRef(address_group=GROUP, service_group="web")),
    FirewallMatch(source=WEB_GROUP, destination=NET_61),
    FirewallMatch(source=NET_62, destination=NET_61, protocol="tcp", source_ports=22),
    FirewallMatch(protocol="udp", source_ports=HIGH_RANGE, destination_ports=53),
    FirewallMatch(source_ports=HIGH_RANGE),
    FirewallMatch(protocol="gre"),
    FirewallMatch(protocol="icmp"),
    FirewallMatch(source=DC_SERVERS, protocol="icmp"),
    FirewallMatch(application="Box"),
    FirewallMatch(source=NET_62, application="Box"),
]  # fmt: skip


def written(*rules: FirewallRule, wire: ProfileWire | None = None) -> ProfileWire:
    start = profile_at(STAGE)[0] if wire is None else wire
    return FIREWALL_PUT.put(
        start, {GLOBAL_SEGMENT: (*rules, ALLOW_ANY)}, context(STAGE)
    )


def rule_row(wire: ProfileWire, name: str = "r1") -> dict[str, Json]:
    segment = rows_at(wire.modules["firewall"], "data", "segments")[0]
    return next(r for r in rows_at(segment, "outbound") if r["name"] == name)


def rule_match(wire: ProfileWire, name: str = "r1") -> dict[str, Json]:
    return as_object(rule_row(wire, name)["match"])


def deny(match: FirewallMatch, name: str = "r1") -> FirewallRule:
    return FirewallRule(name=name, match=match, action="deny")


def read_back(wire: ProfileWire) -> tuple[FirewallRule, ...]:
    return readable(readable(FIREWALL.get(wire, context(STAGE).names))[GLOBAL_SEGMENT])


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


def test_a_rule_rewritten_from_ipv4_to_both_versions_has_a_new_rules_keys() -> None:
    found = rule_row(written(deny(FirewallMatch()), wire=written(deny(ICMP_V4))))
    assert key_sets(found) == key_sets(rule_row(written(deny(FirewallMatch()))))


def test_rewriting_a_full_rule_to_any_traffic_resets_every_match_key() -> None:
    full = FirewallMatch(
        source=NET_62, protocol="tcp", source_ports=HIGH_RANGE, destination_ports=22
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


@pytest.mark.parametrize("source", [None, DC_SERVERS], ids=repr)
def test_a_rewritten_side_writes_rule_type_prefix_as_the_ui_does(
    source: GroupRef | None,
) -> None:
    wire = written(deny(FirewallMatch(source=NET_62, destination=NET_61)))
    rule_match(wire).update(s_rule_type="wildcard", d_rule_type="wildcard")
    found = rule_match(written(deny(FirewallMatch(source=source)), wire=wire))
    assert (found["s_rule_type"], found["d_rule_type"]) == ("prefix", "prefix")


def test_a_group_side_writes_the_unset_group_as_null_as_the_ui_does() -> None:
    found = rule_match(
        written(deny(FirewallMatch(source=DC_SERVERS, destination=WEB_GROUP)))
    )
    group_id = context(STAGE).address_groups[GROUP]["logicalId"]
    assert {k: found[k] for k in ("sAddressGroup", "sPortGroup", "sip", "ssm")} == {
        "sAddressGroup": group_id, "sPortGroup": None, "sip": "any",
        "ssm": "255.255.255.255",
    }  # fmt: skip
    assert (found["dAddressGroup"], found["dPortGroup"]) == (None, SG)


def test_a_rule_without_groups_names_none_as_a_rule_made_in_the_ui() -> None:
    for match in (FirewallMatch(), FirewallMatch(destination=NET_61)):
        found = rule_match(written(deny(match)))
        assert not {k for k in found if k.endswith("Group")}


def test_a_prefix_side_writes_a_dotted_mask_on_an_ipv4_rule() -> None:
    found = rule_match(written(deny(FirewallMatch(source=NET_62))))
    assert {k: found.get(k) for k in ("sip", "ssm", "s_rule_type", "ipVersion")} == {
        "sip": "10.62.1.0", "ssm": "255.255.255.0", "s_rule_type": "prefix",
        "ipVersion": "IPv4",
    }  # fmt: skip
    assert "sipV6" not in found
    assert "dipV6" not in found


def test_protocol_ports_and_application_write_the_ui_values() -> None:
    match = FirewallMatch(
        protocol="tcp", source_ports=HIGH_RANGE, destination_ports=443
    )
    found = rule_match(written(deny(match.model_copy(update={"application": "Box"}))))
    keys = ("proto", "sport_low", "sport_high", "dport_low", "dport_high")
    assert [found[k] for k in keys] == [6, 1024, 2048, 443, 443]
    assert (found["appid"], found["classid"]) == (context(STAGE).application("Box"), -1)
    assert rule_match(written(deny(FirewallMatch(protocol="gre"))))["proto"] == 47


def test_icmp_makes_the_rule_ipv4() -> None:
    found = rule_match(written(deny(FirewallMatch(protocol="icmp"))))
    assert (found["proto"], found["ipVersion"]) == (1, "IPv4")
    assert "dipV6" not in found


def test_each_group_a_module_uses_gets_one_ref_row_in_its_family() -> None:
    wire = written(
        deny(FirewallMatch(source=DC_SERVERS, destination=WEB_GROUP)),
        deny(FirewallMatch(destination=GroupRef(address_group=GROUP)), "r2"),
        deny(FirewallMatch(source=WEB_GROUP), "r3"),
    )
    module = wire.modules["firewall"]
    group = context(STAGE).address_groups[GROUP]
    assert [r["logicalId"] for r in module_refs(module, ADDRESS_GROUP_REF)] == [
        group["logicalId"]
    ]
    (web,) = module_refs(module, SERVICE_GROUP_REF)
    assert {k: web[k] for k in ("ref", "logicalId", "name", "type", "data")} == {
        "ref": SERVICE_GROUP_REF, "logicalId": SG, "name": "web",
        "type": "port_group", "data": WEB_ROW["data"],
    }  # fmt: skip


def test_dropping_the_last_rule_on_a_service_group_drops_its_ref_row() -> None:
    wire = written(deny(FirewallMatch(destination=WEB_GROUP)))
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
