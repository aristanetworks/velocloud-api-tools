import copy
from collections.abc import Callable
from ipaddress import IPv4Network
from typing import Any, Final

import pytest
from lab_stages import STAGES, readable, snapshot
from pyvelo.config.bindings.base import Names, Unrepresentable
from pyvelo.config.bindings.business_policy import BUSINESS_POLICY
from pyvelo.config.bindings.firewall import FIREWALL
from pyvelo.config.model.profile import (
    BusinessPolicyRule,
    FirewallMatch,
    FirewallRule,
    GroupRef,
    PolicyAction,
    PolicyMatch,
)
from pyvelo.config.read import read_profile
from pyvelo.config.snapshot import ProfileWire

SEGMENT: Final = "Global Segment"
ALLOW_ANY: Final = FirewallRule(name="AllowAny", match=FirewallMatch(), action="allow")
BLOCK_X: Final = FirewallRule(
    name="block-x",
    match=FirewallMatch(destination=GroupRef(address_group="ut1-dc-servers")),
    action="deny",
)
CRITICAL_APP: Final = BusinessPolicyRule(
    name="critical-app",
    match=PolicyMatch(application="Salesforce"),
    action=PolicyAction(priority="high"),
)
BOX_HELD: Final = Unrepresentable(
    'business policy rule \'Box\': service class is "bulk", not "transactional"'
)


def profile(stage: str, name: str = "ut1-spoke") -> tuple[ProfileWire, Names]:
    found = snapshot(stage)
    return found.profiles[name], Names.of(found)


def changed(
    stage: str, module: str, change: Callable[[Any], None]
) -> tuple[ProfileWire, Names]:
    wire, names = profile(stage)
    modules: Any = copy.deepcopy(dict(wire.modules))
    change(modules[module]["data"]["segments"][0])
    return ProfileWire(wire.record, modules), names


def first_segment(wire: ProfileWire, module: str) -> Any:
    data: Any = wire.modules[module]["data"]
    return data["segments"][0]


def firewall(wire_names: tuple[ProfileWire, Names]) -> object:
    return readable(FIREWALL.get(*wire_names)).get(SEGMENT)


def policy(wire_names: tuple[ProfileWire, Names]) -> object:
    return readable(BUSINESS_POLICY.get(*wire_names)).get(SEGMENT)


def rule(segment: Any, name: str) -> Any:
    return next(r for r in segment["outbound"] if r["name"] == name)


def policy_rule(segment: Any, name: str) -> Any:
    return next(r for r in segment["rules"] if r["name"] == name)


def keep_only_critical_app(segment: Any) -> None:
    segment["rules"] = [policy_rule(segment, "critical-app")]


def test_a_new_profile_reads_allow_any() -> None:
    assert firewall(profile("15-css-profile")) == (ALLOW_ANY,)


def test_block_x_reads_its_address_group_before_allow_any() -> None:
    wire, names = profile("16-rules")
    block_x = rule(first_segment(wire, "firewall"), "block-x")
    assert block_x["match"]["dip"] == "any"
    assert names.address_groups[block_x["match"]["dAddressGroup"]] == "ut1-dc-servers"
    assert firewall((wire, names)) == (BLOCK_X, ALLOW_ANY)


def test_removing_block_x_reads_allow_any_alone() -> None:
    assert firewall(profile("22-remove-block-x")) == (ALLOW_ANY,)


def test_a_firewall_rule_to_a_prefix_reads_the_prefix() -> None:
    def change(segment: Any) -> None:
        match = rule(segment, "block-x")["match"]
        del match["dAddressGroup"]
        match.update(dip="10.1.0.0", dsm="255.255.0.0")

    assert firewall(changed("16-rules", "firewall", change)) == (
        BLOCK_X.model_copy(
            update={"match": FirewallMatch(destination=IPv4Network("10.1.0.0/16"))}
        ),
        ALLOW_ANY,
    )


def test_a_firewall_rule_to_an_unknown_address_group_is_unrepresentable() -> None:
    def change(segment: Any) -> None:
        rule(segment, "block-x")["match"]["dAddressGroup"] = "nope"

    assert firewall(changed("16-rules", "firewall", change)) == Unrepresentable(
        "firewall rule 'block-x': no address group has logicalId 'nope'"
    )


def test_a_firewall_rule_to_a_prefix_with_host_bits_is_unrepresentable() -> None:
    def change(segment: Any) -> None:
        rule(segment, "AllowAny")["match"].update(dip="10.1.0.1", dsm="255.255.0.0")

    assert firewall(changed("16-rules", "firewall", change)) == Unrepresentable(
        "firewall rule 'AllowAny': destination 10.1.0.1/255.255.0.0 is no prefix"
    )


def test_firewall_rule_matching_a_port_is_unrepresentable() -> None:
    def change(segment: Any) -> None:
        rule(segment, "block-x")["match"]["dport_low"] = 443

    assert firewall(changed("16-rules", "firewall", change)) == Unrepresentable(
        "firewall rule 'block-x' match: dport_low is 443, not -1"
    )


def test_a_firewall_rule_from_a_source_prefix_is_unrepresentable() -> None:
    def change(segment: Any) -> None:
        rule(segment, "AllowAny")["match"].update(sip="10.1.0.0", ssm="255.255.0.0")

    assert firewall(changed("16-rules", "firewall", change)) == Unrepresentable(
        'firewall rule \'AllowAny\' match: sip is "10.1.0.0", not "any"'
    )


def test_a_logged_firewall_rule_is_unrepresentable() -> None:
    def change(segment: Any) -> None:
        rule(segment, "block-x")["loggingEnabled"] = True

    assert firewall(changed("16-rules", "firewall", change)) == Unrepresentable(
        "firewall rule 'block-x': loggingEnabled is true, not false"
    )


def test_a_segment_without_firewall_rules_is_left_out() -> None:
    def change(segment: Any) -> None:
        segment["outbound"] = []

    assert FIREWALL.get(*changed("22-remove-block-x", "firewall", change)) == {}


def test_the_seeded_business_policy_is_held_at_box() -> None:
    assert policy(profile("16-rules")) == BOX_HELD


def test_critical_app_reads_alone() -> None:
    wire_names = changed("16-rules", "QOS", keep_only_critical_app)
    assert BUSINESS_POLICY.get(*wire_names) == {SEGMENT: (CRITICAL_APP,)}


@pytest.mark.parametrize("stage", ["08-hub-designated", "09-backhaul"])
def test_conditional_backhaul_on_every_rule_is_not_read(stage: str) -> None:
    wire, names = profile(stage)
    rules = first_segment(wire, "QOS")["rules"]
    assert all(
        ("allowConditionalBh" in r["action"]) == (stage == "09-backhaul") for r in rules
    )
    assert policy((wire, names)) == BOX_HELD


def test_the_policy_read_is_equal_across_conditional_backhaul() -> None:
    assert BUSINESS_POLICY.get(*profile("08-hub-designated")) == BUSINESS_POLICY.get(
        *profile("09-backhaul")
    )


def test_a_rule_out_of_conditional_backhaul_is_unrepresentable() -> None:
    def change(segment: Any) -> None:
        keep_only_critical_app(segment)
        segment["rules"][0]["action"]["userDisableConditionalBh"] = True

    assert policy(changed("16-rules", "QOS", change)) == Unrepresentable(
        "business policy rule 'critical-app' action:"
        " userDisableConditionalBh is true, not false"
    )


def test_a_rule_without_conditional_backhaul_when_it_is_on_is_unrepresentable() -> None:
    def change(segment: Any) -> None:
        keep_only_critical_app(segment)
        segment["rules"][0]["action"]["allowConditionalBh"] = False

    assert policy(changed("16-rules", "QOS", change)) == Unrepresentable(
        "business policy rule 'critical-app' action:"
        " allowConditionalBh is false, not true"
    )


def test_a_rule_stamped_for_conditional_backhaul_when_it_is_off_reads() -> None:
    wire_names = changed("16-rules", "QOS", keep_only_critical_app)
    vpn = first_segment(wire_names[0], "deviceSettings")["vpn"]
    vpn["conditionalBackhaul"] = False
    assert policy(wire_names) == (CRITICAL_APP,)


def test_the_policy_is_held_at_the_next_seeded_rule_once_box_is_gone() -> None:
    assert policy(profile("26-delete-address-group")) == BOX_HELD
    assert policy(profile("27-delete-box-rule")) == Unrepresentable(
        "business policy rule 'Speedtest': "
        'service class is "bulk", not "transactional"'
    )


def test_the_hub_profile_policy_is_held() -> None:
    assert policy(profile("02-hub-profile-created", "ut1-hub")) == BOX_HELD


def test_policy_rule_steering_traffic_is_unrepresentable() -> None:
    def change(segment: Any) -> None:
        keep_only_critical_app(segment)
        segment["rules"][0]["action"]["edge2CloudRouteAction"]["routePolicy"] = "direct"

    assert policy(changed("16-rules", "QOS", change)) == Unrepresentable(
        "business policy rule 'critical-app' edge2CloudRouteAction: "
        'routePolicy is "direct", not "gateway"'
    )


def test_a_policy_rule_for_an_application_category_is_unrepresentable() -> None:
    def change(segment: Any) -> None:
        keep_only_critical_app(segment)
        segment["rules"][0]["match"]["classid"] = 4

    assert policy(changed("16-rules", "QOS", change)) == Unrepresentable(
        "business policy rule 'critical-app' match: classid is 4, not -1"
    )


def test_a_policy_rule_for_an_unknown_application_is_unrepresentable() -> None:
    def change(segment: Any) -> None:
        keep_only_critical_app(segment)
        segment["rules"][0]["match"]["appid"] = 9999

    assert policy(changed("16-rules", "QOS", change)) == Unrepresentable(
        "business policy rule 'critical-app': no application has ID 9999"
    )


def test_a_policy_rule_with_unequal_priorities_is_unrepresentable() -> None:
    def change(segment: Any) -> None:
        keep_only_critical_app(segment)
        segment["rules"][0]["action"]["QoS"]["txScheduler"]["priority"] = "low"

    assert policy(changed("16-rules", "QOS", change)) == Unrepresentable(
        'business policy rule \'critical-app\': priority is "high" in and "low" out'
    )


def test_a_policy_rule_to_a_prefix_reads_the_prefix() -> None:
    def change(segment: Any) -> None:
        keep_only_critical_app(segment)
        segment["rules"][0]["match"].update(dip="10.1.0.0", dsm="255.255.0.0")

    assert policy(changed("16-rules", "QOS", change)) == (
        CRITICAL_APP.model_copy(
            update={
                "match": PolicyMatch(
                    application="Salesforce", destination=IPv4Network("10.1.0.0/16")
                )
            }
        ),
    )


def test_a_policy_rule_to_an_address_group_reads_the_group() -> None:
    def change(segment: Any) -> None:
        keep_only_critical_app(segment)
        group = "98be9510-8085-537f-aff0-830bccf0e98d"
        segment["rules"][0]["match"]["dAddressGroup"] = group

    assert policy(changed("16-rules", "QOS", change)) == (
        CRITICAL_APP.model_copy(
            update={
                "match": PolicyMatch(
                    application="Salesforce",
                    destination=GroupRef(address_group="ut1-dc-servers"),
                )
            }
        ),
    )


def test_a_policy_rule_matching_a_port_group_is_unrepresentable() -> None:
    def change(segment: Any) -> None:
        keep_only_critical_app(segment)
        segment["rules"][0]["match"]["dPortGroup"] = "web-ports"

    assert policy(changed("16-rules", "QOS", change)) == Unrepresentable(
        "business policy rule 'critical-app' match: has key dPortGroup"
    )


def test_a_firewall_rule_with_an_unknown_match_key_is_unrepresentable() -> None:
    def change(segment: Any) -> None:
        rule(segment, "block-x")["match"]["sPortGroup"] = "web-ports"

    assert firewall(changed("16-rules", "firewall", change)) == Unrepresentable(
        "firewall rule 'block-x' match: has key sPortGroup"
    )


def test_the_default_rules_alone_read_as_no_policy() -> None:
    def change(segment: Any) -> None:
        segment["rules"] = []

    assert len(first_segment(profile("16-rules")[0], "QOS")["defaults"]) == 4
    assert BUSINESS_POLICY.get(*changed("16-rules", "QOS", change)) == {}


def test_no_firewall_in_any_stage_is_unreadable() -> None:
    for stage in STAGES:
        found = snapshot(stage)
        names = Names.of(found)
        for wire in found.profiles.values():
            results = readable(FIREWALL.get(wire, names)).values()
            assert not any(isinstance(r, Unrepresentable) for r in results), stage


def test_two_firewall_rules_with_one_name_are_unrepresentable() -> None:
    def rename(segment: Any) -> None:
        rule(segment, "AllowAny")["name"] = "block-x"

    assert firewall(changed("20-spoke1-css-automation", "firewall", rename)) == (
        Unrepresentable("firewall rule 'block-x': named twice")
    )


def test_two_policy_rules_with_one_name_are_unrepresentable() -> None:
    def rename(segment: Any) -> None:
        policy_rule(segment, "critical-app")["name"] = "Box"

    assert policy(changed("16-rules", "QOS", rename)) == Unrepresentable(
        "business policy rule 'Box': named twice"
    )


def test_a_segment_listed_twice_is_unrepresentable() -> None:
    wire, names = profile("16-rules")
    modules: Any = copy.deepcopy(dict(wire.modules))
    segments = modules["firewall"]["data"]["segments"]
    segments.append(copy.deepcopy(segments[0]))
    assert FIREWALL.get(ProfileWire(wire.record, modules), names) == {
        SEGMENT: Unrepresentable("segment 'Global Segment': listed twice in firewall")
    }


def test_a_repeated_vpn_segment_holds_the_policy_as_repeated() -> None:
    wire_names = changed("16-rules", "QOS", keep_only_critical_app)
    data: Any = wire_names[0].modules["deviceSettings"]["data"]
    segments = data["segments"]
    segments.append(copy.deepcopy(segments[0]))
    assert policy(wire_names) == Unrepresentable(
        "segment 'Global Segment': listed twice in deviceSettings"
    )


def test_a_policy_segment_without_a_name_holds_the_policy() -> None:
    def unnamed(segment: Any) -> None:
        del segment["segment"]["name"]

    assert BUSINESS_POLICY.get(*changed("16-rules", "QOS", unnamed)) == (
        Unrepresentable("QOS: a segment entry has no segment name")
    )


def test_a_firewall_segment_without_a_name_holds_every_segment() -> None:
    def unnamed(segment: Any) -> None:
        del segment["segment"]["name"]

    wire, names = changed("16-rules", "firewall", unnamed)
    held = read_profile(wire, names).held
    assert held["segments",] == "firewall: a segment entry has no segment name"
