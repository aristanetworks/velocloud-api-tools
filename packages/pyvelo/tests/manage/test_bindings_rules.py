import copy
import itertools
from decimal import Decimal
from ipaddress import IPv4Network
from typing import Any, Final, TypeAliasType, get_args

import pytest
from lab_stages import (
    STAGES,
    WRITE_CHECKS,
    Change,
    edited,
    profile_at,
    readable,
    rule_step,
    snapshot,
)
from manage_segment_helpers import default_rule, unreadable_default_rule
from pyvelo.core.json import Json
from pyvelo.manage.bindings.base import Names, Unrepresentable
from pyvelo.manage.bindings.business_policy_get import (
    BUSINESS_POLICY,
    DEFAULT_PROTOCOLS,
    DEFAULT_RULE_ACTIONS,
)
from pyvelo.manage.bindings.firewall_get import FIREWALL
from pyvelo.manage.bindings.policy_action_get import (
    EDGE_ROUTES,
    INTERNET_ROUTES,
    NSD_ROUTES,
    PRIORITIES,
    SCOPES,
    SERVICE_CLASSES,
)
from pyvelo.manage.bindings.policy_steering_get import LINK_POLICIES, SERVICE_GROUPS
from pyvelo.manage.bindings.rules_get import ADDRESS_GROUP_REF
from pyvelo.manage.bindings.rules_put import drop_unused_group_refs
from pyvelo.manage.model.common import GLOBAL_SEGMENT
from pyvelo.manage.model.policy import (
    DEFAULT_RULES,
    DefaultRuleAction,
    DefaultRuleName,
    EdgeRoute,
    InternetRoute,
    NsdRoute,
    PolicyRoutes,
    Priority,
    Scope,
    ServiceClass,
    Steering,
    SteeringMode,
    TransportGroup,
)
from pyvelo.manage.model.profile import (
    BusinessPolicyRule,
    FirewallMatch,
    FirewallRule,
    GroupRef,
    PolicyAction,
    PolicyMatch,
)
from pyvelo.manage.read import read_profile
from pyvelo.manage.snapshot import ProfileWire

ALLOW_ANY: Final = FirewallRule(name="AllowAny", match=FirewallMatch(), action="allow")
BLOCK_X: Final = FirewallRule(
    name="block-x",
    match=FirewallMatch(destination=GroupRef(address_group="ut1-dc-servers")),
    action="deny",
)
UI_ROUTES: Final = PolicyRoutes(edges="auto", nsds="auto")
SEEDED_ROUTES: Final = PolicyRoutes(nsds="multi-path")
CRITICAL_APP: Final = BusinessPolicyRule(
    name="critical-app",
    match=PolicyMatch(application="Salesforce"),
    action=PolicyAction(priority="high", routes=UI_ROUTES),
)
NSD_SCOPE: Final = Unrepresentable(
    "business policy rule 'critical-app': scope is a Non SD-WAN Destination"
)
PUBLIC_WIRED: Final = Steering(mode="preferred", transport_group="public-wired")
BUSINESS_COLLABORATION: Final = BusinessPolicyRule(
    name="Business Collaboration",
    match=PolicyMatch(category="Business Collaboration"),
    action=PolicyAction(
        priority="high", service_class="realtime", routes=SEEDED_ROUTES
    ),
)
CORRECTING: Final = Steering(
    mode="error-correction",
    transport_group="public-wired",
    loss_pct=Decimal("2.00"),
    jitter_ms=15,
)


def changed(stage: str, module: str, change: Change) -> tuple[ProfileWire, Names]:
    wire, names = profile_at(stage)
    return edited(wire, lambda m: change(m[module]["data"]["segments"][0])), names


def first_segment(wire: ProfileWire, module: str) -> Any:
    data: Any = wire.modules[module]["data"]
    return data["segments"][0]


def firewall(wire_names: tuple[ProfileWire, Names]) -> object:
    return readable(FIREWALL.get(*wire_names)).get(GLOBAL_SEGMENT)


def policy(wire_names: tuple[ProfileWire, Names]) -> object:
    return readable(BUSINESS_POLICY.get(*wire_names)).get(GLOBAL_SEGMENT)


def rule(segment: Any, name: str) -> Any:
    return next(r for r in segment["outbound"] if r["name"] == name)


def policy_rule(segment: Any, name: str) -> Any:
    return next(r for r in segment["rules"] if r["name"] == name)


def keep_only_critical_app(segment: Any) -> None:
    segment["rules"] = [policy_rule(segment, "critical-app")]


def test_a_new_profile_reads_allow_any() -> None:
    assert firewall(profile_at("15-css-profile")) == (ALLOW_ANY,)


def test_block_x_reads_its_address_group_before_allow_any() -> None:
    wire, names = profile_at("16-rules")
    block_x = rule(first_segment(wire, "firewall"), "block-x")
    assert block_x["match"]["dip"] == "any"
    assert names.address_groups[block_x["match"]["dAddressGroup"]] == "ut1-dc-servers"
    assert firewall((wire, names)) == (BLOCK_X, ALLOW_ANY)


def test_removing_block_x_reads_allow_any_alone() -> None:
    assert firewall(profile_at("22-remove-block-x")) == (ALLOW_ANY,)


@pytest.mark.parametrize(
    ("keys", "side"), [(("dip", "dsm"), "destination"), (("sip", "ssm"), "source")]
)
def test_a_prefix_on_a_rule_for_both_ip_versions_is_unrepresentable(
    keys: tuple[str, str], side: str
) -> None:
    def change(segment: Any) -> None:
        match = rule(segment, "block-x")["match"]
        del match["dAddressGroup"]
        match.update(dict(zip(keys, ("10.1.0.0", "255.255.0.0"), strict=True)))

    assert firewall(changed("16-rules", "firewall", change)) == Unrepresentable(
        f"firewall rule 'block-x': an IPv4 prefix {side} on a rule for both IP"
        " versions, which the VCO refuses"
    )


def test_the_stored_ipv4_prefix_rule_reads_its_prefix() -> None:
    found = profile_at(
        "13-firewall-prefix-destination.1-prefix-dotted-mask", "chk-13-p", WRITE_CHECKS
    )
    assert firewall(found) == (
        FirewallRule(
            name="chk-13-x",
            match=FirewallMatch(destination=IPv4Network("10.98.0.0/16")),
            action="deny",
        ),
        ALLOW_ANY,
    )


def test_an_ipv4_only_rule_to_any_destination_is_unrepresentable() -> None:
    def change(segment: Any) -> None:
        match = rule(segment, "AllowAny")["match"]
        del match["sipV6"], match["dipV6"]
        match["ipVersion"] = "IPv4"

    assert firewall(changed("16-rules", "firewall", change)) == Unrepresentable(
        "firewall rule 'AllowAny': an IPv4-only rule reads only with an IPv4 prefix"
        " or icmp"
    )


def test_a_firewall_rule_to_an_unknown_address_group_is_unrepresentable() -> None:
    def change(segment: Any) -> None:
        rule(segment, "block-x")["match"]["dAddressGroup"] = "nope"

    assert firewall(changed("16-rules", "firewall", change)) == Unrepresentable(
        "firewall rule 'block-x': no address group has logicalId 'nope'"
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


def test_the_seeded_business_policy_reads_every_rule_in_order() -> None:
    wire, names = profile_at("16-rules")
    rules = readable(policy((wire, names)))
    assert isinstance(rules, tuple)
    by_name = {r.name: r for r in rules}
    assert [r.name for r in rules] == [
        r["name"] for r in first_segment(wire, "QOS")["rules"]
    ]
    assert by_name["critical-app"] == CRITICAL_APP
    assert by_name["Box"] == BusinessPolicyRule(
        name="Box",
        match=PolicyMatch(application="Box"),
        action=PolicyAction(
            priority="high", service_class="bulk", routes=SEEDED_ROUTES
        ),
    )
    assert by_name["Business Collaboration"] == BusinessPolicyRule(
        name="Business Collaboration",
        match=PolicyMatch(category="Business Collaboration"),
        action=PolicyAction(
            priority="high", service_class="realtime", routes=SEEDED_ROUTES
        ),
    )


def test_critical_app_reads_alone() -> None:
    wire_names = changed("16-rules", "QOS", keep_only_critical_app)
    assert BUSINESS_POLICY.get(*wire_names) == {GLOBAL_SEGMENT: (CRITICAL_APP,)}


@pytest.mark.parametrize("stage", ["08-hub-designated", "09-backhaul"])
def test_conditional_backhaul_on_every_rule_is_not_read(stage: str) -> None:
    wire, names = profile_at(stage)
    rules = first_segment(wire, "QOS")["rules"]
    assert all(
        ("allowConditionalBh" in r["action"]) == (stage == "09-backhaul") for r in rules
    )
    found = readable(policy((wire, names)))
    assert isinstance(found, tuple)
    assert len(found) == len(rules)


def test_the_policy_read_is_equal_across_conditional_backhaul() -> None:
    assert BUSINESS_POLICY.get(*profile_at("08-hub-designated")) == BUSINESS_POLICY.get(
        *profile_at("09-backhaul")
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


def test_deleting_box_reads_the_other_seeded_rules_unchanged() -> None:
    before = readable(policy(profile_at("26-delete-address-group")))
    after = readable(policy(profile_at("27-delete-box-rule")))
    assert isinstance(before, tuple)
    assert after == tuple(r for r in before if r.name != "Box")


def test_the_hub_profile_reads_its_seeded_rules() -> None:
    rules = readable(policy(profile_at("02-hub-profile-created", "ut1-hub")))
    assert isinstance(rules, tuple)
    assert len(rules) == 22


def test_a_route_policy_outside_the_map_is_unrepresentable() -> None:
    def change(segment: Any) -> None:
        keep_only_critical_app(segment)
        segment["rules"][0]["action"]["edge2EdgeRouteAction"]["routePolicy"] = "direct"

    assert policy(changed("16-rules", "QOS", change)) == Unrepresentable(
        "business policy rule 'critical-app' edge2EdgeRouteAction:"
        ' routePolicy is "direct"'
    )


def test_a_category_beside_another_application_is_unrepresentable() -> None:
    def change(segment: Any) -> None:
        keep_only_critical_app(segment)
        segment["rules"][0]["match"]["classid"] = 19

    assert policy(changed("16-rules", "QOS", change)) == Unrepresentable(
        "business policy rule 'critical-app': give an application or a category,"
        " not both"
    )


def test_an_unknown_category_is_unrepresentable() -> None:
    def change(segment: Any) -> None:
        keep_only_critical_app(segment)
        segment["rules"][0]["match"]["classid"] = 99

    assert policy(changed("16-rules", "QOS", change)) == Unrepresentable(
        "business policy rule 'critical-app': no application category has ID 99"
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
        match = segment["rules"][0]["match"]
        match.update(dip="10.1.0.0", dsm="255.255.0.0", ipVersion="IPv4")
        for key in ("dipV6", "sipV6", "dip_prenat_enabledV6", "sip_prenat_enabledV6"):
            match.pop(key, None)
        segment["rules"][0]["action"].pop("natV6", None)

    assert policy(changed("16-rules", "QOS", change)) == (
        CRITICAL_APP.model_copy(
            update={
                "match": PolicyMatch(
                    application="Salesforce",
                    destination=IPv4Network("10.1.0.0/16"),
                    ip_version="ipv4",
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


def test_a_policy_rule_matching_an_unknown_service_group_is_unrepresentable() -> None:
    def change(segment: Any) -> None:
        keep_only_critical_app(segment)
        segment["rules"][0]["match"]["dPortGroup"] = "web-ports"

    assert policy(changed("16-rules", "QOS", change)) == Unrepresentable(
        "business policy rule 'critical-app': no service group has logicalId"
        " 'web-ports'"
    )


def test_the_default_rules_alone_read_as_no_policy() -> None:
    def change(segment: Any) -> None:
        segment["rules"] = []

    assert len(first_segment(profile_at("16-rules")[0], "QOS")["defaults"]) == 4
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
    def twice(modules: Any) -> None:
        segments = modules["firewall"]["data"]["segments"]
        segments.append(copy.deepcopy(segments[0]))

    wire, names = profile_at("16-rules")
    assert FIREWALL.get(edited(wire, twice), names) == {
        GLOBAL_SEGMENT: Unrepresentable(
            "segment 'Global Segment': listed twice in firewall"
        )
    }


def test_a_repeated_vpn_segment_holds_the_policy_as_repeated() -> None:
    wire_names = changed("16-rules", "QOS", keep_only_critical_app)
    data: Any = wire_names[0].modules["deviceSettings"]["data"]
    segments = data["segments"]
    segments.append(copy.deepcopy(segments[0]))
    assert policy(wire_names) == Unrepresentable(
        "segment 'Global Segment': listed twice in device settings"
    )


def test_a_policy_segment_without_a_name_holds_the_policy() -> None:
    def unnamed(segment: Any) -> None:
        del segment["segment"]["name"]

    assert BUSINESS_POLICY.get(*changed("16-rules", "QOS", unnamed)) == (
        Unrepresentable("business policy: a segment entry has no segment name")
    )


def test_a_firewall_segment_without_a_name_holds_every_segment() -> None:
    def unnamed(segment: Any) -> None:
        del segment["segment"]["name"]

    wire, names = changed("16-rules", "firewall", unnamed)
    assert read_profile(wire, names).held == {
        ("segments",): "firewall: a segment entry has no segment name"
    }


def stepped(name: str, change: Change | None = None) -> object:
    def step(modules: Any) -> None:
        modules["QOS"]["data"] = rule_step(name)
        if change is not None:
            change(modules["QOS"]["data"]["segments"][0])

    wire, names = profile_at("30-default-rules-saved")
    return policy((edited(wire, step), names))


def rules_of(found: object) -> dict[str, BusinessPolicyRule]:
    assert isinstance(found, tuple)
    return {r.name: r for r in readable(found)}


def with_action(rule: BusinessPolicyRule, **update: object) -> BusinessPolicyRule:
    return rule.model_copy(update={"action": rule.action.model_copy(update=update)})


def changed_rules(before: str, after: str) -> dict[str, BusinessPolicyRule]:
    old, new = rules_of(stepped(before)), rules_of(stepped(after))
    assert list(old) == list(new)
    return {name: rule for name, rule in new.items() if old[name] != rule}


def steering(mode: str, **rest: object) -> Steering:
    return Steering.model_validate(
        {"mode": mode, "transport_group": "public-wired"} | rest
    )


CRITICAL_STEPS: Final[dict[str, dict[str, object]]] = {
    "01-direct": {"routes": PolicyRoutes(internet="direct", edges="auto", nsds="auto")},
    "02-backhaul": {
        "scope": "internet",
        "routes": PolicyRoutes(internet="backhaul", edges="auto", nsds="auto"),
        "backhaul_hubs": ("ut1-hub-1",),
    },
    "03-multipath": {"scope": "internet", "routes": UI_ROUTES},
    "04-steer-public-wired-preferred": {"scope": "internet", "steering": PUBLIC_WIRED},
    "05-steer-preferred-ec": {
        "scope": "internet",
        "steering": steering("error-correction", loss_pct=Decimal("4.00")),
    },
    "06-steer-mandatory": {"scope": "internet", "steering": steering("mandatory")},
    "07-steer-available-and-bc-rt-ec": {
        "scope": "internet",
        "steering": steering("available"),
    },
    "08-steer-interface": {
        "scope": "internet",
        "steering": Steering(mode="available", port="GE3"),
    },
    "09-scope-edge": {
        "scope": "edge",
        "routes": PolicyRoutes(nsds="auto"),
        "steering": Steering(mode="available", port="GE3"),
    },
}
STEPS: Final = ("00-baseline", *CRITICAL_STEPS)


@pytest.mark.parametrize(
    ("before", "after"), list(itertools.pairwise(STEPS)), ids=STEPS[1:]
)
def test_each_rule_step_reads_its_change_and_nothing_else(
    before: str, after: str
) -> None:
    found = changed_rules(before, after)
    expected = {"critical-app": with_action(CRITICAL_APP, **CRITICAL_STEPS[after])}
    if after == "07-steer-available-and-bc-rt-ec":
        expected["Business Collaboration"] = with_action(
            BUSINESS_COLLABORATION, steering=CORRECTING
        )
    assert found == expected


def test_realtime_error_correction_reads_jitter_and_loss() -> None:
    rule = rules_of(stepped("07-steer-available-and-bc-rt-ec"))[
        "Business Collaboration"
    ]
    assert rule.action.steering == steering(
        "error-correction", loss_pct=Decimal("2.00"), jitter_ms=15
    )


def test_an_edited_rule_reads_as_saved_beyond_its_steering() -> None:
    before = rules_of(stepped("06-steer-mandatory"))["Business Collaboration"]
    after = rules_of(stepped("07-steer-available-and-bc-rt-ec"))[
        "Business Collaboration"
    ]
    assert with_action(after, steering=Steering()) == before


@pytest.mark.parametrize("step", ["10-scope-nsd-gateway", "11-scope-nsd-edge"])
def test_a_non_sd_wan_destination_scope_is_unrepresentable(step: str) -> None:
    assert stepped(step) == NSD_SCOPE


def test_restoring_critical_app_reads_the_default_routes() -> None:
    restored = with_action(CRITICAL_APP, routes=PolicyRoutes())
    assert changed_rules("00-baseline", "12-restored") == {
        "critical-app": restored,
        "Business Collaboration": with_action(
            BUSINESS_COLLABORATION, steering=CORRECTING
        ),
    }
    step: Any = rule_step("12-restored")
    assert step["segments"][0]["rules"][0]["match"]["classid"] == 4


def test_a_saved_seeded_rule_reads_as_seeded() -> None:
    before = rules_of(policy(profile_at("28-default-rules-undeletable")))["Skype"]
    after = rules_of(policy(profile_at("29-seeded-rules-saved")))["Skype"]
    assert (
        before
        == after
        == BusinessPolicyRule(
            name="Skype",
            match=PolicyMatch(application="Skype"),
            action=PolicyAction(
                priority="low",
                routes=PolicyRoutes(internet="direct", nsds="multi-path"),
            ),
        )
    )


def defaults(wire_names: tuple[ProfileWire, Names]) -> object:
    return readable(DEFAULT_RULE_ACTIONS.get(*wire_names)).get(GLOBAL_SEGMENT)


def test_saved_default_rules_read_as_seeded() -> None:
    seeded = defaults(profile_at("29-seeded-rules-saved"))
    assert seeded == defaults(profile_at("30-default-rules-saved"))
    realtime = {"priority": "high", "service_class": "realtime"}
    normal: dict[str, object] = {"priority": "normal"}
    assert seeded == {
        "Default-Internet-UDP": DefaultRuleAction.model_validate(
            {**realtime, "routes": {"edges": "auto", "nsds": "auto"}}
        ),
        "Default-Internet-Other": DefaultRuleAction.model_validate(
            {
                **normal,
                "routes": {"internet": "direct", "edges": "auto", "nsds": "auto"},
            }
        ),
        "Default-Any-UDP": DefaultRuleAction.model_validate(
            {**realtime, "routes": {"nsds": "auto"}}
        ),
        "Default-Any-Other": DefaultRuleAction.model_validate(
            {**normal, "routes": {"nsds": "auto"}}
        ),
    }


def with_ipv6_match(destination: str) -> Change:
    def change(segment: Any) -> None:
        for row in segment["defaults"]:
            row["match"] |= {
                "ipVersion": "IPv4v6",
                "sipV6": "any",
                "dipV6": destination,
            }

    return change


@pytest.mark.parametrize("step", ["29-seeded-rules-saved", "30-default-rules-saved"])
def test_default_rules_that_state_any_ipv6_address_read_the_same(step: str) -> None:
    stated = changed(step, "QOS", with_ipv6_match("any"))
    assert defaults(stated) == defaults(profile_at(step))


def test_a_default_rule_for_one_ipv6_address_holds_the_default_rules() -> None:
    assert DEFAULT_RULE_ACTIONS.get(
        *changed("30-default-rules-saved", "QOS", with_ipv6_match("2001:db8::1"))
    ) == {
        GLOBAL_SEGMENT: Unrepresentable(
            "default rule 'Default-Internet-UDP' match:"
            ' dipV6 is "2001:db8::1", not "any"'
        )
    }


def test_a_default_rule_with_another_match_holds_the_default_rules() -> None:
    assert DEFAULT_RULE_ACTIONS.get(
        *changed("30-default-rules-saved", "QOS", unreadable_default_rule)
    ) == {
        GLOBAL_SEGMENT: Unrepresentable(
            "default rule 'Default-Any-UDP' match: proto is 6, not 17"
        )
    }


def test_a_default_rule_with_another_scope_holds_the_default_rules() -> None:
    def change(segment: Any) -> None:
        default_rule(segment, "Default-Internet-UDP")["action"]["routeType"] = (
            "edge2Any"
        )

    assert DEFAULT_RULE_ACTIONS.get(
        *changed("30-default-rules-saved", "QOS", change)
    ) == {
        GLOBAL_SEGMENT: Unrepresentable(
            "default rule 'Default-Internet-UDP' action:"
            ' routeType is "edge2Any", not "edge2Cloud"'
        )
    }


def test_a_missing_default_rule_holds_the_default_rules() -> None:
    def change(segment: Any) -> None:
        segment["defaults"] = segment["defaults"][:3]

    assert DEFAULT_RULE_ACTIONS.get(
        *changed("30-default-rules-saved", "QOS", change)
    ) == {
        GLOBAL_SEGMENT: Unrepresentable(
            'default rules: the segment has ["Default-Internet-UDP",'
            '"Default-Internet-Other","Default-Any-UDP"]'
        )
    }


def test_route_actions_steering_differently_are_unrepresentable() -> None:
    def change(segment: Any) -> None:
        action = policy_rule(segment, "critical-app")["action"]
        action["edge2CloudRouteAction"]["linkPolicy"] = "preferred"

    assert stepped("00-baseline", change) == Unrepresentable(
        "business policy rule 'critical-app': the route actions steer differently:"
        ' {"edge2CloudRouteAction":["preferred","ALL","auto","auto",-1],'
        '"edge2DataCenterRouteAction":["auto","ALL","auto","auto",-1],'
        '"edge2EdgeRouteAction":["auto","ALL","auto","auto",-1]}'
    )


def test_steering_stored_without_a_target_is_unrepresentable() -> None:
    def change(segment: Any) -> None:
        for route in ROUTE_ACTIONS:
            action = policy_rule(segment, "critical-app")["action"]
            action[route]["linkPolicy"] = "preferred"

    assert stepped("00-baseline", change) == Unrepresentable(
        "business policy rule 'critical-app': mode: preferred steers to a target;"
        " give a transport_group or a port"
    )


def to_subinterface(number: int, port: str = "GE3") -> Change:
    def change(segment: Any) -> None:
        action = policy_rule(segment, "critical-app")["action"]
        action["edge2CloudRouteAction"]["routePolicy"] = "direct"
        for route in ROUTE_ACTIONS:
            action[route] |= {
                "linkPolicy": "fixed",
                "interface": port,
                "wanlink": port,
                "subinterfaceId": number,
                "linkOuterDscpTag": None,
            }

    return change


def test_a_subinterface_reads_as_part_of_the_steering_target() -> None:
    rule = rules_of(stepped("00-baseline", to_subinterface(100)))["critical-app"]
    assert rule.action.steering == Steering(
        mode="mandatory", port="GE3", subinterface=100
    )


def test_a_subinterface_of_no_port_is_unrepresentable() -> None:
    assert stepped("00-baseline", to_subinterface(100, "auto")) == Unrepresentable(
        "business policy rule 'critical-app': mode: mandatory steers to a target;"
        " give a transport_group or a port; subinterface: only a port has"
        " subinterfaces; give its port"
    )


def test_a_latency_threshold_is_unrepresentable() -> None:
    def change(segment: Any) -> None:
        policy_rule(segment, "critical-app")["action"]["sla"]["latencyMs"] = "50"

    assert stepped("05-steer-preferred-ec", change) == Unrepresentable(
        'business policy rule \'critical-app\' sla: latencyMs is "50", not "0"'
    )


def test_an_ipv4_rule_with_ipv6_keys_is_unrepresentable() -> None:
    def change(segment: Any) -> None:
        policy_rule(segment, "critical-app")["match"]["ipVersion"] = "IPv4"

    assert stepped("00-baseline", change) == Unrepresentable(
        "business policy rule 'critical-app': an IPv4 rule has dipV6, sipV6,"
        " dip_prenat_enabledV6, sip_prenat_enabledV6, natV6"
    )


def test_backhaul_through_another_hub_service_is_unrepresentable() -> None:
    def change(segment: Any) -> None:
        route = policy_rule(segment, "critical-app")["action"]["edge2CloudRouteAction"]
        route["routeCfg"]["backhaulEdges"][0]["logicalId"] = "another-service"

    assert stepped("02-backhaul", change) == Unrepresentable(
        "business policy rule 'critical-app' edge2CloudRouteAction routeCfg:"
        " hub 'ut1-hub-1' is not the profile's hub service"
    )


ROUTE_ACTIONS: Final = (
    "edge2CloudRouteAction",
    "edge2EdgeRouteAction",
    "edge2DataCenterRouteAction",
)


def critical(segment: Any) -> Any:
    return policy_rule(segment, "critical-app")


@pytest.mark.parametrize("loss", ["4_0", "1e1", "+4"])
def test_a_loss_threshold_the_vco_does_not_write_is_unrepresentable(loss: str) -> None:
    def change(segment: Any) -> None:
        critical(segment)["action"]["sla"]["lossPct"] = loss

    assert stepped("05-steer-preferred-ec", change) == Unrepresentable(
        f"business policy rule 'critical-app' sla: lossPct is \"{loss}\","
        ' not written as "4.00"'
    )


@pytest.mark.parametrize("jitter", [" 15", "-3"])
def test_a_jitter_threshold_the_vco_does_not_write_is_unrepresentable(
    jitter: str,
) -> None:
    def change(segment: Any) -> None:
        policy_rule(segment, "Business Collaboration")["action"]["sla"]["jitterMs"] = (
            jitter
        )

    assert stepped("07-steer-available-and-bc-rt-ec", change) == Unrepresentable(
        f"business policy rule 'Business Collaboration' sla: jitterMs is \"{jitter}\","
        ' not written as "15"'
    )


def test_a_whole_zero_loss_off_error_correction_reads_as_none() -> None:
    def change(segment: Any) -> None:
        critical(segment)["action"]["sla"]["lossPct"] = "0"

    assert stepped("00-baseline", change) == stepped("00-baseline")


def test_route_actions_with_different_dscp_tags_are_unrepresentable() -> None:
    def change(segment: Any) -> None:
        critical(segment)["action"]["edge2EdgeRouteAction"]["linkOuterDscpTag"] = None

    assert stepped("00-baseline", change) == Unrepresentable(
        "business policy rule 'critical-app': the route actions' DSCP tags differ:"
        ' {"edge2CloudRouteAction":"CS0","edge2DataCenterRouteAction":"CS0",'
        '"edge2EdgeRouteAction":null}'
    )


def test_an_ipv6_rule_is_unrepresentable() -> None:
    def change(segment: Any) -> None:
        critical(segment)["match"]["ipVersion"] = "IPv6"

    assert stepped("00-baseline", change) == Unrepresentable(
        "business policy rule 'critical-app' match: ipVersion is \"IPv6\""
    )


def test_a_transport_group_under_auto_steering_is_unrepresentable() -> None:
    def change(segment: Any) -> None:
        for key in ROUTE_ACTIONS:
            critical(segment)["action"][key]["serviceGroup"] = "PUBLIC_WIRED"

    assert stepped("00-baseline", change) == Unrepresentable(
        "business policy rule 'critical-app': transport_group: mode auto steers to"
        " no target; drop transport_group"
    )


def test_a_category_id_of_true_is_unrepresentable() -> None:
    def change(segment: Any) -> None:
        policy_rule(segment, "Business Collaboration")["match"]["classid"] = True

    assert stepped("00-baseline", change) == Unrepresentable(
        "business policy rule 'Business Collaboration' match: classid is true,"
        " not an ID"
    )


def test_a_backhaul_hub_listed_twice_is_unrepresentable() -> None:
    def change(segment: Any) -> None:
        route = critical(segment)["action"]["edge2CloudRouteAction"]
        hubs = route["routeCfg"]["backhaulEdges"]
        hubs.append(copy.deepcopy(hubs[0]))

    assert stepped("02-backhaul", change) == Unrepresentable(
        "business policy rule 'critical-app': backhaul_hubs: name 'ut1-hub-1' is used"
        " more than once; give each its own"
    )


def test_one_route_action_with_an_object_dscp_tag_is_unrepresentable() -> None:
    def change(segment: Any) -> None:
        critical(segment)["action"]["edge2EdgeRouteAction"]["linkOuterDscpTag"] = {}

    assert stepped("00-baseline", change) == Unrepresentable(
        "business policy rule 'critical-app': the route actions' DSCP tags differ:"
        ' {"edge2CloudRouteAction":"CS0","edge2DataCenterRouteAction":"CS0",'
        '"edge2EdgeRouteAction":{}}'
    )


def test_route_actions_with_a_list_dscp_tag_are_unrepresentable() -> None:
    def change(segment: Any) -> None:
        for key in ROUTE_ACTIONS:
            critical(segment)["action"][key]["linkOuterDscpTag"] = []

    assert stepped("00-baseline", change) == Unrepresentable(
        "business policy rule 'critical-app': linkOuterDscpTag is []"
    )


def test_a_jitter_threshold_with_a_leading_zero_is_unrepresentable() -> None:
    def change(segment: Any) -> None:
        policy_rule(segment, "Business Collaboration")["action"]["sla"]["jitterMs"] = (
            "015"
        )

    assert stepped("07-steer-available-and-bc-rt-ec", change) == Unrepresentable(
        "business policy rule 'Business Collaboration' sla: jitterMs is \"015\","
        ' not written as "15"'
    )


def test_the_wire_tables_name_every_value_the_model_allows() -> None:
    def values(alias: TypeAliasType) -> set[object]:
        return set(get_args(alias.__value__))

    assert set(SERVICE_CLASSES.values()) == values(ServiceClass)
    assert set(PRIORITIES.values()) == values(Priority)
    assert set(SCOPES.values()) == values(Scope)
    assert set(INTERNET_ROUTES.values()) == values(InternetRoute)
    assert set(EDGE_ROUTES.values()) == values(EdgeRoute)
    assert set(NSD_ROUTES.values()) == values(NsdRoute)
    assert set(LINK_POLICIES.values()) == values(SteeringMode)
    assert {g for g in SERVICE_GROUPS.values() if g} == values(TransportGroup)


def test_default_rule_tables_agree() -> None:
    assert get_args(DefaultRuleName.__value__) == DEFAULT_RULES
    assert set(DEFAULT_PROTOCOLS) == set(DEFAULT_RULES)


def test_a_refused_action_is_reported_before_an_unreadable_match() -> None:
    edited: list[str] = []

    def edit(segment: Any) -> None:
        rule = next(
            r
            for r in segment["rules"]
            if r["action"]["edge2CloudRouteAction"]["linkPolicy"] == "preferredCorrect"
        )
        rule["action"]["QoS"]["type"] = "bulk"
        rule["match"]["appid"] = "x"
        edited.append(rule["name"])

    found = stepped("05-steer-preferred-ec", edit)
    assert found == Unrepresentable(
        f"business policy rule {edited[0]!r}:"
        " steering.mode: bulk traffic cannot use error-correction"
    )


UNCAPTURED_GROUPS: Final = {
    "pub-wireless": "public-wireless",
    "priv-wired": "private-wired",
}


@pytest.mark.parametrize(("name", "group"), list(UNCAPTURED_GROUPS.items()))
def test_the_uncaptured_transport_groups_read_by_their_wire_names(
    name: str, group: str
) -> None:
    rule = rules_of(policy(profile_at("38-transport-groups")))[name]
    assert rule.action.steering.transport_group == group
    assert rule.action.steering.mode == "mandatory"


@pytest.mark.parametrize("name", list(UNCAPTURED_GROUPS))
def test_a_business_policy_rule_matching_any_traffic_reads(name: str) -> None:
    rule = rules_of(policy(profile_at("38-transport-groups")))[name]
    assert rule.match == PolicyMatch()


@pytest.mark.parametrize("data", [{}, None])
def test_a_module_without_data_keeps_no_group_reference(data: Json) -> None:
    module: dict[str, Json] = {
        "data": data,
        "refs": {ADDRESS_GROUP_REF: {"logicalId": "group-1"}},
    }
    drop_unused_group_refs(module)
    assert module == {"data": data, "refs": None}
