import copy
from ipaddress import IPv4Network
from typing import Any, Final

import pytest
from lab_stages import edited, profile_at, readable, snapshot
from put_context import desired_at
from pyvelo.config.bindings.business_policy_get import (
    BUSINESS_POLICY,
    DEFAULT_RULE_ACTIONS,
    IPV6_KEYS,
)
from pyvelo.config.bindings.desired import PutError
from pyvelo.config.bindings.module_writes import put_source
from pyvelo.config.bindings.puts import (
    BUSINESS_POLICY_PUT,
    DEFAULT_RULE_ACTIONS_PUT,
    FIREWALL_PUT,
    PROFILE_SEGMENT_PUTS,
)
from pyvelo.config.bindings.rules_get import DESTINATION_KEYS
from pyvelo.config.model import Profile, ResourceKey
from pyvelo.config.model.common import GLOBAL_SEGMENT
from pyvelo.config.model.policy import (
    BusinessPolicyRule,
    DefaultRuleAction,
    DefaultRuleName,
    PolicyAction,
    PolicyMatch,
)
from pyvelo.config.model.rule_match import GroupRef
from pyvelo.config.read import read_snapshot
from pyvelo.config.snapshot import ProfileWire
from templates_at import key_paths

NEW_RULE: Final = BusinessPolicyRule(
    name="r1",
    match=PolicyMatch(application="Skype"),
    action=PolicyAction(priority="low"),
)


def segment(wire: ProfileWire) -> Any:
    data: Any = wire.modules["QOS"]["data"]
    return data["segments"][0]


def rules(wire: ProfileWire) -> list[Any]:
    return segment(wire)["rules"]


def defaults(wire: ProfileWire) -> list[Any]:
    return segment(wire)["defaults"]


def row(found: list[Any], name: str) -> Any:
    return next(r for r in found if r["name"] == name)


def reading(stage: str) -> tuple[BusinessPolicyRule, ...]:
    wire, names = profile_at(stage)
    return readable(readable(BUSINESS_POLICY.get(wire, names))[GLOBAL_SEGMENT])


def default_reading(stage: str) -> dict[DefaultRuleName, DefaultRuleAction]:
    wire, names = profile_at(stage)
    return readable(readable(DEFAULT_RULE_ACTIONS.get(wire, names))[GLOBAL_SEGMENT])


def put(stage: str, value: tuple[BusinessPolicyRule, ...]) -> ProfileWire:
    return BUSINESS_POLICY_PUT.put(
        profile_at(stage)[0], {GLOBAL_SEGMENT: value}, desired_at(stage)
    )


def put_defaults(stage: str, value: Any) -> ProfileWire:
    return DEFAULT_RULE_ACTIONS_PUT.put(
        profile_at(stage)[0], {GLOBAL_SEGMENT: value}, desired_at(stage)
    )


def test_policy_puts_follow_firewall() -> None:
    assert PROFILE_SEGMENT_PUTS[2:] == (
        FIREWALL_PUT,
        BUSINESS_POLICY_PUT,
        DEFAULT_RULE_ACTIONS_PUT,
    )


def test_a_new_rule_has_no_logical_id() -> None:
    stage = "30-default-rules-saved"
    found = row(rules(put(stage, (*reading(stage), NEW_RULE))), "r1")
    assert "ruleLogicalId" not in found


def test_reordering_rules_keeps_each_row() -> None:
    stage = "31-network-service"
    before = rules(profile_at(stage)[0])
    after = rules(put(stage, tuple(reversed(reading(stage)))))
    assert after == list(reversed(before))


def test_default_rows_are_never_added_or_removed() -> None:
    stage = "30-default-rules-saved"
    current = default_reading(stage)
    changed = {
        name: action.model_copy(update={"priority": "low"})
        for name, action in list(current.items())[:2]
    }
    after = defaults(put_defaults(stage, changed))
    before = defaults(profile_at(stage)[0])
    assert [r["name"] for r in after] == [r["name"] for r in before]


def test_unset_default_rules_are_left_alone() -> None:
    stage = "30-default-rules-saved"
    wire = profile_at(stage)[0]
    found = read_snapshot(snapshot(stage))[ResourceKey("Profile", "ut1-spoke")].value
    assert isinstance(found, Profile)
    assert found.segments[GLOBAL_SEGMENT].default_rules is not None
    unset = found.segments[GLOBAL_SEGMENT].model_copy(update={"default_rules": None})
    value = found.model_copy(update={"segments": {GLOBAL_SEGMENT: unset}})
    written = put_source(wire, "QOS", value, desired_at(stage))
    assert written.modules["QOS"] == wire.modules["QOS"]


def test_a_default_rule_the_segment_lacks_is_a_put_error() -> None:
    stage = "30-default-rules-saved"
    wire = profile_at(stage)[0]

    def drop_first(modules: Any) -> None:
        del modules["QOS"]["data"]["segments"][0]["defaults"][0]

    missing = defaults(wire)[0]["name"]
    with pytest.raises(PutError, match=missing):
        DEFAULT_RULE_ACTIONS_PUT.put(
            edited(wire, drop_first),
            {GLOBAL_SEGMENT: default_reading(stage)},
            desired_at(stage),
        )


def test_a_category_rule_writes_its_class_id() -> None:
    stage = "30-default-rules-saved"
    rule = NEW_RULE.model_copy(update={"match": PolicyMatch(category="Web")})
    found = row(rules(put(stage, (rule,))), "r1")
    assert found["match"]["appid"] == -1
    assert found["match"]["classid"] == desired_at(stage).category("Web")


def test_an_ipv4_rule_drops_the_v6_keys() -> None:
    stage = "30-default-rules-saved"
    rule = NEW_RULE.model_copy(
        update={
            "match": PolicyMatch(
                destination=IPv4Network("10.1.0.0/16"), ip_version="ipv4"
            )
        }
    )
    found = row(rules(put(stage, (rule,))), "r1")
    assert found["match"]["ipVersion"] == "IPv4"
    assert [k for k in IPV6_KEYS if k in found["match"]] == []
    assert "natV6" not in found["action"]


def test_a_new_rule_under_conditional_backhaul_carries_the_flag() -> None:
    stage = "20-spoke1-css-automation"
    found = row(rules(put(stage, (NEW_RULE,))), "r1")
    assert found["action"]["allowConditionalBh"] is True


def test_a_changed_rule_action_takes_the_ui_key_set() -> None:
    stage, saved = "30-default-rules-saved", "31-network-service"
    collaboration = next(
        r for r in reading(saved) if r.name == "Business Collaboration"
    )
    value = tuple(
        collaboration if r.name == collaboration.name else r for r in reading(stage)
    )
    found = row(rules(put(stage, value)), collaboration.name)
    before = row(rules(profile_at(stage)[0]), collaboration.name)
    assert (
        found["action"]
        == row(rules(profile_at(saved)[0]), collaboration.name)["action"]
    )
    assert found["match"].keys() == before["match"].keys()


def test_unchanged_seeded_rules_stay_byte_for_byte() -> None:
    stage = "28-default-rules-undeletable"
    skype = row(rules(put(stage, reading(stage))), "Skype")
    assert skype == row(rules(profile_at(stage)[0]), "Skype")
    assert "routePolicy" in skype["action"]
    assert "nat" not in skype["action"]


def test_a_changed_default_action_takes_the_ui_key_set() -> None:
    stage, saved = "29-seeded-rules-saved", "30-default-rules-saved"
    current = default_reading(stage)
    other = current["Default-Any-Other"]
    changed = current | {
        "Default-Any-Other": other.model_copy(
            update={"priority": "low" if other.priority != "low" else "high"}
        )
    }
    after = defaults(put_defaults(stage, changed))
    before = defaults(profile_at(stage)[0])
    expected = row(defaults(profile_at(saved)[0]), "Default-Any-Other")["action"]
    assert key_paths(row(after, "Default-Any-Other")["action"]) == key_paths(expected)
    assert [r for r in after if r["name"] != "Default-Any-Other"] == [
        r for r in before if r["name"] != "Default-Any-Other"
    ]


def test_a_changed_application_rule_writes_its_own_category_a_new_one_none() -> None:
    stage = "30-default-rules-saved"
    current = reading(stage)
    critical = current[0].model_copy(
        update={"action": current[0].action.model_copy(update={"priority": "low"})}
    )
    found = rules(put(stage, (critical, *current[1:], NEW_RULE)))
    ctx = desired_at(stage)
    own = ctx.application_categories[ctx.application("Salesforce")]
    assert row(found, critical.name)["match"]["classid"] == own
    assert row(found, "r1")["match"]["classid"] == -1


def test_a_put_refuses_another_segments_unknown_group() -> None:
    stage = "16-rules"
    wire = profile_at(stage)[0]
    value = {GLOBAL_SEGMENT: reading(stage)}

    def change(modules: Any) -> None:
        segments = modules["QOS"]["data"]["segments"]
        other = copy.deepcopy(segments[0])
        other["segment"] = {"name": "Other", "segmentId": 1, "type": "REGULAR"}
        other["rules"][0]["match"]["dAddressGroup"] = "00000000-dead"
        segments.append(other)

    with pytest.raises(
        PutError, match="no address group has logicalId '00000000-dead'"
    ):
        BUSINESS_POLICY_PUT.put(edited(wire, change), value, desired_at(stage))


def test_changing_only_the_action_keeps_a_group_rules_match() -> None:
    stage = "20-spoke1-css-automation"
    ctx = desired_at(stage)
    group = ctx.address_groups["ut1-dc-servers"]["logicalId"]

    def change(modules: Any) -> None:
        row(modules["QOS"]["data"]["segments"][0]["rules"], "Box")["match"] |= {
            "dAddressGroup": group
        }

    wire = edited(profile_at(stage)[0], change)
    current = readable(
        readable(BUSINESS_POLICY.get(wire, profile_at(stage)[1]))[GLOBAL_SEGMENT]
    )
    box = next(r for r in current if r.name == "Box")
    assert box.match.destination is not None
    lowered = box.model_copy(
        update={"action": box.action.model_copy(update={"priority": "low"})}
    )
    value = tuple(lowered if r.name == "Box" else r for r in current)
    written = BUSINESS_POLICY_PUT.put(wire, {GLOBAL_SEGMENT: value}, ctx)
    after, before = (
        row(rules(written), "Box")["match"],
        row(rules(wire), "Box")["match"],
    )
    assert {k: after.get(k) for k in DESTINATION_KEYS} == {
        k: before.get(k) for k in DESTINATION_KEYS
    }


def test_removing_a_rule_drops_only_its_row() -> None:
    stage = "31-network-service"
    wire = profile_at(stage)[0]
    first, *kept = reading(stage)
    written = put(stage, tuple(kept))
    assert kept
    assert rules(wire)[0]["name"] == first.name
    assert rules(written) == rules(wire)[1:]
    assert defaults(written) == defaults(wire)


@pytest.mark.parametrize(
    ("match", "unwritten"),
    [
        (PolicyMatch(application="Skype", protocol="udp"), "protocol"),
        (
            PolicyMatch(destination=GroupRef(service_group="web")),
            "destination.service_group",
        ),
    ],
)
def test_a_match_field_the_put_cannot_write_is_refused(
    match: PolicyMatch, unwritten: str
) -> None:
    unwritable = NEW_RULE.model_copy(update={"match": match})
    with pytest.raises(PutError, match=f"'r1': {unwritten} cannot be written yet"):
        put("30-default-rules-saved", (unwritable,))
