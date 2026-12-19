import copy
import dataclasses
from ipaddress import IPv4Network
from typing import Any, Final

import pytest
from fill_helpers import fill
from lab_stages import WRITE_CHECKS, edited, profile_at, readable, snapshot
from put_context import desired_at, names_at
from pyvelo.config.bindings.desired import PutError
from pyvelo.config.bindings.firewall_get import FIREWALL
from pyvelo.config.bindings.firewall_put import put_creation_settings
from pyvelo.config.bindings.helpers import module_refs
from pyvelo.config.bindings.puts import (
    ADDRESS_GROUP_DOMAINS_PUT,
    ADDRESS_GROUP_PREFIXES_PUT,
    ADDRESS_GROUP_PUTS,
    CLOUD_SECURITY_PUT,
    FIREWALL_PUT,
    PROFILE_SEGMENT_PUTS,
)
from pyvelo.config.model.common import GLOBAL_SEGMENT
from pyvelo.config.model.profile import Endpoint, FirewallMatch, FirewallRule, GroupRef
from pyvelo.config.snapshot import ProfileWire
from pyvelo.wire.fills import blocks_added
from wire_approx import differences

GROUP_REF: Final = "objectGroup:addressGroup"
RULE_LISTS: Final = ("segments", "inbound", "inboundV6")
GROUP: Final = "ut1-dc-servers"
V6_LISTED: Final = ("ssh", "snmp", "localUi")
PREFIX_CHECK: Final = "13-firewall-prefix-destination"
CREATE_CHECK: Final = "07-firewall-on-create.0-setup"
ALLOW_ANY: Final = FirewallRule(name="AllowAny", match=FirewallMatch(), action="allow")
BLOCK_X: Final = FirewallRule(
    name="block-x",
    match=FirewallMatch(destination=GroupRef(address_group=GROUP)),
    action="deny",
)


def spoke(stage: str) -> ProfileWire:
    return profile_at(stage)[0]


def checked(stage: str, name: str) -> ProfileWire:
    return profile_at(stage, name, WRITE_CHECKS)[0]


def firewall(wire: ProfileWire) -> Any:
    return wire.modules["firewall"]


def rule(wire: ProfileWire, name: str) -> Any:
    rows = firewall(wire)["data"]["segments"][0]["outbound"]
    return next(r for r in rows if r["name"] == name)


def settings(wire: ProfileWire) -> dict[str, Any]:
    data = firewall(wire)["data"]
    return {k: v for k, v in data.items() if k not in RULE_LISTS}


def rule_group(wire: ProfileWire) -> str:
    rows = firewall(wire)["data"]["segments"][0]["outbound"]
    return next(r for r in rows if r["match"].get("dAddressGroup"))["match"][
        "dAddressGroup"
    ]


def new_rule(destination: Endpoint | None = None) -> FirewallRule:
    return FirewallRule(
        name="r1", match=FirewallMatch(destination=destination), action="deny"
    )


def put(wire: ProfileWire, rules: tuple[FirewallRule, ...], stage: str) -> ProfileWire:
    return FIREWALL_PUT.put(wire, {GLOBAL_SEGMENT: rules}, desired_at(stage))


def test_firewall_is_put_after_cloud_security() -> None:
    assert PROFILE_SEGMENT_PUTS[1:3] == (CLOUD_SECURITY_PUT, FIREWALL_PUT)
    assert ADDRESS_GROUP_PUTS == (ADDRESS_GROUP_PREFIXES_PUT, ADDRESS_GROUP_DOMAINS_PUT)


def test_editing_one_rule_keeps_the_others_rows() -> None:
    stage = "20-spoke1-css-automation"
    wire = spoke(stage)
    allowed = BLOCK_X.model_copy(update={"action": "allow"})
    written = put(wire, (allowed, ALLOW_ANY), stage)
    assert rule(written, "AllowAny") == rule(wire, "AllowAny")
    assert rule(written, "block-x")["action"] == {"allow_or_deny": "allow"}


def test_a_new_rule_has_no_logical_id() -> None:
    stage = "15-css-profile"
    written = put(spoke(stage), (new_rule(), ALLOW_ANY), stage)
    assert "ruleLogicalId" not in rule(written, "r1")


def test_a_new_any_rule_writes_the_ui_mask() -> None:
    stage = "15-css-profile"
    match = rule(put(spoke(stage), (new_rule(), ALLOW_ANY), stage), "r1")["match"]
    assert (match["dip"], match["dsm"]) == ("any", "255.255.255.255")
    assert "dAddressGroup" not in match


def test_a_seeded_any_rule_keeps_its_mask() -> None:
    stage = "22-remove-block-x"
    denied = ALLOW_ANY.model_copy(update={"action": "deny"})
    match = rule(put(spoke(stage), (denied,), stage), "AllowAny")["match"]
    assert match["dsm"] == "any"


def test_prefix_destination_writes_the_stored_mask() -> None:
    setup, stored = f"{PREFIX_CHECK}.0-setup", f"{PREFIX_CHECK}.1-prefix-dotted-mask"
    prefix_rule = FirewallRule(
        name="chk-13-x",
        match=FirewallMatch(destination=IPv4Network("10.98.0.0/16")),
        action="deny",
    )
    written = FIREWALL_PUT.put(
        checked(setup, "chk-13-p"),
        {GLOBAL_SEGMENT: (prefix_rule, ALLOW_ANY)},
        desired_at(setup, WRITE_CHECKS),
    )
    keys = ("dip", "dsm", "ipVersion", "sipV6", "dipV6", "dAddressGroup")
    found = rule(written, "chk-13-x")["match"]
    expected = rule(checked(stored, "chk-13-p"), "chk-13-x")["match"]
    assert {k: found.get(k) for k in keys} == {k: expected.get(k) for k in keys}
    assert "dAddressGroup" not in found


def test_a_prefix_rule_made_any_takes_the_dual_stack_shape() -> None:
    stage = f"{PREFIX_CHECK}.1-prefix-dotted-mask"
    any_rule = FirewallRule(name="chk-13-x", match=FirewallMatch(), action="deny")
    written = FIREWALL_PUT.put(
        checked(stage, "chk-13-p"),
        {GLOBAL_SEGMENT: (any_rule, ALLOW_ANY)},
        desired_at(stage, WRITE_CHECKS),
    )
    match = rule(written, "chk-13-x")["match"]
    assert {k: match.get(k) for k in ("ipVersion", "sipV6", "dipV6", "dip")} == {
        "ipVersion": "IPv4v6",
        "sipV6": "any",
        "dipV6": "any",
        "dip": "any",
    }


def test_removing_the_last_group_rule_leaves_refs_null() -> None:
    stage = "20-spoke1-css-automation"
    assert firewall(put(spoke(stage), (ALLOW_ANY,), stage))["refs"] is None


def test_a_group_rule_adds_its_ref_row() -> None:
    stage = "15-css-profile"
    written = put(spoke(stage), (BLOCK_X, ALLOW_ANY), stage)
    expected = firewall(spoke("16-rules"))["refs"][GROUP_REF]
    assert differences(expected, firewall(written)["refs"][GROUP_REF]) == []


def test_address_group_put_writes_dotted_masks_in_order() -> None:
    stage = "16-rules"
    row = snapshot(stage).address_groups[GROUP]
    value = (IPv4Network("10.99.0.0/16"), IPv4Network("10.1.2.0/24"))
    written = ADDRESS_GROUP_PREFIXES_PUT.put(row, value, desired_at(stage))
    assert written["data"] == [
        {"ip": "10.1.2.0", "mask": "255.255.255.0", "rule_type": "prefix"},
        {"ip": "10.99.0.0", "mask": "255.255.0.0", "rule_type": "prefix"},
    ]
    assert {k: v for k, v in written.items() if k != "data"} == {
        k: v for k, v in row.items() if k != "data"
    }


def test_creation_settings_add_the_fill_and_keep_every_key_read() -> None:
    stage = "15-css-profile"
    wire = spoke(stage)
    written = put_creation_settings(wire, desired_at(stage))
    read, found = settings(wire), settings(written)
    assert all(
        block[:2] == ("segments", "outbound")
        for block in blocks_added("firewall", firewall(written)["data"], fill())
    )
    assert found["stateful_firewall_enabled"] is False
    assert {k: found[k] for k in read if k != "services"} == {
        k: v for k, v in read.items() if k != "services"
    }
    assert {k: found["services"][k] for k in read["services"]} == {
        k: v | {"allowSelectedIpV6": []} if k in V6_LISTED else v
        for k, v in read["services"].items()
    }
    names = names_at(stage)
    assert readable(FIREWALL.get(written, names)) == readable(FIREWALL.get(wire, names))


def test_creation_settings_on_a_cloned_profile_match_the_ui() -> None:
    wire = checked(CREATE_CHECK, "chk-7-p")
    names = names_at(CREATE_CHECK, WRITE_CHECKS)
    written = put_creation_settings(wire, desired_at(CREATE_CHECK, WRITE_CHECKS))
    assert differences(settings(spoke("16-rules")), settings(written)) == [
        "services.localUi.allowSelectedIpV6",
        "services.snmp.allowSelectedIpV6",
        "services.ssh.allowSelectedIpV6",
        "inboundLoggingEnabled",
    ]
    assert (
        settings(written)["services"]["console"]
        == settings(wire)["services"]["console"]
    )
    assert readable(FIREWALL.get(written, names)) == readable(FIREWALL.get(wire, names))


def test_a_group_used_by_a_kept_rules_source_keeps_its_ref_row() -> None:
    stage = "20-spoke1-css-automation"
    wire = spoke(stage)
    kept = rule(wire, "AllowAny")
    group = rule_group(wire)
    kept["match"]["sAddressGroup"] = group
    written = put(wire, (ALLOW_ANY,), stage)
    assert firewall(written)["refs"][GROUP_REF]["logicalId"] == group


def test_a_group_used_only_in_a_segment_the_put_does_not_name_keeps_its_ref_row() -> (
    None
):
    stage = "20-spoke1-css-automation"
    wire = spoke(stage)
    group = rule_group(wire)
    data = firewall(wire)["data"]
    other = copy.deepcopy(data["segments"][0])
    other["segment"] = {"segmentLogicalId": "other", "name": "Other", "type": "REGULAR"}
    data["segments"].append(other)
    written = put(wire, (ALLOW_ANY,), stage)
    assert group in str(firewall(written)["data"]["segments"][1])
    assert firewall(written)["refs"][GROUP_REF]["logicalId"] == group


def group_ids(wire: ProfileWire) -> list[str]:
    return [str(row["logicalId"]) for row in module_refs(firewall(wire), GROUP_REF)]


def test_a_put_refuses_another_rules_unknown_group() -> None:
    stage = "20-spoke1-css-automation"
    wire = spoke(stage)

    def change(modules: Any) -> None:
        stale = [{"name": "old", "match": {"sAddressGroup": "00000000-dead"}}]
        modules["firewall"]["data"]["inbound"] = stale

    value = {
        GLOBAL_SEGMENT: readable(
            readable(FIREWALL.get(wire, names_at(stage)))[GLOBAL_SEGMENT]
        )
    }
    with pytest.raises(
        PutError, match="no address group has logicalId '00000000-dead'"
    ):
        FIREWALL_PUT.put(edited(wire, change), value, desired_at(stage))


def test_a_key_merely_ending_in_address_group_is_not_a_group_use() -> None:
    stage = "20-spoke1-css-automation"
    wire = spoke(stage)
    group = rule_group(wire)
    kept = rule(wire, "AllowAny")
    kept["match"]["xAddressGroup"] = group
    written = put(wire, (ALLOW_ANY,), stage)
    assert firewall(written)["refs"] is None


def test_a_group_ref_row_is_kept_by_logical_id() -> None:
    stage = "20-spoke1-css-automation"
    wire = spoke(stage)
    ctx = desired_at(stage)
    renamed = ctx.address_group(GROUP) | {"name": "renamed", "description": "x"}
    moved = dataclasses.replace(ctx, address_groups={GROUP: renamed})
    written = FIREWALL_PUT.put(wire, {GLOBAL_SEGMENT: (BLOCK_X, ALLOW_ANY)}, moved)
    assert firewall(written)["refs"] == firewall(wire)["refs"]


def test_changing_only_the_action_keeps_a_prefix_rules_match() -> None:
    stage = f"{PREFIX_CHECK}.1-prefix-dotted-mask"
    names = names_at(stage, WRITE_CHECKS)

    def change(modules: Any) -> None:
        for row in modules["firewall"]["data"]["segments"][0]["outbound"]:
            if row["name"] == "chk-13-x":
                row["match"] |= {"ipVersion": "IPv4v6", "sipV6": "any", "dipV6": "any"}

    wire = edited(checked(stage, "chk-13-p"), change)
    prefix_rule = readable(readable(FIREWALL.get(wire, names))[GLOBAL_SEGMENT])[0]
    assert prefix_rule.match.destination == IPv4Network("10.98.0.0/16")
    allowed = prefix_rule.model_copy(update={"action": "allow"})
    written = FIREWALL_PUT.put(
        wire, {GLOBAL_SEGMENT: (allowed, ALLOW_ANY)}, desired_at(stage, WRITE_CHECKS)
    )
    assert rule(written, "chk-13-x")["match"] == rule(wire, "chk-13-x")["match"]
    assert rule(written, "chk-13-x")["action"]["allow_or_deny"] == "allow"


def test_a_new_group_ref_row_is_found_by_logical_id_not_name() -> None:
    stage = "20-spoke1-css-automation"
    ctx = desired_at(stage)
    real = ctx.address_group(GROUP)

    def change(modules: Any) -> None:
        modules["firewall"]["refs"].pop(GROUP_REF)
        modules["firewall"]["data"]["inbound"] = [
            {"name": "in", "match": {"dAddressGroup": real["logicalId"]}}
        ]

    other = real | {"logicalId": "other", "name": "other"}
    moved = dataclasses.replace(ctx, address_groups={GROUP: other, "elsewhere": real})
    written = FIREWALL_PUT.put(
        edited(spoke(stage), change), {GLOBAL_SEGMENT: (ALLOW_ANY,)}, moved
    )
    assert group_ids(written) == [real["logicalId"]]
    assert module_refs(firewall(written), GROUP_REF)[0]["name"] == real["name"]


@pytest.mark.parametrize(
    ("match", "unwritten"),
    [
        (
            FirewallMatch(protocol="tcp", destination_ports=22),
            "destination_ports, protocol",
        ),
        (FirewallMatch(source=IPv4Network("10.62.0.0/16")), "source"),
        (FirewallMatch(application="Salesforce"), "application"),
        (
            FirewallMatch(destination=GroupRef(service_group="web")),
            "destination.service_group",
        ),
    ],
)
def test_a_match_field_the_put_cannot_write_is_refused(
    match: FirewallMatch, unwritten: str
) -> None:
    stage = "15-css-profile"
    unwritable = FirewallRule(name="r1", match=match, action="deny")
    with pytest.raises(PutError, match=f"'r1': {unwritten} cannot be written yet"):
        put(spoke(stage), (unwritable, ALLOW_ANY), stage)
