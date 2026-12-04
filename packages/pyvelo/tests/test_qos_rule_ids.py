# ruff: noqa: E402 (skipped before it imports what the switch removed)
import pytest

pytest.skip(reason="ported in the switch", allow_module_level=True)

"""A QoS rule's ``ruleLogicalId`` is the VCO's.

The VCO makes one for a rule written without it, and keeps one it is sent. The
library makes none: not on a parse, not for a template entry, a repaired
default or a rule a patch adds.
"""

import copy
from typing import Any, cast

import pytest
from pydantic import MISSING
from pyvelo.client.models.configuration.profile_segments import new_segment_entry
from pyvelo.client.models.configuration.qos.rule import QosRule
from pyvelo.client.module_check import ModuleWrite, check_module_write
from pyvelo.client.module_write import ModulePlan, plan_module
from pyvelo.client.schemas.configuration import QosConfigurationModule
from pyvelo.config.pipeline import (
    _qos_rules_json,  # pyright: ignore[reportPrivateUsage]
)
from pyvelo.core import Profile, add, is_server_owned
from pyvelo.testing import as_stored
from segment_helpers import GLOBAL, GUEST, ds_entry, identity, profile_rows, qos_entry

VCO_ID = "AbCdEfGhIjKlMnOpQrStUv"
"""A rule ID as the VCO makes one: 22 characters of base64, not a UUID."""


def template_rule(name: str, **fields: object) -> dict[str, Any]:
    """The template's first QoS rule, named *name*, with *fields* set."""
    rule = new_segment_entry("QOS", identity(GLOBAL))["rules"][0]
    return {**rule, "name": name, **fields}


def qos_module(
    guest_rules: list[dict[str, Any]],
    *,
    guest_defaults: list[dict[str, Any]] | None | object = None,
) -> QosConfigurationModule[Profile]:
    """A profile QoS module of Global and of Guest with *guest_rules*.

    Guest's ``defaults`` are the template's four, with IDs, unless
    *guest_defaults* is ``MISSING`` (none).
    """
    guest = (
        qos_entry(GUEST, rules=guest_rules, defaults=MISSING)
        if guest_defaults is MISSING
        else qos_entry(GUEST, rules=guest_rules)
    )
    rows = profile_rows(
        [ds_entry(GLOBAL), ds_entry(GUEST)],
        [qos_entry(GLOBAL, rules=[template_rule("G")]), guest],
        [],
    )
    return QosConfigurationModule[Profile].model_validate(rows[1])


def guest_of(data: dict[str, Any]) -> dict[str, Any]:
    return data["segments"][1]


def test_the_rule_id_is_server_owned_and_unset_by_default() -> None:
    info = QosRule.model_fields["rule_logical_id"]
    assert is_server_owned(info)
    assert info.default is MISSING
    assert info.default_factory is None
    rule = QosRule.model_validate(template_rule("R"))
    assert rule.rule_logical_id is MISSING


def test_a_rule_id_the_vco_made_in_base64_parses_and_round_trips() -> None:
    module = qos_module([template_rule("Web", ruleLogicalId=VCO_ID)])
    assert module.data.segments[1].rules[0].rule_logical_id == VCO_ID
    assert plan_module(module).operation == "none"
    module.data.segments[0].rules[0].name = "Edited"
    plan = plan_module(module)
    assert plan.operation == "update"
    assert guest_of(plan.data)["rules"][0]["ruleLogicalId"] == VCO_ID

    other = "ZyXwVuTsRqPoNmLkJiHgFe"
    twins = qos_module(
        [
            template_rule("Web", ruleLogicalId=VCO_ID),
            template_rule("Web", ruleLogicalId=other),
        ]
    )
    twins.data.segments[1].rules.reverse()
    twins.data.segments[1].rules[0].match.destination_port_low = 8080
    plan = plan_module(twins)
    rules = guest_of(plan.data)["rules"]
    assert [r["ruleLogicalId"] for r in rules] == [other, VCO_ID]
    assert rules[0]["match"]["dport_low"] == 8080
    shown = sorted(str(plan.shown_change(c).path) for c in plan.changes)
    # Paired by its ID, not its place: the edit is to that rule, and no ID changes.
    assert shown == [
        "segments[Guest].rules",
        f"segments[Guest].rules[{other}].match.destination_port_low",
    ]


def test_a_rule_added_by_a_patch_is_sent_without_an_id() -> None:
    module = qos_module([template_rule("Web", ruleLogicalId=VCO_ID)])
    body = {k: v for k, v in template_rule("New").items() if k != "name"}
    _ = module.data.merge_patch({"segments": {"Guest": {"rules": {"New": add(body)}}}})
    plan = plan_module(module)
    rules = guest_of(plan.data)["rules"]
    assert [r["name"] for r in rules] == ["Web", "New"]
    assert rules[0]["ruleLogicalId"] == VCO_ID
    assert "ruleLogicalId" not in rules[1]


def test_an_assigned_segment_sends_no_rule_ids() -> None:
    entry = new_segment_entry("QOS", identity(GUEST))
    assert entry["rules"]
    assert len(entry["defaults"]) == 4
    for rule in [*entry["rules"], *entry["defaults"]]:
        assert "ruleLogicalId" not in rule
    given = new_segment_entry(
        "QOS", identity(GUEST), qos_rules=[template_rule("R", ruleLogicalId="x")]
    )
    assert [r["ruleLogicalId"] for r in given["rules"]] == ["x"]
    for rule in given["defaults"]:
        assert "ruleLogicalId" not in rule


def repaired_plan() -> ModulePlan:
    module = qos_module([template_rule("Web")], guest_defaults=MISSING)
    module.data.segments[0].rules[0].name = "Edited"
    return plan_module(module)


def test_repaired_defaults_carry_no_rule_id() -> None:
    first = repaired_plan()
    defaults = guest_of(first.data)["defaults"]
    assert len(defaults) == 4
    for rule in defaults:
        assert "ruleLogicalId" not in rule
    assert first.missing_defaults[0].repaired
    assert repaired_plan().data == first.data


def test_rule_ids_the_vco_fills_are_no_unapplied_write() -> None:
    module = qos_module([], guest_defaults=MISSING)
    body = {k: v for k, v in template_rule("New").items() if k != "name"}
    _ = module.data.merge_patch({"segments": {"Guest": {"rules": {"New": add(body)}}}})
    plan = plan_module(module)
    guest = guest_of(plan.data)
    assert "ruleLogicalId" not in guest["rules"][0]
    assert all("ruleLogicalId" not in rule for rule in guest["defaults"])
    stored_data = copy.deepcopy(plan.data)
    filled = guest_of(stored_data)
    filled["rules"][0]["ruleLogicalId"] = VCO_ID
    for n, rule in enumerate(cast("list[dict[str, Any]]", filled["defaults"])):
        rule["ruleLogicalId"] = f"default-{n:015d}"
    write = check_module_write(module, plan, as_stored(module, stored_data))
    assert isinstance(write, ModuleWrite)
    assert sorted(str(c.path) for c in write.applied) == [
        "segments[Guest].defaults",
        "segments[Guest].rules[New]",
    ]
    assert write.left_out == ()
    # As for a firewall rule, the ID the VCO filled in is a server change.
    assert sorted((str(c.path), c.stored) for c in write.server_changes) == [
        *(
            (f"segments[Guest].defaults[#{n}].ruleLogicalId", f"default-{n:015d}")
            for n in range(4)
        ),
        ("segments[Guest].rules[New].ruleLogicalId", VCO_ID),
    ]


def test_qos_rules_without_ids_are_accepted_and_one_id_twice_is_refused() -> None:
    rules = _qos_rules_json([template_rule("A"), template_rule("B")])
    assert rules is not None
    assert [r["name"] for r in rules] == ["A", "B"]
    assert all("ruleLogicalId" not in r for r in rules)
    with pytest.raises(ValueError, match="rule_logical_id"):
        _ = _qos_rules_json(
            [
                template_rule("A", ruleLogicalId="same"),
                template_rule("B", ruleLogicalId="same"),
            ]
        )
    with pytest.raises(ValueError, match="name"):
        _ = _qos_rules_json([template_rule("A"), template_rule("A")])
