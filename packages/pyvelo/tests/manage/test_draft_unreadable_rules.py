import json
from typing import Final, NamedTuple

import pytest
from draft_helpers import delete_group, module, stored_object
from execute_helpers import updates, writes
from fake_vco import FakeVco
from fake_vco_seed import Row
from pyvelo.core.json import copy_json
from pyvelo.manage.bindings.backhaul_refs import BACKHAUL_REF
from pyvelo.manage.bindings.helpers import SEGMENT_REF, as_object, module_refs
from pyvelo.manage.bindings.rules_get import ADDRESS_GROUP_REF
from pyvelo.manage.bindings.vpn_get import HUB_REF
from pyvelo.manage.draft import ApplyStoppedError, Draft, DraftError, edit
from pyvelo.manage.draft.handles import (
    BusinessPolicyRulesHandle,
    FirewallRulesHandle,
)

PROFILE: Final = "ut1-spoke"
GROUP: Final = "ut1-dc-servers"


class Rules(NamedTuple):
    setting: str
    module: str
    key: str
    noun: str

    def row(self, fake: FakeVco) -> Row:
        return module(fake, PROFILE, self.module)

    def stored(self, fake: FakeVco) -> list[Row]:
        return self.row(fake)["data"]["segments"][0][self.key]

    async def of(self, draft: Draft) -> FirewallRulesHandle | BusinessPolicyRulesHandle:
        spoke = await draft.profile(PROFILE)
        return spoke.firewall if self.key == "outbound" else spoke.business_policy

    def add(self, fake: FakeVco, name: str, **match: object) -> Row:
        rows = self.stored(fake)
        row = copy_json(rows[-1])
        row |= {"name": name, "ruleLogicalId": f"id-of-{name}"}
        row["match"] |= match
        rows.insert(0, row)
        return copy_json(row)

    def add_on_deleted_group(self, fake: FakeVco, *names: str) -> None:
        for name in names:
            _ = self.add(fake, name, dAddressGroup=f"gone-{name}")


FIREWALL: Final = Rules("firewall", "firewall", "outbound", "firewall")
POLICY: Final = Rules("business_policy", "QOS", "rules", "business policy")
both = pytest.mark.parametrize("rules", [FIREWALL, POLICY], ids=lambda r: r.setting)


@both
async def test_each_unreadable_rule_is_listed_with_its_place_and_reason(
    fake: FakeVco, rules: Rules
) -> None:
    row = rules.add(fake, "by-os", os_version=1)
    rules.add_on_deleted_group(fake, "gone")
    async with edit(fake.client()) as draft:
        first, second = (await rules.of(draft)).unreadable
    assert (first.position, first.name) == (1, "gone")
    assert first.reason == (
        f"{rules.noun} rule 'gone': no address group has logicalId 'gone-gone'"
    )
    assert (second.position, second.name, second.stored) == (2, "by-os", row)
    verdict = f" ({row['action']['allow_or_deny']})" if rules is FIREWALL else ""
    assert str(second) == f"rule 2{verdict}: {second.reason}"


@both
async def test_rules_that_can_be_read_list_none_unreadable(
    fake: FakeVco, rules: Rules
) -> None:
    async with edit(fake.client()) as draft:
        assert (await rules.of(draft)).unreadable == ()


@both
async def test_a_removal_sends_every_other_row_as_stored(
    fake: FakeVco, rules: Rules
) -> None:
    _ = rules.add(fake, "by-os", os_version=1)
    rules.add_on_deleted_group(fake, "gone")
    wanted = copy_json(rules.row(fake)["data"])
    row = wanted["segments"][0][rules.key].pop(0)
    async with edit(fake.client()) as draft:
        (await rules.of(draft)).unreadable[0].remove()
        plan = await draft.plan()
        assert writes(fake) == []
        assert str(plan).splitlines() == [
            f"profile {PROFILE}",
            (
                f"  - {rules.setting} rule 1, which cannot be read: {rules.noun} rule"
                " 'gone': no address group has logicalId 'gone-gone'"
            ),
            f"    as stored: {json.dumps(row, ensure_ascii=False)}",
            "writes",
            f"  write Profile {PROFILE} {rules.noun}",
            "note",
            (
                f"  profile {PROFILE}: traffic that {rules.setting} rule 1 matched now"
                " goes on to the rules below it"
            ),
        ]
        applied = await draft.apply()
        assert applied.changes == plan.changes
        (left,) = (await rules.of(draft)).unreadable
        assert left.name == "by-os"
    (update,) = updates(fake)
    assert update["_update"]["data"] == wanted
    assert rules.row(fake)["data"] == wanted


@both
async def test_the_rules_can_be_edited_after_the_last_unreadable_one_is_gone(
    fake: FakeVco, rules: Rules
) -> None:
    names = [row["name"] for row in rules.stored(fake)]
    rules.add_on_deleted_group(fake, "a", "b")
    async with edit(fake.client()) as draft:
        for rule in (await rules.of(draft)).unreadable:
            rule.remove()
        _ = await draft.plan()
        _ = await draft.apply()
        held = await rules.of(draft)
        assert list(held.names()) == names
        held.remove(names[0])
        _ = await draft.plan()
        _ = await draft.apply()
    assert [row["name"] for row in rules.stored(fake)] == names[1:]


@both
async def test_one_of_two_rules_on_deleted_groups_is_not_removed_alone(
    fake: FakeVco, rules: Rules
) -> None:
    rules.add_on_deleted_group(fake, "a", "b")
    async with edit(fake.client()) as draft:
        (await rules.of(draft)).unreadable[0].remove()
        (why,) = (await draft.plan()).refused
        assert why == (
            f"profile {PROFILE}: {rules.setting} rule 2 names a deleted group, and the"
            " VCO refuses to save the rules with it; remove it too"
        )
        with pytest.raises(DraftError, match="refused"):
            _ = await draft.apply()
    assert writes(fake) == []


@both
async def test_a_rule_whose_group_is_deleted_since_the_opening_needs_a_new_draft(
    fake: FakeVco, rules: Rules
) -> None:
    for each in (FIREWALL, POLICY):
        for row in each.stored(fake):
            _ = row["match"].pop("dAddressGroup", None)
    _ = rules.add(fake, "by-os", os_version=1)
    group = stored_object(fake, GROUP)["logicalId"]
    rules.stored(fake)[-1]["match"]["dAddressGroup"] = group
    async with edit(fake.client()) as draft:
        (await rules.of(draft)).unreadable[0].remove()
        delete_group(fake, GROUP)
        (why,) = (await draft.plan()).refused
    last = len(rules.stored(fake))
    assert why == (
        f"profile {PROFILE}: {rules.setting} rule {last} names a deleted group, and the"
        " VCO refuses to save the rules with it; open a new draft to remove it too"
    )


@both
async def test_a_group_is_not_deleted_with_the_unreadable_rule_that_uses_it(
    fake: FakeVco, rules: Rules
) -> None:
    async with edit(fake.client()) as draft:
        _ = draft.new_address_group("visitors", prefixes=["10.30.0.0/16"])
        _ = await draft.plan()
        _ = await draft.apply()
    group = stored_object(fake, "visitors")["logicalId"]
    _ = rules.add(fake, "uses", os_version=1, dAddressGroup=group)
    async with edit(fake.client()) as draft:
        (rule,) = (await rules.of(draft)).unreadable
        (await draft.address_group("visitors")).delete()
        used = (
            "address group visitors: not deleted while in use by profile"
            f' {PROFILE}: {rules.noun} rule "uses"'
        )
        assert (await draft.plan()).refused == (used,)
        rule.remove()
        (why,) = (await draft.plan()).refused
        assert why == (
            f"{used}; this draft removes that rule: apply the removal alone, then"
            " delete the group in a new draft"
        )


@both
async def test_an_unreadable_rule_shows_its_place_and_reason_in_a_list(
    fake: FakeVco, rules: Rules
) -> None:
    _ = rules.add(fake, "by-os", os_version=1)
    async with edit(fake.client()) as draft:
        (rule,) = (await rules.of(draft)).unreadable
    assert repr([rule]) == f"[<profile {PROFILE}: {rules.setting} {rule}>]"


@both
@pytest.mark.parametrize("planned", [False, True])
async def test_a_removal_is_refused_when_the_rules_changed_since_they_were_read(
    fake: FakeVco, rules: Rules, *, planned: bool
) -> None:
    rules.add_on_deleted_group(fake, "gone")
    async with edit(fake.client()) as draft:
        (await rules.of(draft)).unreadable[0].remove()
        if planned:
            _ = await draft.plan()
        rules.stored(fake)[-1]["name"] = "renamed"
        if planned:
            with pytest.raises(DraftError, match="changed in the VCO since"):
                _ = await draft.apply()
        else:
            (why,) = (await draft.plan()).refused
            assert why == (
                f"profile {PROFILE}: {rules.noun} changed in the VCO since the draft"
                " read it; open a new draft"
            )
    assert writes(fake) == []


async def test_a_removal_goes_with_edits_of_other_settings(fake: FakeVco) -> None:
    FIREWALL.add_on_deleted_group(fake, "gone")
    names = [row["name"] for row in POLICY.stored(fake)]
    async with edit(fake.client()) as draft:
        (await FIREWALL.of(draft)).unreadable[0].remove()
        (await POLICY.of(draft)).remove(names[0])
        plan = await draft.plan()
        assert [line.split(" (")[0] for line in plan.calls] == [
            f"write Profile {PROFILE} firewall",
            f"write Profile {PROFILE} business policy",
        ]
        _ = await draft.apply()
    assert FIREWALL.stored(fake)[0]["name"] != "gone"
    assert [row["name"] for row in POLICY.stored(fake)] == names[1:]


async def test_a_removal_is_refused_with_an_edit_saved_in_the_same_write(
    fake: FakeVco,
) -> None:
    _ = POLICY.add(fake, "by-os", os_version=1)
    async with edit(fake.client()) as draft:
        (await POLICY.of(draft)).unreadable[0].remove()
        defaults = (await draft.profile(PROFILE)).default_rules
        rule = defaults["Default-Any-Other"]
        rule.priority = "high" if rule.priority != "high" else "low"
        (why,) = (await draft.plan()).refused
        assert "cannot be changed while business_policy, which is saved with it" in why
    assert writes(fake) == []


def hub_row(fake: FakeVco, hub: str) -> Row:
    settings = module(fake, PROFILE, "deviceSettings")
    segment = module_refs(settings, SEGMENT_REF)[0]["logicalId"]
    row = {"logicalId": f"service-{hub}", "ref": BACKHAUL_REF}
    return row | {"segmentLogicalId": segment, "data": {"logicalId": hub}}


def add_backhauled(fake: FakeVco, name: str, hub: str) -> None:
    _ = POLICY.add(fake, name, os_version=1)
    route = {"routeCfg": {"backhaulEdges": [{"edgeLogicalId": hub}]}}
    POLICY.stored(fake)[0]["action"]["edge2CloudRouteAction"] |= route


async def test_a_removal_drops_only_the_hub_row_that_no_other_rule_needs(
    fake: FakeVco,
) -> None:
    kept, gone = hub_row(fake, "hub-1"), hub_row(fake, "hub-2")
    POLICY.row(fake)["refs"] = {BACKHAUL_REF: [kept, gone]}
    add_backhauled(fake, "stays", "hub-1")
    add_backhauled(fake, "goes", "hub-2")
    async with edit(fake.client()) as draft:
        (await POLICY.of(draft)).unreadable[0].remove()
        _ = await draft.plan()
        _ = await draft.apply()
    (update,) = updates(fake)
    assert update["_update"]["refs"][BACKHAUL_REF] == kept


async def test_a_removal_adds_no_hub_row(fake: FakeVco) -> None:
    settings = module(fake, PROFILE, "deviceSettings")
    hub = str(as_object(module_refs(settings, HUB_REF)[0]["data"])["logicalId"])
    add_backhauled(fake, "stays", hub)
    _ = POLICY.add(fake, "goes", os_version=1)
    before = module_refs(POLICY.row(fake), BACKHAUL_REF)
    async with edit(fake.client()) as draft:
        (await POLICY.of(draft)).unreadable[0].remove()
        _ = await draft.plan()
        _ = await draft.apply()
    (update,) = updates(fake)
    assert module_refs(update["_update"], BACKHAUL_REF) == before


@both
async def test_a_removal_drops_only_the_group_row_that_no_other_rule_needs(
    fake: FakeVco, rules: Rules
) -> None:
    group = stored_object(fake, GROUP)["logicalId"]
    kept, gone = ({"logicalId": n, "ref": ADDRESS_GROUP_REF} for n in (group, "other"))
    rules.row(fake)["refs"] = {ADDRESS_GROUP_REF: [kept, gone]}
    _ = rules.add(fake, "stays", dAddressGroup=group)
    _ = rules.add(fake, "goes", os_version=1, sAddressGroup=group)
    async with edit(fake.client()) as draft:
        (await rules.of(draft)).unreadable[0].remove()
        _ = await draft.plan()
        _ = await draft.apply()
    (update,) = updates(fake)
    assert update["_update"]["refs"][ADDRESS_GROUP_REF] == kept


@both
async def test_a_removal_is_refused_for_a_rule_on_a_deleted_group_elsewhere(
    fake: FakeVco, rules: Rules
) -> None:
    segments = rules.row(fake)["data"]["segments"]
    rules.add_on_deleted_group(fake, "far")
    other = copy_json(segments[0])
    other["segment"]["name"] = "Guest"
    other[rules.key] = [rules.stored(fake).pop(0)]
    segments.append(other)
    _ = rules.add(fake, "by-os", os_version=1)
    async with edit(fake.client()) as draft:
        (rule,) = (await rules.of(draft)).unreadable
        rule.remove()
        (why,) = (await draft.plan()).refused
    assert why == (
        f"profile {PROFILE}: {rules.setting} rule 1 of segment Guest names a deleted"
        " group, and the VCO refuses to save the rules with it; a draft cannot remove"
        " it there"
    )


@both
async def test_a_group_that_is_not_an_id_does_not_fail_the_plan(
    fake: FakeVco, rules: Rules
) -> None:
    _ = rules.add(fake, "odd", dAddressGroup={"a": 1})
    async with edit(fake.client()) as draft:
        (await rules.of(draft)).unreadable[0].remove()
        assert (await draft.plan()).refused == ()


async def steer_to_a_missing_port(fake: FakeVco) -> None:
    async with edit(fake.client()) as draft:
        policy = (await draft.profile(PROFILE)).business_policy
        _ = policy.add_first(
            "steer", priority="high", steering={"mode": "preferred", "port": "GE4"}
        )
        _ = await draft.plan()
        _ = await draft.apply()
    rows = POLICY.stored(fake)
    rows[0] = json.loads(json.dumps(rows[0]).replace("GE4", "GE9"))


async def test_an_apply_that_leaves_the_profile_unreadable_does_not_fail(
    fake: FakeVco,
) -> None:
    await steer_to_a_missing_port(fake)
    _ = FIREWALL.add(fake, "by-os", os_version=1)
    async with edit(fake.client()) as draft:
        (await FIREWALL.of(draft)).unreadable[0].remove()
        _ = await draft.plan()
        applied = await draft.apply()
        assert len(applied.changes) == 1
        assert (await draft.plan()).changes == ()
    assert FIREWALL.stored(fake)[0]["name"] != "by-os"


@both
async def test_a_segment_without_a_name_does_not_fail_the_opening(
    fake: FakeVco, rules: Rules
) -> None:
    rules.row(fake)["data"]["segments"].append({"segment": {}})
    async with edit(fake.client()) as draft:
        _ = await draft.profile(PROFILE)
        assert (await draft.plan()).changes == ()


@both
async def test_a_rule_is_removed_once(fake: FakeVco, rules: Rules) -> None:
    rules.add_on_deleted_group(fake, "gone")
    async with edit(fake.client()) as draft:
        held = await rules.of(draft)
        (rule,) = held.unreadable
        rule.remove()
        assert held.unreadable == ()
        with pytest.raises(DraftError, match="is not one of the rules to remove"):
            rule.remove()
        _ = await draft.plan()
        _ = await draft.apply()
        with pytest.raises(DraftError, match="is not one of the rules to remove"):
            rule.remove()


@both
async def test_a_rule_chosen_after_the_plan_needs_a_new_plan(
    fake: FakeVco, rules: Rules
) -> None:
    _ = rules.add(fake, "by-os", os_version=1)
    async with edit(fake.client()) as draft:
        held = await rules.of(draft)
        _ = await draft.plan()
        held.unreadable[0].remove()
        with pytest.raises(DraftError, match="edited since plan"):
            _ = await draft.apply()
    assert writes(fake) == []


def keep_the_rules(new: Row, old: Row | None) -> None:
    assert old is not None
    new["data"] = old["data"]


@both
async def test_an_apply_stops_when_the_rule_is_still_there(
    fake: FakeVco, rules: Rules
) -> None:
    rules.add_on_deleted_group(fake, "gone")
    fake.store.on_store.append(keep_the_rules)
    async with edit(fake.client()) as draft:
        (await rules.of(draft)).unreadable[0].remove()
        _ = await draft.plan()
        with pytest.raises(ApplyStoppedError, match="reads differently after"):
            _ = await draft.apply()


async def test_a_rule_on_a_group_deleted_since_can_be_removed(fake: FakeVco) -> None:
    logical_id = stored_object(fake, GROUP)["logicalId"]
    assert any(
        row["match"].get("dAddressGroup") == logical_id for row in FIREWALL.stored(fake)
    )
    FIREWALL.row(fake)["refs"] = {}
    delete_group(fake, GROUP)
    async with edit(fake.client()) as draft:
        (rule,) = (await FIREWALL.of(draft)).unreadable
        rule.remove()
        _ = await draft.plan()
        _ = await draft.apply()
    assert all(
        row["match"].get("dAddressGroup") != logical_id for row in FIREWALL.stored(fake)
    )
