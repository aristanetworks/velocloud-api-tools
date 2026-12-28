from collections.abc import Callable
from pathlib import Path
from typing import Final

import pytest
from draft_helpers import (
    REOPEN,
    change_group,
    delete_group,
    keep,
    module,
    replace_group,
    stored_object,
)
from execute_helpers import edge_configuration_named, writes
from fake_vco import EDGES, PROFILES, UPDATE, FakeVco, held
from fake_vco_groups import DELETE_GROUP, INSERT_GROUP
from fake_vco_renames import UPDATE_GROUP
from fake_vco_seed import Row
from pyvelo.manage.bindings.rules_get import ADDRESS_GROUP_REF
from pyvelo.manage.draft import (
    AddressGroupHandle,
    ApplyStoppedError,
    Draft,
    DraftError,
    ServiceGroupHandle,
    edit,
)
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.model.rule_match import GroupRef

PROFILE: Final = "ut1-spoke"
EDGE: Final = "ut1-spoke-1"
GROUP: Final = "ut1-dc-servers"
UNREAD: Final = (
    "address group visitors: not deleted, as some of its entries cannot be read"
)
GROUPS: Final = [("address_group", "visitors"), ("service_group", "web")]
"""The kind of each new group, as a rule names it, and its name."""


async def add_with_rules(fake: FakeVco) -> None:
    async with edit(fake.client()) as draft:
        _ = draft.new_address_group("visitors", prefixes=["10.30.0.0/16"])
        _ = draft.new_service_group("web", tcp=[80])
        branch = await draft.profile(PROFILE)
        for kind, name in GROUPS:
            group = GroupRef.model_validate({kind: name})
            _ = branch.firewall.add_first(name, action="deny", destination=group)
        _ = await draft.plan()
        _ = await draft.apply()
    fake.calls.clear()


async def group(
    draft: Draft, kind: str, name: str
) -> AddressGroupHandle | ServiceGroupHandle:
    if kind == "address_group":
        return await draft.address_group(name)
    return await draft.service_group(name)


@pytest.mark.parametrize(("kind", "name"), GROUPS)
async def test_a_group_is_deleted_after_its_last_rule(
    fake: FakeVco, kind: str, name: str
) -> None:
    await add_with_rules(fake)
    async with edit(fake.client()) as draft:
        old = await group(draft, kind, name)
        rules = (await draft.profile(PROFILE)).firewall
        rules.remove(name)
        old.delete()
        plan = await draft.plan()
        noun = kind.replace("_", " ")
        assert str(plan).splitlines()[:3] == [
            f"{noun} {name}",
            "  - deleted",
            "  - prefixes: 10.30.0.0/16" if name == "visitors" else "  - tcp: 80",
        ]
        assert writes(fake) == []
        _ = await draft.apply()
        assert (await draft.plan()).changes == ()
        with pytest.raises(DraftError, match=f"no {noun} is named '{name}'"):
            _ = await group(draft, kind, name)
    assert writes(fake) == [UPDATE, DELETE_GROUP]
    assert name not in {row["name"] for row in fake.store.objects.values()}


async def test_a_rule_moved_to_another_group_lets_the_first_be_deleted(
    fake: FakeVco,
) -> None:
    await add_with_rules(fake)
    async with edit(fake.client()) as draft:
        _ = draft.new_address_group("guests", prefixes=["10.31.0.0/16"])
        rule = (await draft.profile(PROFILE)).firewall["visitors"]
        rule.destination = {"address_group": "guests"}
        (await draft.address_group("visitors")).delete()
        _ = await draft.plan()
        _ = await draft.apply()
        assert (await draft.plan()).changes == ()
        _ = draft.new_address_group("visitors", prefixes=["10.30.0.0/16"])
        _ = await draft.plan()
        _ = await draft.apply()
    assert writes(fake) == [INSERT_GROUP, UPDATE, DELETE_GROUP, INSERT_GROUP]


async def test_a_group_that_rules_use_is_not_deleted_and_the_plan_names_them(
    fake: FakeVco,
) -> None:
    await add_with_rules(fake)
    async with edit(fake.client()) as draft:
        for kind, name in GROUPS:
            (await group(draft, kind, name)).delete()
        assert str(await draft.plan()) == (
            "refused; nothing can be sent\n"
            "  address group visitors: not deleted while in use by profile"
            f' {PROFILE}: firewall rule "visitors"\n'
            f"  service group web: not deleted while in use by profile {PROFILE}:"
            ' firewall rule "web"'
        )
        with pytest.raises(DraftError, match="not deleted while in use"):
            _ = await draft.apply()
        rules = (await draft.profile(PROFILE)).firewall
        rules.remove("visitors")
        (why,) = (await draft.plan()).refused
        assert why.startswith("service group web:")
        _ = rules.add_first("a", action="deny", source={"address_group": "visitors"})
        assert [why.split(": ")[-1] for why in (await draft.plan()).refused] == [
            'firewall rule "a"',
            'firewall rule "web"',
        ]
    assert writes(fake) == []


def add_own_rule(fake: FakeVco, name: str, logical_id: str) -> None:
    edge = next(e["id"] for e in fake.store.edges.values() if e["name"] == EDGE)
    row = fake.store.module_row(fake.store.stacks[edge].edge, "firewall")
    rule = {"name": name, "match": {"dAddressGroup": logical_id}, "action": "unknown"}
    segment = {"segment": {"name": "Global Segment"}, "outbound": [rule]}
    row["data"] = {"segments": [segment]}


async def test_a_rule_of_an_edges_own_blocks_a_delete_even_if_it_cannot_be_read(
    fake: FakeVco,
) -> None:
    await add_with_rules(fake)
    add_own_rule(fake, "x", stored_object(fake, "visitors")["logicalId"])
    told = f'edge {EDGE}: its own firewall rule "x"'
    async with edit(fake.client()) as draft:
        visitors = await draft.address_group("visitors")
        (await draft.profile(PROFILE)).firewall.remove("visitors")
        users = await visitors.used_by()
        assert str(users).splitlines() == [
            "address group visitors is used by",
            f'  profile {PROFILE}: firewall rule "visitors"',
            f"  {told}",
            "this is what the VCO holds now, without the draft's edits",
        ]
        visitors.delete()
        assert (await draft.plan()).refused == (
            f"address group visitors: not deleted while in use by {told}",
        )
    assert writes(fake) == []


def lose_configuration(fake: FakeVco) -> None:
    def lose(row: Row) -> None:
        del row["configuration"]

    fake.edit_in_next_answer(EDGES, EDGE, lose)


async def test_an_edge_that_cannot_be_read_blocks_a_delete(fake: FakeVco) -> None:
    async with edit(fake.client()) as draft:
        spare = draft.new_address_group("spare", prefixes=["10.30.0.0/16"])
        _ = await draft.plan()
        _ = await draft.apply()
        assert str(await spare.used_by()) == "address group spare: no rule uses it"
        lose_configuration(fake)
        users = await spare.used_by()
        assert (users.uses, len(users.not_checked)) == ((), 1)
        assert (
            "not everything could be read\nnot checked\n  cannot read edge 'ut1-"
            in str(users)
        )
        spare.delete()
        lose_configuration(fake)
        (why,) = (await draft.plan()).refused
        assert why.startswith(
            "no group is deleted while an object is not checked: cannot read edge 'ut1-"
        )
        plan = await draft.plan()
        assert plan.refused == ()
        sent = writes(fake)
        lose_configuration(fake)
        with pytest.raises(DraftError, match="nothing was sent"):
            _ = await draft.apply()
    assert writes(fake) == sent == [INSERT_GROUP]


@pytest.mark.parametrize(
    ("method", "told"),
    [(PROFILES, "the profile list"), (EDGES, "the edges' own rules")],
)
async def test_a_list_that_cannot_be_read_stops_the_lookup(
    fake: FakeVco, method: str, told: str
) -> None:
    async with edit(fake.client()) as draft:
        fake.fail_next(method)
        with pytest.raises(DraftError, match=f"cannot read {told}"):
            _ = await (await draft.address_group(GROUP)).used_by()


async def test_a_deleted_handle_and_name_cannot_be_used_again(fake: FakeVco) -> None:
    await add_with_rules(fake)
    async with edit(fake.client()) as draft:
        web = await draft.service_group("web")
        (await draft.profile(PROFILE)).firewall.remove("web")
        web.delete()
        uses: list[Callable[[], object]] = [
            lambda: web.tcp,
            lambda: web.add(tcp=[443]),
            web.delete,
        ]
        for use in uses:
            with pytest.raises(DraftError, match="web was deleted in this draft"):
                _ = use()
        with pytest.raises(DraftError, match="web was deleted in this draft"):
            _ = await web.used_by()
        with pytest.raises(DraftError, match="web was deleted in this draft"):
            _ = await draft.service_group("web")
        with pytest.raises(DraftError, match="deleted in this draft; apply that"):
            _ = draft.new_address_group("WEB", prefixes=["10.30.0.0/16"])


async def test_a_group_created_and_deleted_in_one_draft_sends_nothing(
    fake: FakeVco,
) -> None:
    async with edit(fake.client()) as draft:
        web = draft.new_service_group("web", tcp=[80])
        assert len((await draft.plan()).calls) == 1
        assert str(await web.used_by()).startswith("service group web: no rule uses it")
        web.delete()
        with pytest.raises(DraftError, match="edited since plan"):
            _ = await draft.apply()
        assert str(await draft.plan()) == "no changes"
        _ = await draft.apply()
        _ = draft.new_address_group("web", prefixes=["10.30.0.0/16"])
        assert len((await draft.plan()).calls) == 1
    assert writes(fake) == []


async def test_a_group_deleted_after_the_plan_is_planned_again(fake: FakeVco) -> None:
    async with edit(fake.client()) as draft:
        servers = await draft.address_group(GROUP)
        _ = await draft.plan()
        servers.delete()
        with pytest.raises(DraftError, match="edited since plan"):
            _ = await draft.apply()


async def test_an_edge_without_rules_of_its_own_does_not_block_a_delete(
    fake: FakeVco,
) -> None:
    edge = next(e["id"] for e in fake.store.edges.values() if e["name"] == EDGE)
    row = fake.store.module_row(fake.store.stacks[edge].edge, "firewall")
    del fake.store.rows[row["id"]]
    async with edit(fake.client()) as draft:
        spare = draft.new_address_group("spare", prefixes=["10.30.0.0/16"])
        _ = await draft.plan()
        _ = await draft.apply()
        assert str(await spare.used_by()) == "address group spare: no rule uses it"
        spare.delete()
        _ = await draft.plan()
        _ = await draft.apply()
    assert writes(fake) == [INSERT_GROUP, DELETE_GROUP]


async def test_a_group_that_an_edge_lists_in_no_rule_stops_the_delete_with_the_reason(
    fake: FakeVco,
) -> None:
    async with edit(fake.client()) as draft:
        spare = draft.new_address_group("spare", prefixes=["10.30.0.0/16"])
        _ = await draft.plan()
        _ = await draft.apply()
        made = stored_object(fake, "spare")
        held(fake, edge_configuration_named(fake, EDGE), "firewall")["refs"] = {
            "objectGroup:addressGroup": {
                "enterpriseObjectId": made["id"],
                "logicalId": made["logicalId"],
            }
        }
        spare.delete()
        assert (await draft.plan()).refused == ()
        with pytest.raises(
            ApplyStoppedError, match="if there is none, save any change"
        ):
            _ = await draft.apply()
    assert "spare" in {row["name"] for row in fake.store.objects.values()}


async def test_a_group_that_only_a_profile_s_references_name_is_freed_by_any_change(
    fake: FakeVco,
) -> None:
    row = module(fake, PROFILE, "QOS")
    fake.store.add_ref_row(row, ADDRESS_GROUP_REF, stored_object(fake, GROUP)["id"])
    async with edit(fake.client()) as draft:
        (await draft.profile(PROFILE)).firewall.remove("block-x")
        _ = await draft.plan()
        _ = await draft.apply()
    told = (
        f"profile {PROFILE}: business policy settings, where no rule uses the group and"
        " only the stored references name it; any change to those settings clears it:"
        " apply that change before deleting the group"
    )
    async with edit(fake.client()) as draft:
        servers = await draft.address_group(GROUP)
        assert str(await servers.used_by()) == (
            f"address group {GROUP} is used by\n  {told}"
        )
        policy = (await draft.profile(PROFILE)).business_policy
        policy.remove("Box")
        servers.delete()
        refused = (f"address group {GROUP}: not deleted while in use by {told}",)
        assert (await draft.plan()).refused == refused
    async with edit(fake.client()) as draft:
        (await draft.profile(PROFILE)).business_policy.remove("Box")
        _ = await draft.plan()
        _ = await draft.apply()
        (await draft.address_group(GROUP)).delete()
        _ = await draft.plan()
        _ = await draft.apply()
    assert GROUP not in {row["name"] for row in fake.store.objects.values()}


async def test_a_group_renamed_before_an_unrelated_apply_is_not_lost_sight_of(
    fake: FakeVco,
) -> None:
    await add_with_rules(fake)
    add_own_rule(fake, "x", stored_object(fake, "visitors")["logicalId"])
    async with edit(fake.client()) as draft:
        rules = (await draft.profile(PROFILE)).firewall
        _ = await draft.plan()
        rename_group(fake, "visitors")
        _ = rules.add_first("zz", action="deny", source="10.99.0.0/16")
        told = (f"address group visitors: renamed {REOPEN}",)
        assert (await draft.plan()).refused == told
        rules.remove("visitors")
        (await draft.address_group("visitors")).delete()
        assert (await draft.plan()).refused == told
    assert writes(fake) == []


async def test_a_profile_that_no_longer_uses_the_group_needs_a_new_draft(
    fake: FakeVco,
) -> None:
    await add_with_rules(fake)
    async with edit(fake.client()) as draft:
        _ = await draft.edge(EDGE)
        visitors = await draft.address_group("visitors")
        _ = await draft.plan()
        async with edit(fake.client()) as other:
            (await other.profile(PROFILE)).firewall.remove("visitors")
            _ = await other.plan()
            _ = await other.apply()
        assert (await visitors.used_by()).uses == ()
        visitors.delete()
        assert (await draft.plan()).refused == (f"profile {PROFILE}: changed {REOPEN}",)


def rename_group(fake: FakeVco, name: str) -> None:
    stored_object(fake, name)["name"] = "guests"


@pytest.mark.parametrize(
    ("happens", "told"),
    [(rename_group, "renamed"), (delete_group, "deleted"), (replace_group, "replaced")],
)
async def test_the_users_of_a_group_no_longer_as_it_was_read_are_not_told(
    fake: FakeVco, happens: Callable[[FakeVco, str], None], told: str
) -> None:
    await add_with_rules(fake)
    async with edit(fake.client()) as draft:
        visitors = await draft.address_group("visitors")
        happens(fake, "visitors")
        with pytest.raises(DraftError) as refused:
            _ = await visitors.used_by()
    assert str(refused.value) == f"address group visitors: {told} {REOPEN}"


@pytest.mark.parametrize(
    ("happens", "told"),
    [
        (change_group, 'domains["other.example.com"] changed'),
        (rename_group, "renamed"),
        (delete_group, "deleted"),
        (replace_group, "replaced"),
    ],
)
async def test_a_group_no_longer_as_it_was_read_is_not_deleted(
    fake: FakeVco, happens: Callable[[FakeVco, str], None], told: str
) -> None:
    async with edit(fake.client()) as draft:
        _ = draft.new_address_group("visitors", prefixes=["10.30.0.0/16"])
        _ = await draft.plan()
        _ = await draft.apply()
    async with edit(fake.client()) as draft:
        (await draft.address_group("visitors")).delete()
        _ = await draft.plan()
        happens(fake, "visitors")
        with pytest.raises(DraftError, match="nothing was sent"):
            _ = await draft.apply()
        assert (await draft.plan()).refused == (
            f"address group visitors: {told} {REOPEN}",
        )
    assert writes(fake) == [INSERT_GROUP]


async def test_a_group_that_is_not_fully_read_is_not_deleted(fake: FakeVco) -> None:
    await add_with_rules(fake)
    stored_object(fake, "visitors")["data"].append(
        {"ip": "10.1.0.0", "mask": "255.0.255.0", "rule_type": "wildcard"}
    )
    async with edit(fake.client()) as draft:
        (await draft.address_group("visitors")).delete()
        (await draft.profile(PROFILE)).firewall.remove("visitors")
        assert (await draft.plan()).refused == (UNREAD,)
    assert writes(fake) == []


async def test_a_deleted_group_that_files_take_over_is_refused_at_apply(
    fake: FakeVco, tmp_path: Path
) -> None:
    await add_with_rules(fake)
    keep(tmp_path, lambda s: s.set_id(ResourceKey("Edge", "elsewhere"), 999_999))
    key = ResourceKey("AddressGroup", "visitors")
    async with edit(fake.client(), state=tmp_path) as draft:
        (await draft.address_group("visitors")).delete()
        (await draft.profile(PROFILE)).firewall.remove("visitors")
        _ = await draft.plan()
        number = stored_object(fake, "visitors")["id"]
        keep(tmp_path, lambda s: s.set_id(key, number))
        with pytest.raises(DraftError, match="visitors is now managed by"):
            _ = await draft.apply()
    assert writes(fake) == []


async def test_a_stop_before_the_delete_leaves_the_group_for_a_new_draft(
    fake: FakeVco,
) -> None:
    await add_with_rules(fake)
    fake.fail_next(DELETE_GROUP)
    async with edit(fake.client()) as draft:
        (await draft.address_group("visitors")).delete()
        (await draft.profile(PROFILE)).firewall.remove("visitors")
        _ = await draft.plan()
        with pytest.raises(ApplyStoppedError, match="stopped at write 2 of 2"):
            _ = await draft.apply()
    async with edit(fake.client()) as draft:
        (await draft.address_group("visitors")).delete()
        assert len((await draft.plan()).calls) == 1
        _ = await draft.apply()
        assert (await draft.plan()).changes == ()
    assert writes(fake) == [UPDATE, DELETE_GROUP, DELETE_GROUP]


async def test_one_draft_edits_creates_and_deletes_groups(fake: FakeVco) -> None:
    await add_with_rules(fake)
    async with edit(fake.client()) as draft:
        (await draft.address_group("visitors")).add(domains=["a.example.com"])
        (await draft.service_group("web")).delete()
        _ = draft.new_service_group("mail", tcp=[25])
        rule = (await draft.profile(PROFILE)).firewall["web"]
        rule.destination = {"service_group": "mail"}
        _ = await draft.plan()
        _ = await draft.apply()
        assert (await draft.plan()).changes == ()
    assert writes(fake) == [UPDATE_GROUP, INSERT_GROUP, UPDATE, DELETE_GROUP]
