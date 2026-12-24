import json
import uuid
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Final

import pytest
from execute_helpers import (
    U1,
    configuration_named,
    edge_configuration_named,
    edge_named,
    first_network,
    ids_of,
    make_port_unreadable,
    make_vlan_unreadable,
    record_in,
    sent_since,
    writes,
)
from fake_vco import UPDATE, FakeVco
from fake_vco_seed import Row
from fake_vco_ui import differences
from lab_stages import SPOKE_EDGES_STAGE
from lab_vco import LOGICAL_ID, OTHER_LOGICAL_ID
from pyvelo.core.json import ABSENT, copy_json
from pyvelo.manage.draft import (
    ApplyStoppedError,
    DraftError,
    edit,
)
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.state_files import opened_store
from pyvelo.manage.state_store import Store
from state_helpers import Act, needs_permissions

PROFILE: Final = "ut1-spoke"
EDGE: Final = "ut1-hub-1"
SPOKE_EDGE: Final = "ut1-spoke-1"
GROUP: Final = "ut1-dc-servers"
EDGE_KEY: Final = ResourceKey("Edge", EDGE)
REOPEN: Final = "in the VCO since the draft read it; open a new draft"


def module(fake: FakeVco, name: str, which: str) -> Row:
    is_edge = any(row["name"] == name for row in fake.store.edges.values())
    find = edge_configuration_named if is_edge else configuration_named
    return fake.store.module_row(find(fake, name), which)


def keep(
    root: Path, act: Act, *, target: str = "lab", enterprise: uuid.UUID = LOGICAL_ID
) -> None:
    with opened_store(root, target) as store:
        store.assign_enterprise(enterprise)
        act(store)


def keep_another_object(root: Path) -> None:
    keep(root, lambda s: s.set_id(ResourceKey("Edge", "elsewhere"), 999_999))


async def assert_edge_managed(fake: FakeVco, root: Path) -> None:
    async with edit(fake.client(), state=root) as draft:
        with pytest.raises(DraftError) as refused:
            _ = await draft.edge(EDGE)
    assert str(refused.value) == (
        f"edge {EDGE} is managed by configuration files; change it there"
    )


def delete_edge(fake: FakeVco) -> None:
    del fake.store.edges[edge_named(fake, EDGE)]


def replace_edge(fake: FakeVco) -> None:
    old = edge_named(fake, EDGE)
    new = old + 90_000
    fake.store.edges[new] = fake.store.edges.pop(old) | {"id": new}
    fake.store.stacks[new] = fake.store.stacks.pop(old)


LOST: Final = ((replace_edge, "replaced"), (delete_edge, "deleted"))


async def test_no_edit_is_no_change_and_sends_nothing(fake: FakeVco) -> None:
    async with edit(fake.client()) as draft:
        profile = await draft.profile(PROFILE)
        assert profile.firewall.names()
        plan = await draft.plan()
        assert (str(plan), plan.changes, plan.calls) == ("no changes", (), ())
        assert (await draft.apply()).changes == ()
    assert writes(fake) == []


async def test_an_edge_edit_is_one_write_of_that_setting(fake: FakeVco) -> None:
    before = copy_json(module(fake, EDGE, "deviceSettings")["data"])
    async with edit(fake.client()) as draft:
        edge = await draft.edge(EDGE)
        was = edge.bgp.local_as
        edge.bgp.local_as = 65001
        plan = await draft.plan()
        (change,) = plan.changes
        assert (change.object, change.setting) == (f"edge {EDGE}", "bgp.local_as")
        assert (change.before, change.after) == (was, 65001)
        assert writes(fake) == []
        (added,) = plan.filled
        assert (added.object, added.settings) == (f"edge {EDGE}", "device settings")
        assert "routedInterfaces.trusted" in added.names
        assert str(plan).endswith(
            "also adds defaults, as a save in the VCO does\n"
            f"  edge {EDGE} device settings: {len(added.names)} defaults"
        )
        applied = await draft.apply()
        assert applied.changes == plan.changes
        assert edge.bgp.local_as == 65001
    assert writes(fake) == [UPDATE]
    after = module(fake, EDGE, "deviceSettings")["data"]
    changed = {change.path for change in differences(before, after)}
    assert {path for path in changed if "bgp" in path} == {
        ("segments", 0, "bgp", "ASN")
    }


async def test_a_new_rule_can_name_a_group_the_caller_did_not_load(
    fake: FakeVco,
) -> None:
    async with edit(fake.client()) as draft:
        profile = await draft.profile(PROFILE)
        before = profile.firewall.names()
        rule = profile.firewall.add_first(
            "block-dc", action="deny", source={"address_group": GROUP}
        )
        plan = await draft.plan()
        added = next(c for c in plan.changes if c.setting == 'firewall["block-dc"]')
        assert added.before is ABSENT
        assert plan.calls == (f"write Profile {PROFILE} firewall",)
        _ = await draft.apply()
        assert profile.firewall.names() == ("block-dc", *before)
        rule.action = "allow"
        (again,) = (await draft.plan()).changes
        assert str(again) == '~ firewall["block-dc"].action: deny -> allow'
        _ = await draft.apply()
    assert writes(fake) == [UPDATE, UPDATE]
    async with edit(fake.client()) as draft:
        profile = await draft.profile(PROFILE)
        assert profile.firewall["block-dc"].action == "allow"


async def test_a_profile_and_an_edge_are_changed_in_one_apply(fake: FakeVco) -> None:
    async with edit(fake.client()) as draft:
        _ = (await draft.profile(PROFILE)).firewall.add_last("last", action="deny")
        (await draft.edge(EDGE)).bgp.local_as = 65001
        plan = await draft.plan()
        assert len(plan.calls) == 2
        _ = await draft.apply()
    assert writes(fake) == [UPDATE, UPDATE]


async def test_a_name_there_is_none_of_is_refused_with_the_names_there_are(
    fake: FakeVco,
) -> None:
    async with edit(fake.client()) as draft:
        with pytest.raises(DraftError, match=f"no profile is named 'x'.*{PROFILE}"):
            _ = await draft.profile("x")
        profile = await draft.profile(PROFILE)
        _ = profile.firewall.add_first(
            "a", action="deny", source={"address_group": "none"}
        )
        plan = await draft.plan()
        (why,) = plan.refused
        assert "no address group is named 'none'" in why
        assert GROUP in why
        with pytest.raises(DraftError, match="refused; nothing can be sent"):
            _ = await draft.apply()
    assert writes(fake) == []


async def test_checks_across_settings_run_at_plan(fake: FakeVco) -> None:
    async with edit(fake.client()) as draft:
        edge = await draft.edge(EDGE)
        address = edge.bgp.neighbors.names()[0]
        edge.bgp.neighbors[address].inbound = ["guest"]
        with pytest.raises(DraftError, match="unknown filter guest"):
            _ = await draft.plan()
        _ = edge.bgp.filters.add("guest").add_last(prefix="10.9.0.0/16", action="deny")
        assert (await draft.plan()).refused == ()


async def test_apply_sends_only_the_plan_shown(fake: FakeVco) -> None:
    async with edit(fake.client()) as draft:
        edge = await draft.edge(EDGE)
        edge.bgp.local_as = 65001
        with pytest.raises(DraftError, match="nothing is planned yet"):
            _ = await draft.apply()
        _ = await draft.plan()
        edge.bgp.local_as = 65002
        with pytest.raises(DraftError, match="edited since plan"):
            _ = await draft.apply()
    assert writes(fake) == []


@pytest.mark.parametrize("planned", [False, True])
async def test_an_outside_change_since_the_draft_read_it_is_refused(
    fake: FakeVco, *, planned: bool
) -> None:
    async with edit(fake.client()) as draft:
        edge = await draft.edge(EDGE)
        edge.bgp.local_as = 65001
        if planned:
            assert (await draft.plan()).refused == ()
        row = module(fake, EDGE, "deviceSettings")

        def other(found: Row) -> None:
            found["data"]["segments"][0]["bgp"]["ASN"] = "65999"

        fake.store.other_writer(row["id"], other)
        since = len(fake.calls)
        if planned:
            with pytest.raises(DraftError, match="nothing was sent"):
                _ = await draft.apply()
        else:
            (why,) = (await draft.plan()).refused
            assert "bgp.local_as changed in the VCO since the draft read it" in why
        assert writes(fake, since) == []


async def test_an_unreadable_setting_leaves_other_modules_editable(
    fake: FakeVco,
) -> None:
    make_vlan_unreadable(module(fake, PROFILE, "deviceSettings"))
    async with edit(fake.client()) as draft:
        profile = await draft.profile(PROFILE)
        _ = profile.firewall.add_first("a", action="deny")
        plan = await draft.plan()
        assert plan.refused == ()
        _ = await draft.apply()
        assert profile.firewall.names()[0] == "a"
    ((_, sent),) = sent_since(fake)
    assert sent["id"] == module(fake, PROFILE, "firewall")["id"]


async def test_an_unreadable_setting_of_a_hub_does_not_block_a_profile(
    fake: FakeVco,
) -> None:
    make_port_unreadable(module(fake, EDGE, "deviceSettings"))
    async with edit(fake.client()) as draft:
        profile = await draft.profile(PROFILE)
        _ = profile.firewall.add_first("a", action="deny")
        assert (await draft.plan()).refused == ()
        _ = await draft.apply()
    assert writes(fake) == [UPDATE]


async def test_an_unreadable_setting_blocks_what_is_saved_with_it(
    fake: FakeVco,
) -> None:
    make_port_unreadable(module(fake, EDGE, "deviceSettings"))
    async with edit(fake.client()) as draft:
        edge = await draft.edge(EDGE)
        edge.bgp.local_as = 65001
        (why,) = (await draft.plan()).refused
    assert why.startswith(f"edge {EDGE}: bgp.local_as cannot be changed while")
    assert writes(fake) == []


async def test_an_unreadable_setting_is_not_shown_or_edited(fake: FakeVco) -> None:
    firewall = module(fake, PROFILE, "firewall")["data"]
    firewall["segments"][0]["outbound"][0]["match"]["sip"] = 5
    async with edit(fake.client()) as draft:
        profile = await draft.profile(PROFILE)
        with pytest.raises(DraftError, match="firewall cannot be read, so it cannot"):
            _ = profile.firewall.names()
        with pytest.raises(DraftError, match="cannot be read, so it cannot be edited"):
            _ = profile.firewall.add_first("a", action="deny")


async def test_an_apply_that_stops_says_what_was_sent_and_closes_the_draft(
    fake: FakeVco,
) -> None:
    async with edit(fake.client()) as draft:
        _ = (await draft.profile(PROFILE)).firewall.add_last("last", action="deny")
        edge = await draft.edge(EDGE)
        edge.bgp.local_as = 65001
        _ = await draft.plan()
        fake.fail_next(UPDATE, nth=2)
        with pytest.raises(
            ApplyStoppedError, match=r"stopped at write 2 of 2 \(write Profile"
        ) as stopped:
            _ = await draft.apply()
        assert str(stopped.value).endswith(
            "Writes before it that were sent and checked: 1."
        )
        with pytest.raises(DraftError, match="open a new draft"):
            _ = await draft.plan()


async def test_a_stop_at_the_first_write_names_it_as_the_plan_does(
    fake: FakeVco,
) -> None:
    async with edit(fake.client()) as draft:
        (await draft.edge(EDGE)).bgp.local_as = 65001
        (call,) = (await draft.plan()).calls
        fake.fail_next(UPDATE)
        with pytest.raises(ApplyStoppedError) as stopped:
            _ = await draft.apply()
    assert str(stopped.value).startswith(f"stopped at write 1 of 1 ({call}): ")
    assert str(stopped.value).endswith("Nothing was written before it.")


async def test_reading_bgp_of_a_partly_read_edge_is_not_an_edit(fake: FakeVco) -> None:
    segments = module(fake, SPOKE_EDGE, "deviceSettings")["data"]["segments"]
    guest = {"segmentId": 1, "name": "Guest", "type": "REGULAR"}
    bgp = {"enabled": True, "ASN": "bad"}
    segments.append({**copy_json(segments[0]), "segment": guest, "bgp": bgp})
    async with edit(fake.client()) as draft:
        edge = await draft.edge(SPOKE_EDGE)
        assert (await draft.plan()).changes == ()
        assert not edge.bgp.is_on
        assert (await draft.apply()).changes == ()


async def test_a_draft_is_closed_after_its_block(fake: FakeVco) -> None:
    async with edit(fake.client()) as draft:
        pass
    with pytest.raises(DraftError, match="the draft is closed"):
        _ = await draft.profile(PROFILE)


async def test_a_client_that_only_reads_can_plan_but_not_apply(fake: FakeVco) -> None:
    async with edit(fake.client(read_only=True)) as draft:
        (await draft.edge(EDGE)).bgp.local_as = 65001
        assert len((await draft.plan()).changes) == 1
        with pytest.raises(DraftError, match="only reads"):
            _ = await draft.apply()


async def test_objects_that_files_manage_are_refused_when_told_of_them(
    fake: FakeVco, tmp_path: Path
) -> None:
    await record_in(fake, U1, tmp_path)
    assert ids_of(tmp_path)
    async with edit(fake.client(), state=tmp_path) as draft:
        with pytest.raises(DraftError, match="managed by configuration files"):
            _ = await draft.edge(EDGE)
    with pytest.raises(DraftError, match="there is no state folder"):
        async with edit(fake.client(), state=tmp_path / "none"):
            pass


async def test_an_enterprise_with_no_logical_id_opens_no_draft() -> None:
    client = FakeVco(SPOKE_EDGES_STAGE, enterprise=None).client()
    with pytest.raises(DraftError, match="enterprise 'example' has no logical ID"):
        async with edit(client):
            pass


def make_rule_unreadable(fake: FakeVco, name: str) -> None:
    rules = module(fake, name, "firewall")["data"]["segments"][0]["outbound"]
    rules[0]["match"]["sip"] = 5


def give_own_rule(fake: FakeVco, name: str) -> None:
    rule = module(fake, PROFILE, "firewall")["data"]["segments"][0]["outbound"][0]
    module(fake, name, "firewall")["data"]["segments"] = [
        {"segment": {"segmentId": 0, "name": "Global Segment"}, "outbound": [rule]}
    ]


async def test_an_edit_is_refused_when_its_setting_can_no_longer_be_read(
    fake: FakeVco,
) -> None:
    async with edit(fake.client()) as draft:
        profile = await draft.profile(PROFILE)
        _ = profile.firewall.add_first("a", action="deny")
        make_rule_unreadable(fake, PROFILE)
        assert any(
            "can no longer be read" in why for why in (await draft.plan()).refused
        )


async def test_no_edit_is_left_out_when_its_object_can_no_longer_be_read(
    fake: FakeVco,
) -> None:
    async with edit(fake.client()) as draft:
        _ = (await draft.profile(PROFILE)).firewall.add_first("a", action="deny")
        (await draft.edge(EDGE)).bgp.local_as = 65001
        give_own_rule(fake, EDGE)
        refused = (await draft.plan()).refused
        assert any(f"edge {EDGE}: bgp.local_as" in why for why in refused)
        with pytest.raises(DraftError, match="refused"):
            _ = await draft.apply()
    assert writes(fake) == []


async def test_an_open_object_that_becomes_unreadable_does_not_fail_an_apply(
    fake: FakeVco,
) -> None:
    async with edit(fake.client()) as draft:
        edge = await draft.edge(EDGE)
        profile = await draft.profile(PROFILE)
        _ = profile.firewall.add_first("a", action="deny")
        give_own_rule(fake, EDGE)
        _ = await draft.plan()
        assert (await draft.apply()).changes
        with pytest.raises(DraftError, match="cannot be read"):
            _ = edge.bgp.local_as
        assert (await draft.plan()).changes == ()


async def test_a_handle_to_bgp_turned_off_can_turn_it_on_after_an_apply(
    fake: FakeVco,
) -> None:
    async with edit(fake.client()) as draft:
        bgp = (await draft.edge(EDGE)).bgp
        bgp.turn_off()
        plan = await draft.plan()
        assert "segments" not in str(plan)
        _ = await draft.apply()
        assert not bgp.is_on
        bgp.local_as = 65000
        assert (await draft.plan()).changes
        _ = await draft.apply()
        assert bgp.local_as == 65000


async def test_a_swap_is_planned_as_one_move_and_applied(fake: FakeVco) -> None:
    async with edit(fake.client()) as draft:
        rules = (await draft.profile(PROFILE)).firewall
        first, second, *rest = rules.names()
        rules[first], rules[second] = rules[second], rules[first]
        plan = await draft.plan()
        (change,) = plan.changes
        assert str(change) == f'> firewall["{second}"] moved from 2 to 1, now first'
        _ = await draft.apply()
        assert rules.names() == (second, first, *rest)
    assert writes(fake) == [UPDATE]


async def test_a_rule_given_a_position_is_planned_as_one_move(fake: FakeVco) -> None:
    async with edit(fake.client()) as draft:
        rules = (await draft.profile(PROFILE)).firewall
        names = rules.names()
        rules[names[-1]].position = 1
        (change,) = (await draft.plan()).changes
        assert str(change) == (
            f'> firewall["{names[-1]}"] moved from {len(names)} to 1, now first'
        )
        _ = await draft.apply()
        assert rules.names() == (names[-1], *names[:-1])
    assert writes(fake) == [UPDATE]


async def test_an_added_rule_says_where_it_goes(fake: FakeVco) -> None:
    async with edit(fake.client()) as draft:
        rules = (await draft.profile(PROFILE)).firewall
        first = rules.names()[0]
        _ = rules.add_first("a", action="deny")
        _ = rules.add_after(first, "b", action="deny")
        lines = [str(change) for change in (await draft.plan()).changes]
    assert lines == [
        '+ firewall["a"], first: action deny',
        f'+ firewall["b"], after "{first}": action deny',
    ]


async def test_opening_another_object_after_plan_is_not_an_edit(fake: FakeVco) -> None:
    async with edit(fake.client()) as draft:
        (await draft.edge(EDGE)).bgp.local_as = 65001
        _ = await draft.plan()
        profile = await draft.profile(PROFILE)
        assert (await draft.apply()).changes
        (await draft.edge(EDGE)).bgp.local_as = 65002
        _ = await draft.plan()
        _ = profile.firewall.add_first("a", action="deny")
        with pytest.raises(DraftError, match="edited since plan"):
            _ = await draft.apply()


async def test_a_failed_add_changes_nothing(fake: FakeVco) -> None:
    async with edit(fake.client()) as draft:
        bgp = (await draft.edge("ut1-spoke-1")).bgp
        bgp.turn_off()
        with pytest.raises(DraftError):
            _ = bgp.neighbors.add("192.0.2.9", remote_as=5_000_000_000)
        with pytest.raises(DraftError):
            _ = bgp.neighbors.add("192.0.2.9", remote_as=65200, inbound=[""])
        assert not bgp.is_on


async def test_a_replaced_list_of_names_reads_as_a_value_not_an_order(
    fake: FakeVco,
) -> None:
    async with edit(fake.client()) as draft:
        bgp = (await draft.edge(EDGE)).bgp
        address = bgp.neighbors.names()[0]
        _ = bgp.filters.add("guest").add_last(prefix="10.9.0.0/16", action="deny")
        bgp.neighbors[address].inbound = ["guest"]
        lines = [str(change) for change in (await draft.plan()).changes]
    (inbound,) = (line for line in lines if ".inbound" in line)
    assert inbound.endswith("-> guest")
    assert f'bgp.neighbors["{address}"].inbound: ' in inbound


async def test_an_unset_value_is_absent_in_a_change(fake: FakeVco) -> None:
    async with edit(fake.client()) as draft:
        firewall = (await draft.profile(PROFILE)).firewall
        rule = firewall.add_first("a", action="deny")
        _ = await draft.plan()
        _ = await draft.apply()
        rule.source = "10.20.0.0/16"
        (change,) = (await draft.plan()).changes
        assert change.before is ABSENT
        assert str(change) == '+ firewall["a"].source: 10.20.0.0/16'


async def test_a_plan_says_that_a_renamed_rules_comments_get_a_new_author(
    fake: FakeVco,
) -> None:
    async with edit(fake.client()) as draft:
        firewall = (await draft.profile(PROFILE)).firewall
        rule = firewall.add_first("a", action="deny", comments=["ticket 1"])
        assert (await draft.plan()).notes
        _ = await draft.apply()
        rule.action = "allow"
        assert (await draft.plan()).notes == ()
        rule.name = "b"
        (note,) = (await draft.plan()).notes
        assert 'firewall["b"]' in note


async def test_the_folder_of_one_target_is_not_taken_for_the_state_folder(
    fake: FakeVco, tmp_path: Path
) -> None:
    await record_in(fake, U1, tmp_path)
    with pytest.raises(DraftError, match="holds no state of this enterprise"):
        async with edit(fake.client(), state=tmp_path / U1.target.name):
            pass


async def test_a_target_whose_first_save_stopped_is_read(
    fake: FakeVco, tmp_path: Path
) -> None:
    edge_id = edge_named(fake, EDGE)
    (tmp_path / "lab").mkdir()
    journal = {
        "files": {
            "enterprise.yaml": f"logical_id: {LOGICAL_ID}\n",
            "ids.yaml": f"Edge {EDGE}: {edge_id}\n",
        }
    }
    (tmp_path / "lab/saving.json").write_text(json.dumps(journal))
    async with edit(fake.client(), state=tmp_path) as draft:
        with pytest.raises(DraftError, match="managed by configuration files"):
            _ = await draft.edge(EDGE)


async def test_a_plan_says_who_a_comment_added_to_a_rule_is_saved_as(
    fake: FakeVco,
) -> None:
    async with edit(fake.client()) as draft:
        firewall = (await draft.profile(PROFILE)).firewall
        name = firewall.names()[0]
        firewall[name].comments = [*(firewall[name].comments or ()), "ticket 2"]
        (note,) = (await draft.plan()).notes
    assert f'firewall["{name}"]' in note
    assert "your name and today's date" in note


async def test_a_plan_that_would_add_other_defaults_is_not_sent(fake: FakeVco) -> None:
    async with edit(fake.client()) as draft:
        _ = (await draft.profile(PROFILE)).firewall.add_last("last", action="deny")
        shown = await draft.plan()
        services = module(fake, PROFILE, "firewall")["data"]["services"]
        services["ssh"]["allowSelectedIpV6"] = []
        del services["icmp"]
        with pytest.raises(DraftError, match="reads the same, but adds other defaults"):
            _ = await draft.apply()
        now = await draft.plan()
        assert (str(now), now.filled != shown.filled) == (str(shown), True)
    assert writes(fake) == []


async def test_a_refused_rule_is_named_as_the_code_names_it(fake: FakeVco) -> None:
    async with edit(fake.client()) as draft:
        rules = (await draft.profile(PROFILE)).firewall
        rule = rules[rules.names()[-1]]
        rule.protocol, rule.source_ports = "icmp", 443
        with pytest.raises(DraftError) as refused:
            _ = await draft.plan()
    assert f'firewall["{rules.names()[-1]}"].source_ports: ' in str(refused.value)


async def test_a_create_still_pending_is_managed(fake: FakeVco, tmp_path: Path) -> None:
    keep(tmp_path, lambda s: s.set_pending(EDGE_KEY))
    await assert_edge_managed(fake, tmp_path)


async def test_an_object_recorded_under_another_name_is_managed(
    fake: FakeVco, tmp_path: Path
) -> None:
    number = edge_named(fake, EDGE)
    keep(tmp_path, lambda s: s.set_id(ResourceKey("Edge", "another"), number))
    await assert_edge_managed(fake, tmp_path)


async def test_an_object_of_the_second_of_two_targets_is_managed(
    fake: FakeVco, tmp_path: Path
) -> None:
    number = edge_named(fake, EDGE)
    keep_another_object(tmp_path)
    keep(tmp_path, lambda s: s.set_id(EDGE_KEY, number), target="second")
    await assert_edge_managed(fake, tmp_path)


async def test_state_with_no_enterprise_file_refuses_to_open(
    fake: FakeVco, tmp_path: Path
) -> None:
    (tmp_path / "lab").mkdir()
    (tmp_path / "lab/ids.yaml").write_text(f"Edge {EDGE}: 5\n")
    with pytest.raises(DraftError, match=r"^lab/enterprise\.yaml is missing"):
        async with edit(fake.client(), state=tmp_path):
            pass


RECORDED: Final[Mapping[str, Callable[[int], Act]]] = {
    "with an ID": lambda number: lambda s: s.set_id(EDGE_KEY, number),
    "as a pending create": lambda _: lambda s: s.set_pending(EDGE_KEY),
}


@pytest.mark.parametrize("recorded", RECORDED.values(), ids=RECORDED)
async def test_an_object_recorded_after_the_draft_opened_is_refused_at_apply(
    fake: FakeVco, tmp_path: Path, recorded: Callable[[int], Act]
) -> None:
    keep_another_object(tmp_path)
    async with edit(fake.client(), state=tmp_path) as draft:
        (await draft.edge(EDGE)).bgp.local_as = 65001
        assert (await draft.plan()).refused == ()
        keep(tmp_path, recorded(edge_named(fake, EDGE)))
        with pytest.raises(DraftError) as refused:
            _ = await draft.apply()
    assert str(refused.value) == (
        f"edge {EDGE} is now managed by configuration files; change it there;"
        " nothing was sent. Open a new draft for the other edits."
    )
    assert writes(fake) == []


async def test_another_enterprises_state_does_not_block_an_edit(
    fake: FakeVco, tmp_path: Path
) -> None:
    number = edge_named(fake, EDGE)
    keep_another_object(tmp_path)

    def record_others(store: Store) -> None:
        store.set_id(ResourceKey("Edge", "another"), number)
        store.set_pending(EDGE_KEY)

    keep(tmp_path, record_others, target="other", enterprise=OTHER_LOGICAL_ID)
    async with edit(fake.client(), state=tmp_path) as draft:
        (await draft.edge(EDGE)).bgp.local_as = 65001
        _ = await draft.plan()
        _ = await draft.apply()
    assert writes(fake) == [UPDATE]


def keep_nothing(_root: Path) -> None:
    pass


def keep_only_the_lock(root: Path) -> None:
    keep(root, lambda _: None)


def keep_another_enterprises(root: Path) -> None:
    keep(root, lambda s: s.set_id(EDGE_KEY, 5), enterprise=OTHER_LOGICAL_ID)


@pytest.mark.parametrize(
    "kept", [keep_nothing, keep_only_the_lock, keep_another_enterprises]
)
async def test_state_of_no_target_here_refuses_to_open(
    fake: FakeVco, tmp_path: Path, kept: Callable[[Path], None]
) -> None:
    kept(tmp_path)
    with pytest.raises(DraftError) as refused:
        async with edit(fake.client(), state=tmp_path):
            pass
    assert str(refused.value) == (
        f"{tmp_path} holds no state of this enterprise; give the folder that apply is"
        " given as --state"
    )


@needs_permissions
@pytest.mark.parametrize(
    ("name", "mode"), [(".", 0o100), ("state", 0)], ids=["itself", "its parent"]
)
async def test_a_state_folder_that_cannot_be_listed_is_refused(
    fake: FakeVco, tmp_path: Path, name: str, mode: int
) -> None:
    state = tmp_path / name
    state.mkdir(exist_ok=True)
    tmp_path.chmod(mode)
    try:
        with pytest.raises(DraftError) as refused:
            async with edit(fake.client(), state=state):
                pass
    finally:
        tmp_path.chmod(0o700)
    assert str(refused.value) == f"cannot list {state}: Permission denied"


@pytest.mark.parametrize("planned", [False, True])
@pytest.mark.parametrize(("change", "what"), LOST)
async def test_an_object_replaced_or_deleted_since_the_draft_read_it_is_refused(
    fake: FakeVco, change: Callable[[FakeVco], None], what: str, *, planned: bool
) -> None:
    message = f"edge {EDGE}: {what} {REOPEN}"
    async with edit(fake.client()) as draft:
        (await draft.edge(EDGE)).bgp.local_as = 65001
        if planned:
            _ = await draft.plan()
        change(fake)
        if planned:
            with pytest.raises(DraftError) as refused:
                _ = await draft.apply()
            assert str(refused.value) == (
                "the plan is no longer the one shown; nothing was sent. Now:\n"
                f"refused; nothing can be sent\n  {message}"
            )
        else:
            assert (await draft.plan()).refused == (message,)
    assert writes(fake) == []


@pytest.mark.parametrize(("change", "what"), LOST)
async def test_an_object_an_edited_one_names_is_refused_when_it_is_gone(
    fake: FakeVco, change: Callable[[FakeVco], None], what: str
) -> None:
    async with edit(fake.client()) as draft:
        _ = (await draft.profile(PROFILE)).firewall.add_first("a", action="deny")
        _ = await draft.plan()
        change(fake)
        assert (await draft.plan()).refused == (f"edge {EDGE}: {what} {REOPEN}",)


async def test_a_reading_that_cannot_be_held_is_refused_with_its_object(
    fake: FakeVco,
) -> None:
    first_network(fake, configuration_named(fake, PROFILE))["name"] = "v" * 1100
    async with edit(fake.client()) as draft:
        _ = (await draft.profile(PROFILE)).firewall.add_first("a", action="deny")
        with pytest.raises(
            DraftError, match=rf"^Profile {PROFILE}: .*cannot be stored"
        ):
            _ = await draft.plan()
    assert writes(fake) == []


async def test_an_apply_whose_result_cannot_be_held_closes_the_draft(
    fake: FakeVco,
) -> None:
    async with edit(fake.client()) as draft:
        rules = (await draft.profile(PROFILE)).firewall
        _ = rules.add_first("a" * 1100, action="deny")
        _ = await draft.plan()
        with pytest.raises(ApplyStoppedError) as stopped:
            _ = await draft.apply()
        with pytest.raises(DraftError, match="stopped partway; open a new draft"):
            _ = await draft.plan()
    message = str(stopped.value)
    assert message.startswith(f"a result could not be recorded: Profile {PROFILE}: ")
    assert message.endswith("What was sent is in the VCO; open a new draft.")
    assert writes(fake) == [UPDATE]
