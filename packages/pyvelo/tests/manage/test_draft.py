from pathlib import Path
from typing import Final

import pytest
from execute_helpers import (
    U1,
    device_settings_row,
    ids_of,
    record_all,
    sent_since,
    writes,
)
from fake_vco import UPDATE, FakeVco
from fake_vco_seed import Row
from lab_stages import SPOKE_EDGES_STAGE
from pyvelo.core.json import ABSENT, Json, copy_json
from pyvelo.manage.draft import (
    ApplyStoppedError,
    DraftError,
    edit,
)
from pyvelo.manage.state_folder import FolderStore

PROFILE: Final = "ut1-spoke"
EDGE: Final = "ut1-hub-1"
GROUP: Final = "ut1-dc-servers"


@pytest.fixture
def fake() -> FakeVco:
    return FakeVco(SPOKE_EDGES_STAGE)


def configuration(fake: FakeVco, name: str) -> int:
    for number, row in fake.store.edges.items():
        if row["name"] == name:
            return fake.store.stacks[number].edge
    (found,) = (n for n, r in fake.store.configurations.items() if r["name"] == name)
    return found


def module(fake: FakeVco, name: str, which: str) -> Row:
    return fake.store.module_row(configuration(fake, name), which)


def differing(before: Json, after: Json, at: str = "") -> set[str]:
    if isinstance(before, dict) and isinstance(after, dict):
        return {
            path
            for key in before.keys() | after.keys()
            for path in differing(before.get(key), after.get(key), f"{at}.{key}")
        }
    if isinstance(before, list) and isinstance(after, list):
        if len(before) != len(after):
            return {at}
        return {
            path
            for one, two in zip(before, after, strict=True)
            for path in differing(one, two, at)
        }
    return set() if before == after else {at}


def make_vlan_unreadable(fake: FakeVco, name: str) -> None:
    row = device_settings_row(fake, configuration(fake, name))
    row["data"]["lan"]["networks"][0]["dhcp"]["leaseTimeSeconds"] = "soon"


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
        assert plan.filled
        applied = await draft.apply()
        assert applied.changes == plan.changes
        assert edge.bgp.local_as == 65001
    assert writes(fake) == [UPDATE]
    after = module(fake, EDGE, "deviceSettings")["data"]
    changed = {p for p in differing(before, after) if "bgp" in p}
    assert changed == {".segments.bgp.ASN"}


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
    make_vlan_unreadable(fake, PROFILE)
    async with edit(fake.client()) as draft:
        profile = await draft.profile(PROFILE)
        _ = profile.firewall.add_first("a", action="deny")
        plan = await draft.plan()
        assert plan.refused == ()
        _ = await draft.apply()
        assert profile.firewall.names()[0] == "a"
    ((_, sent),) = sent_since(fake)
    assert sent["id"] == module(fake, PROFILE, "firewall")["id"]


def make_port_unreadable(fake: FakeVco, name: str) -> None:
    settings = module(fake, name, "deviceSettings")["data"]
    settings["routedInterfaces"][0]["override"] = "bad"


async def test_an_unreadable_setting_of_a_hub_does_not_block_a_profile(
    fake: FakeVco,
) -> None:
    make_port_unreadable(fake, EDGE)
    async with edit(fake.client()) as draft:
        profile = await draft.profile(PROFILE)
        _ = profile.firewall.add_first("a", action="deny")
        assert (await draft.plan()).refused == ()
        _ = await draft.apply()
    assert writes(fake) == [UPDATE]


async def test_an_unreadable_setting_blocks_what_is_saved_with_it(
    fake: FakeVco,
) -> None:
    make_port_unreadable(fake, EDGE)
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
        with pytest.raises(ApplyStoppedError, match="stopped after 1 of 2 writes"):
            _ = await draft.apply()
        with pytest.raises(DraftError, match="open a new draft"):
            _ = await draft.plan()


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
    await record_all(fake, U1, FolderStore(tmp_path, U1.target.name))
    assert ids_of(tmp_path)
    async with edit(fake.client(), state=tmp_path) as draft:
        with pytest.raises(DraftError, match="managed by configuration files"):
            _ = await draft.edge(EDGE)
    with pytest.raises(DraftError, match="there is no state folder"):
        async with edit(fake.client(), state=tmp_path / "none"):
            pass
