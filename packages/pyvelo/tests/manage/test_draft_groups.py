from collections.abc import Callable
from ipaddress import IPv4Network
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
from execute_helpers import sent_since, writes
from fake_vco import UPDATE, FakeVco
from fake_vco_renames import UPDATE_GROUP
from fake_vco_seed import Row
from pyvelo.manage.draft import ApplyStoppedError, DraftError, edit
from pyvelo.manage.draft.handles import FirewallRulesHandle
from pyvelo.manage.model import ResourceKey
from pyvelo.manage.model.common import PortRange
from pyvelo.manage.model.service_group import IcmpMatch

PROFILE: Final = "ut1-spoke"
GROUP: Final = "ut1-dc-servers"
SERVICES: Final = "ut1-services"
GROUP_KEY: Final = ResourceKey("AddressGroup", GROUP)


@pytest.fixture
def services(fake: FakeVco) -> Row:
    row = stored_object(fake, GROUP) | {
        "id": 77_001,
        "logicalId": "00000000-0000-4000-8000-000000077001",
        "name": SERVICES,
        "type": "port_group",
        "data": [{"proto": 6, "port_low": 443, "port_high": 443}],
    }
    fake.store.objects[77_001] = row
    return row


async def test_entries_are_added_and_removed_in_one_call(fake: FakeVco) -> None:
    async with edit(fake.client()) as draft:
        servers = await draft.address_group(GROUP)
        before = servers.prefixes
        servers.add(prefixes=["10.30.0.0/16"], domains=["login.example.com"])
        servers.remove(prefixes=before)
        plan = await draft.plan()
        shared = f"address group {GROUP}: shared, so the change reaches every rule"
        assert str(plan).splitlines() == [
            f"address group {GROUP}",
            "  + domains: login.example.com",
            "  + prefixes: 10.30.0.0/16",
            *(f"  - prefixes: {prefix}" for prefix in before),
            "writes",
            f"  update AddressGroup {GROUP} domains, prefixes",
            "note",
            f"  {shared} that uses it",
        ]
        _ = await draft.apply()
        assert servers.prefixes == (IPv4Network("10.30.0.0/16"),)
        assert (await draft.plan()).changes == ()
    assert writes(fake) == [UPDATE_GROUP]
    address, domain = stored_object(fake, GROUP)["data"]
    assert (address["ip"], domain["domain"]) == ("10.30.0.0", "login.example.com")


async def test_a_service_groups_entries_of_every_kind_are_edited(
    fake: FakeVco, services: Row
) -> None:
    async with edit(fake.client()) as draft:
        web = await draft.service_group(SERVICES)
        web.add(
            tcp=[80, 443, {"low": 8000, "high": 8100}], udp=[53], icmp=[{"type": 8}]
        )
        web.remove(tcp=[443])
        assert str(await draft.plan()).splitlines()[1:9] == [
            "  + icmp: type 8",
            "  - tcp: 443",
            "  + tcp: 80",
            "  + tcp: low 8000, high 8100",
            "  + udp: 53",
            "writes",
            f"  update ServiceGroup {SERVICES} icmp, tcp, udp",
            "note",
        ]
        assert web.tcp == (80, PortRange(low=8000, high=8100))
        assert web.icmp == (IcmpMatch(type=8),)
        _ = await draft.plan()
        _ = await draft.apply()
        web.remove(tcp=[{"low": 8000, "high": 8100}], icmp=[{"type": 8}])
        _ = await draft.plan()
        _ = await draft.apply()
        assert (await draft.plan()).changes == ()
    assert services["data"] == [
        {"proto": 6, "port_low": 80, "port_high": 80},
        {"proto": 17, "port_low": 53, "port_high": 53},
    ]


async def test_a_whole_list_is_assigned(fake: FakeVco) -> None:
    async with edit(fake.client()) as draft:
        servers = await draft.address_group(GROUP)
        servers.prefixes = ["10.40.0.0/16", "10.30.0.0/16"]
        _ = await draft.plan()
        _ = await draft.apply()
    assert [row["ip"] for row in stored_object(fake, GROUP)["data"]] == [
        "10.30.0.0",
        "10.40.0.0",
    ]


async def test_an_entry_already_there_is_not_added_again(fake: FakeVco) -> None:
    stored_object(fake, GROUP)["data"].append({"domain": "Login.example.com"})
    async with edit(fake.client()) as draft:
        servers = await draft.address_group(GROUP)
        servers.add(prefixes=servers.prefixes, domains=["login.example.com"])
        assert (await draft.plan()).changes == ()
        servers.remove(domains=["LOGIN.example.com"])
        assert servers.domains == ()


async def test_an_entry_given_twice_counts_once(fake: FakeVco) -> None:
    async with edit(fake.client()) as draft:
        servers = await draft.address_group(GROUP)
        before = servers.prefixes
        twice = ["10.30.0.0/16", "10.30.0.0/16"]
        servers.add(prefixes=twice, domains=["a.example.com", "A.example.com"])
        servers.remove(prefixes=twice)
        assert (servers.prefixes, len(servers.domains)) == (before, 1)


async def test_a_lost_answer_to_a_group_edit_names_its_one_write(
    fake: FakeVco,
) -> None:
    fake.lose_next(UPDATE_GROUP)
    async with edit(fake.client()) as draft:
        servers = await draft.address_group(GROUP)
        servers.add(prefixes=["10.30.0.0/16"], domains=["a.example.com"])
        _ = await draft.plan()
        with pytest.raises(
            ApplyStoppedError, match=r"write 1 of 1 .*domains, prefixes"
        ):
            _ = await draft.apply()
    assert writes(fake) == [UPDATE_GROUP]


async def test_removing_an_entry_that_is_not_there_is_refused_and_lists_those_there_are(
    fake: FakeVco, services: Row
) -> None:
    del services
    async with edit(fake.client()) as draft:
        servers = await draft.address_group(GROUP)
        before = servers.prefixes
        with pytest.raises(DraftError) as refused:
            servers.remove(prefixes=[*before, "10.1.0.0/16"])
        assert str(refused.value) == (
            f"address group {GROUP}: prefixes has no 10.1.0.0/16; there is:"
            f" {', '.join(map(str, before))}"
        )
        assert servers.prefixes == before
        web = await draft.service_group(SERVICES)
        with pytest.raises(DraftError, match=r"tcp has no \{low: 1, high: 2\};"):
            web.remove(tcp=[443, {"low": 1, "high": 2}])
        assert web.tcp == (443,)


async def test_a_bad_entry_is_refused_on_its_line_and_changes_nothing(
    fake: FakeVco,
) -> None:
    async with edit(fake.client()) as draft:
        servers = await draft.address_group(GROUP)
        before = servers.prefixes
        with pytest.raises(DraftError, match=rf"^address group {GROUP}: domains"):
            servers.add(prefixes=["10.1.0.0/16"], domains=["no_host"])
        with pytest.raises(
            DraftError, match=r"prefixes: '10.1.1.1/16': .*IPv4 network"
        ):
            servers.add(prefixes=["10.1.0.0/16", "10.1.1.1/16"])
        assert servers.prefixes == before


async def test_a_group_left_empty_is_refused(fake: FakeVco) -> None:
    async with edit(fake.client()) as draft:
        servers = await draft.address_group(GROUP)
        servers.prefixes = []
        with pytest.raises(DraftError, match="the group is empty"):
            _ = await draft.plan()
    assert writes(fake) == []


async def test_a_group_and_a_profile_that_uses_it_are_edited_in_one_draft(
    fake: FakeVco,
) -> None:
    async with edit(fake.client()) as draft:
        servers = await draft.address_group(GROUP)
        rules = (await draft.profile(PROFILE)).firewall
        rule = rules.add_first("a", action="deny", source={"address_group": GROUP})
        for prefix in ("10.30.0.0/16", "10.31.0.0/16"):
            servers.add(prefixes=[prefix])
            rule.action = "allow" if rule.action == "deny" else "deny"
            plan = await draft.plan()
            assert (plan.refused, len(plan.calls)) == ((), 2)
            _ = await draft.apply()
            assert (await draft.plan()).changes == ()
    assert writes(fake) == [UPDATE_GROUP, UPDATE] * 2
    async with edit(fake.client()) as draft:
        assert (await draft.plan()).changes == ()


async def test_a_group_opened_after_a_rule_that_names_it_is_edited(
    fake: FakeVco,
) -> None:
    async with edit(fake.client()) as draft:
        _ = await draft.profile(PROFILE)
        _ = await draft.plan()
        (await draft.address_group(GROUP)).add(prefixes=["10.30.0.0/16"])
        _ = await draft.plan()
        _ = await draft.apply()
    assert writes(fake) == [UPDATE_GROUP]


@pytest.mark.parametrize(
    ("change", "told"),
    [
        (
            change_group,
            f'address group {GROUP}: domains["other.example.com"] changed {REOPEN}',
        ),
        (delete_group, f"address group {GROUP}: deleted {REOPEN}"),
        (replace_group, f"address group {GROUP}: replaced {REOPEN}"),
    ],
)
async def test_a_group_changed_since_the_draft_read_it_is_refused(
    fake: FakeVco, change: Callable[[FakeVco, str], None], told: str
) -> None:
    async with edit(fake.client()) as draft:
        (await draft.address_group(GROUP)).add(prefixes=["10.30.0.0/16"])
        _ = await draft.plan()
        change(fake, GROUP)
        with pytest.raises(DraftError, match="nothing was sent"):
            _ = await draft.apply()
        assert (await draft.plan()).refused == (told,)
    assert writes(fake) == []


def use_group(rules: FirewallRulesHandle) -> None:
    _ = rules.add_first("a", action="deny", source={"address_group": GROUP})


async def test_a_group_that_a_rule_names_and_someone_renamed_is_refused(
    fake: FakeVco,
) -> None:
    async with edit(fake.client()) as draft:
        use_group((await draft.profile(PROFILE)).firewall)
        stored_object(fake, GROUP)["name"] = "guests"
        assert (await draft.plan()).refused == (
            f"address group {GROUP}: renamed {REOPEN}",
        )
    assert writes(fake) == []


async def test_a_group_renamed_while_an_apply_runs_closes_the_draft(
    fake: FakeVco,
) -> None:
    async with edit(fake.client()) as draft:
        use_group((await draft.profile(PROFILE)).firewall)
        _ = await draft.plan()
        fake.edit_before_next(
            UPDATE, lambda: stored_object(fake, GROUP).update(name="guests")
        )
        assert len((await draft.apply()).calls) == 1
        with pytest.raises(DraftError) as closed:
            _ = await draft.address_group(GROUP)
    assert str(closed.value) == f"address group {GROUP}: renamed {REOPEN}"


async def test_a_group_that_cannot_be_fully_read_is_not_edited(fake: FakeVco) -> None:
    stored_object(fake, GROUP)["data"].append(
        {"ip": "10.1.0.0", "mask": "255.0.255.0", "rule_type": "wildcard"}
    )
    async with edit(fake.client()) as draft:
        servers = await draft.address_group(GROUP)
        with pytest.raises(DraftError, match="prefixes cannot be read"):
            servers.add(prefixes=["10.30.0.0/16"])
        servers.add(domains=["login.example.com"])
        (why,) = (await draft.plan()).refused
    assert why.startswith(f'address group {GROUP}: domains["login.example.com"] cannot')
    assert writes(fake) == []


async def test_a_group_that_files_manage_is_refused(
    fake: FakeVco, tmp_path: Path
) -> None:
    keep(tmp_path, lambda s: s.set_id(GROUP_KEY, stored_object(fake, GROUP)["id"]))
    async with edit(fake.client(), state=tmp_path) as draft:
        with pytest.raises(DraftError, match="managed by configuration files"):
            _ = await draft.address_group(GROUP)


async def test_a_group_that_files_take_over_after_the_plan_is_refused_at_apply(
    fake: FakeVco, tmp_path: Path
) -> None:
    keep(tmp_path, lambda s: s.set_id(ResourceKey("Edge", "elsewhere"), 999_999))
    async with edit(fake.client(), state=tmp_path) as draft:
        (await draft.address_group(GROUP)).add(prefixes=["10.30.0.0/16"])
        _ = await draft.plan()
        keep(tmp_path, lambda s: s.set_id(GROUP_KEY, stored_object(fake, GROUP)["id"]))
        with pytest.raises(DraftError, match=f"{GROUP} is now managed by"):
            _ = await draft.apply()
    assert writes(fake) == []


async def test_a_name_no_group_has_is_refused_with_the_names_there_are(
    fake: FakeVco, services: Row
) -> None:
    async with edit(fake.client()) as draft:
        with pytest.raises(DraftError, match=f"no address group is named.*{GROUP}"):
            _ = await draft.address_group(SERVICES)
        assert (await draft.service_group(SERVICES)).name == services["name"]
    assert sent_since(fake) == []


async def test_a_rule_module_keeps_the_groups_new_entries(fake: FakeVco) -> None:
    async with edit(fake.client()) as draft:
        servers = await draft.address_group(GROUP)
        rules = (await draft.profile(PROFILE)).firewall
        _ = rules.add_first("a", action="deny")
        servers.add(prefixes=["10.30.0.0/16"])
        _ = await draft.plan()
        _ = await draft.apply()
    refs = module(fake, PROFILE, "firewall")["refs"]["objectGroup:addressGroup"]
    rows = refs if isinstance(refs, list) else [refs]
    assert [r["data"] for r in rows if r["name"] == GROUP] == [
        stored_object(fake, GROUP)["data"]
    ]
