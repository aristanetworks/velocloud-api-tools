from collections.abc import Callable
from pathlib import Path
from typing import Final

import pytest
from draft_helpers import REOPEN, keep, module, stored_object
from execute_helpers import sent_since, writes
from fake_vco import UPDATE, FakeVco
from fake_vco_groups import INSERT_GROUP
from fake_vco_renames import UPDATE_GROUP
from pyvelo.manage.draft import ApplyStoppedError, Draft, DraftError, edit
from pyvelo.manage.model import ResourceKey

PROFILE: Final = "ut1-spoke"
GROUP: Final = "ut1-dc-servers"
OPEN_IT: Final = (
    f"address group {GROUP.upper()}: address group {GROUP} has this name; open it with"
    f" address_group('{GROUP}')"
)
TAKEN: Final = "address groups and service groups cannot share a name"


async def test_a_group_of_each_kind_is_created_before_the_rule_that_uses_it(
    fake: FakeVco,
) -> None:
    async with edit(fake.client()) as draft:
        visitors = draft.new_address_group("visitors", prefixes=["10.30.0.0/16"])
        _ = draft.new_service_group("web", tcp=[80, 443])
        _ = (await draft.profile(PROFILE)).firewall.add_first(
            "allow-web",
            action="allow",
            source={"address_group": "visitors"},
            destination={"service_group": "web"},
        )
        plan = await draft.plan()
        assert str(plan).splitlines()[:7] == [
            "address group visitors",
            "  + created",
            "  + prefixes: 10.30.0.0/16",
            "service group web",
            "  + created",
            "  + tcp: 80",
            "  + tcp: 443",
        ]
        assert writes(fake) == []
        _ = await draft.apply()
        assert (await draft.plan()).changes == ()
        visitors.add(domains=["login.example.com"])
        assert "shared" in str(await draft.plan())
        _ = await draft.apply()
        assert (await draft.plan()).changes == ()
    assert writes(fake) == [INSERT_GROUP, INSERT_GROUP, UPDATE, UPDATE_GROUP]
    match = module(fake, PROFILE, "firewall")["data"]["segments"][0]["outbound"][0]
    assert (
        match["match"]["sAddressGroup"] == stored_object(fake, "visitors")["logicalId"]
    )
    assert match["match"]["dPortGroup"] == stored_object(fake, "web")["logicalId"]
    async with edit(fake.client()) as draft:
        assert (await draft.address_group("visitors")).domains == ("login.example.com",)
        _ = await draft.profile(PROFILE)
        assert (await draft.plan()).changes == ()


async def test_a_new_group_that_no_rule_uses_is_created(fake: FakeVco) -> None:
    async with edit(fake.client()) as draft:
        web = draft.new_service_group("web")
        with pytest.raises(DraftError, match=r"^service group web: .*empty"):
            _ = await draft.plan()
        web.add(udp=[53])
        assert await draft.service_group("web") == web
        plan = await draft.plan()
        assert (plan.refused, len(plan.calls), plan.notes) == ((), 1, ())
        _ = await draft.apply()
    assert stored_object(fake, "web")["type"] == "port_group"


async def test_a_new_group_edited_after_the_plan_is_planned_again(
    fake: FakeVco,
) -> None:
    async with edit(fake.client()) as draft:
        _ = await draft.plan()
        _ = draft.new_address_group("visitors", prefixes=["10.30.0.0/16"])
        with pytest.raises(DraftError, match="edited since plan"):
            _ = await draft.apply()
    assert writes(fake) == []


@pytest.mark.parametrize(
    ("add", "told"),
    [
        (
            lambda d: d.new_address_group(GROUP.upper(), prefixes=["10.30.0.0/16"]),
            OPEN_IT,
        ),
        (
            lambda d: d.new_service_group(GROUP, tcp=[80]),
            f"service group {GROUP}: address group {GROUP} has this name; {TAKEN}",
        ),
        (
            lambda d: d.new_address_group("Web", prefixes=["10.30.0.0/16"]),
            f"address group Web: service group web has this name; {TAKEN}",
        ),
    ],
)
async def test_a_name_in_use_is_refused_whatever_its_case_or_kind(
    fake: FakeVco, add: Callable[[Draft], object], told: str
) -> None:
    async with edit(fake.client()) as draft:
        _ = draft.new_service_group("web", tcp=[80])
        with pytest.raises(DraftError) as refused:
            _ = add(draft)
        assert str(refused.value) == told
        assert len((await draft.plan()).calls) == 1
    assert writes(fake) == []


async def test_a_bad_setting_leaves_no_new_group(fake: FakeVco) -> None:
    async with edit(fake.client()) as draft:
        with pytest.raises(DraftError, match="address group visitors: prefixes"):
            _ = draft.new_address_group("visitors", prefixes=["10.30.0.0/99"])
        with pytest.raises(DraftError, match="no address group is named 'visitors'"):
            _ = await draft.address_group("visitors")
        with pytest.raises(DraftError, match="service group : name"):
            _ = draft.new_service_group("", tcp=[80])
        assert (await draft.plan()).changes == ()


def add_service_group(draft: Draft, name: str) -> None:
    _ = draft.new_service_group(name, tcp=[443])


def add_address_group(draft: Draft, name: str) -> None:
    _ = draft.new_address_group(name, prefixes=["10.30.0.0/16"])


@pytest.mark.parametrize(
    ("add", "name", "told"),
    [
        (add_service_group, "web", f"created {REOPEN}"),
        (add_service_group, "WEB", "the VCO now has service group WEB under this name"),
        (add_address_group, "web", "the VCO now has address group web under this name"),
    ],
)
async def test_a_name_taken_in_the_vco_after_the_edit_is_refused(
    fake: FakeVco, add: Callable[[Draft, str], None], name: str, told: str
) -> None:
    async with edit(fake.client()) as draft, edit(fake.client()) as other:
        _ = draft.new_service_group("web", tcp=[80])
        _ = await draft.plan()
        add(other, name)
        _ = await other.plan()
        _ = await other.apply()
        with pytest.raises(DraftError, match="nothing was sent"):
            _ = await draft.apply()
        (why,) = (await draft.plan()).refused
    assert why.startswith(f"service group web: {told}")
    assert why.endswith("open a new draft")
    assert writes(fake) == [INSERT_GROUP]


async def test_a_name_that_a_used_group_is_renamed_to_is_refused(
    fake: FakeVco,
) -> None:
    async with edit(fake.client()) as draft:
        rules = (await draft.profile(PROFILE)).firewall
        _ = rules.add_first("a", action="deny", source={"address_group": GROUP})
        _ = draft.new_address_group("aaa", prefixes=["10.30.0.0/16"])
        _ = draft.new_service_group("web", tcp=[80])
        stored_object(fake, GROUP)["name"] = "web"
        (*_, why) = (await draft.plan()).refused
        assert why.startswith("service group web: the VCO now has address group web")
    assert writes(fake) == []


async def test_a_name_whose_create_by_files_is_pending_is_refused(
    fake: FakeVco, tmp_path: Path
) -> None:
    keep(tmp_path, lambda s: s.set_pending(ResourceKey("ServiceGroup", "web")))
    async with edit(fake.client(), state=tmp_path) as draft:
        with pytest.raises(DraftError, match="configuration files are creating"):
            _ = draft.new_service_group("web", tcp=[80])
        with pytest.raises(DraftError, match="configuration files are creating"):
            _ = draft.new_address_group("Web", prefixes=["10.30.0.0/16"])


async def test_a_new_group_that_files_start_to_create_is_refused_at_apply(
    fake: FakeVco, tmp_path: Path
) -> None:
    keep(tmp_path, lambda s: s.set_id(ResourceKey("Edge", "elsewhere"), 999_999))
    async with edit(fake.client(), state=tmp_path) as draft:
        _ = draft.new_service_group("web", tcp=[80])
        _ = await draft.plan()
        keep(tmp_path, lambda s: s.set_pending(ResourceKey("ServiceGroup", "web")))
        with pytest.raises(
            DraftError, match="web: configuration files are now creating"
        ):
            _ = await draft.apply()
    assert writes(fake) == []


async def test_a_lost_answer_to_a_create_closes_the_draft_and_a_new_one_goes_on(
    fake: FakeVco,
) -> None:
    fake.lose_next(INSERT_GROUP)
    async with edit(fake.client()) as draft:
        _ = draft.new_service_group("web", tcp=[80])
        rules = (await draft.profile(PROFILE)).firewall
        _ = rules.add_first("a", action="allow", destination={"service_group": "web"})
        _ = await draft.plan()
        with pytest.raises(ApplyStoppedError, match="stopped at write 1 of 2"):
            _ = await draft.apply()
        with pytest.raises(DraftError, match="open a new draft"):
            _ = await draft.plan()
    assert writes(fake) == [INSERT_GROUP]
    async with edit(fake.client()) as draft:
        with pytest.raises(DraftError, match="open it with service_group"):
            _ = draft.new_service_group("web", tcp=[80])
        assert (await draft.service_group("web")).tcp == (80,)
        rules = (await draft.profile(PROFILE)).firewall
        _ = rules.add_first("a", action="allow", destination={"service_group": "web"})
        _ = await draft.plan()
        _ = await draft.apply()
        assert (await draft.plan()).changes == ()
    assert writes(fake) == [INSERT_GROUP, UPDATE]


async def test_a_failed_create_sends_nothing_after_it(fake: FakeVco) -> None:
    fake.fail_next(INSERT_GROUP)
    async with edit(fake.client()) as draft:
        _ = draft.new_service_group("web", tcp=[80])
        rules = (await draft.profile(PROFILE)).firewall
        _ = rules.add_first("a", action="allow", destination={"service_group": "web"})
        _ = await draft.plan()
        with pytest.raises(ApplyStoppedError, match="Nothing was written before it"):
            _ = await draft.apply()
    assert writes(fake) == [INSERT_GROUP]


async def test_a_rule_that_misspells_a_new_group_is_told_its_name(
    fake: FakeVco,
) -> None:
    async with edit(fake.client()) as draft:
        _ = draft.new_service_group("web", tcp=[80])
        rules = (await draft.profile(PROFILE)).firewall
        _ = rules.add_first("a", action="allow", destination={"service_group": "wbe"})
        (why,) = (await draft.plan()).refused
        told = "no service group is named 'wbe'; there is: web"
        assert why.endswith(told)
        with pytest.raises(DraftError, match=told):
            _ = await draft.service_group("wbe")
    assert sent_since(fake) == []
