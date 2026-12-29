import re
from decimal import Decimal
from typing import Final

import pytest
from execute_helpers import configuration_named, writes
from fake_vco import UPDATE, FakeVco, held
from fill_helpers import row_named
from pyvelo.manage.draft import DraftError, edit

PROFILE: Final = "ut1-spoke"
RULE: Final = "critical-app"


async def test_a_rule_is_added_and_edited_like_a_firewall_rule(fake: FakeVco) -> None:
    async with edit(fake.client()) as draft:
        policy = (await draft.profile(PROFILE)).business_policy
        web = policy.add_first(
            "web",
            application="Box",
            priority="low",
            scope="internet",
            routes={"internet": "backhaul"},
            backhaul_hubs=["ut1-hub-1"],
        )
        assert (web.routes.internet, web.routes.edges) == ("backhaul", "multi-path")
        plan = await draft.plan()
        (change,) = plan.changes
        assert str(change) == (
            '+ business_policy["web"], first: application Box, ip_version both,'
            " priority low, service_class transactional, routes (internet backhaul,"
            " edges multi-path, nsds direct), backhaul_hubs ut1-hub-1,"
            " steering mode auto, scope internet"
        )
        assert plan.calls == (f"write Profile {PROFILE} business policy",)
        _ = await draft.apply()
        web.routes.internet = "direct"
        web.backhaul_hubs = ()
        web.position = 2
        lines = [str(change) for change in (await draft.plan()).changes]
        assert lines == [
            f'> business_policy["{RULE}"] moved from 2 to 1, now first',
            '~ business_policy["web"].routes.internet: backhaul -> direct',
            '~ business_policy["web"].backhaul_hubs: ut1-hub-1 -> (none)',
        ]
        _ = await draft.apply()
        assert policy.names()[:2] == (RULE, "web")
        policy.remove("web")
        _ = await draft.plan()
        _ = await draft.apply()
        assert (await draft.plan()).changes == ()
    assert writes(fake) == [UPDATE] * 3


async def test_a_default_rule_is_edited_by_its_name(fake: FakeVco) -> None:
    async with edit(fake.client()) as draft:
        rules = (await draft.profile(PROFILE)).default_rules
        rule = rules["Default-Any-Other"]
        rule.priority, rule.steering.mode = "high", "preferred"
        rule.steering.transport_group = "private-wired"
        lines = {str(change) for change in (await draft.plan()).changes}
        name = 'default_rules["Default-Any-Other"]'
        assert lines == {
            f"~ {name}.priority: normal -> high",
            f"~ {name}.steering.mode: auto -> preferred",
            f"+ {name}.steering.transport_group: private-wired",
        }
        _ = await draft.apply()
        assert (await draft.plan()).changes == ()
        assert len(rules) == 4
    assert writes(fake) == [UPDATE]


@pytest.mark.parametrize("loss", [0.5, "2", Decimal("1.25"), 4])
async def test_a_loss_threshold_reads_back_as_written(
    fake: FakeVco, loss: Decimal | float | str
) -> None:
    async with edit(fake.client()) as draft:
        rule = (await draft.profile(PROFILE)).business_policy[RULE]
        rule.steering.mode, rule.steering.port = "error-correction", "GE3"
        rule.steering.loss_pct = loss
        _ = await draft.plan()
        _ = await draft.apply()
        assert rule.steering.loss_pct == Decimal(str(loss))
        assert (await draft.plan()).changes == ()


async def test_refusals_name_the_rule_and_setting_as_the_code_does(
    fake: FakeVco,
) -> None:
    async with edit(fake.client()) as draft:
        rule = (await draft.profile(PROFILE)).business_policy[RULE]
        at = f'profile {PROFILE}: business_policy["{RULE}"]'
        rule.steering.mode = "preferred"
        with pytest.raises(DraftError) as untargeted:
            _ = await draft.plan()
        assert str(untargeted.value).startswith(f"{at}.steering.mode: ")
        rule.steering.mode = "auto"
        rule.steering.transport_group = "public-wired"
        with pytest.raises(DraftError) as steering:
            _ = await draft.plan()
        assert str(steering.value).startswith(f"{at}.steering.transport_group: ")
        rule.steering.transport_group = None
        rule.routes.internet = "backhaul"
        with pytest.raises(DraftError, match=re.escape(f"{at}.backhaul_hubs: ")):
            _ = await draft.plan()
        rule.scope, rule.backhaul_hubs = "internet", ["ut1-spoke-1"]
        with pytest.raises(DraftError, match="ut1-spoke-1 is not a VPN hub"):
            _ = await draft.plan()
        with pytest.raises(DraftError, match=r"steering\.loss_pct"):
            rule.steering.loss_pct = 101
        rule.routes.internet, rule.backhaul_hubs = "multi-path", []
        rule.scope = "any"
        rule.application = "Salesforse"
        (why,) = (await draft.plan()).refused
        assert why.startswith(f"{at}.application: no application named")
    assert writes(fake) == []


async def test_a_setting_there_is_none_of_is_refused_when_adding(
    fake: FakeVco,
) -> None:
    async with edit(fake.client()) as draft:
        policy = (await draft.profile(PROFILE)).business_policy
        with pytest.raises(DraftError, match="has no setting 'internt'"):
            _ = policy.add_last(
                "a",
                priority="low",
                routes={"internt": "direct"},  # pyright: ignore[reportArgumentType] (the mistake)
            )
        assert "a" not in policy


async def test_a_rule_names_a_hub_and_a_port_that_only_the_vco_can_check(
    fake: FakeVco,
) -> None:
    settings = held(fake, configuration_named(fake, PROFILE))
    settings["data"]["segments"][0]["vpn"]["edgeToEdge"] = True
    (family,) = settings["data"]["models"].values()
    row_named(family["routedInterfaces"], "GE5")["addressing"]["type"] = "UNKNOWN"
    async with edit(fake.client()) as draft:
        branch = await draft.profile(PROFILE)
        rule = branch.business_policy.add_last(
            "10",
            priority="low",
            scope="internet",
            routes={"internet": "backhaul"},
            backhaul_hubs=["ut1-hub-1"],
            steering={"mode": "preferred", "port": "GE4"},
        )
        udp = branch.default_rules["Default-Internet-UDP"]
        udp.routes.internet, udp.backhaul_hubs = "backhaul", ["ut1-hub-1"]
        assert (await draft.plan()).refused == ()
        rule.backhaul_hubs, rule.steering.port = ["ut1-spoke-1"], "GE9"
        hub, port = (await draft.plan()).refused
        assert hub.endswith(
            ".backhaul_hubs: ut1-spoke-1 is not a VPN hub of the segment"
        )
        assert port.endswith(".steering.port: GE9 is not a port of the profile")
        rule.backhaul_hubs, rule.steering.port = ["ut1-hub-1"], "GE4"
        rule.name = "backhauled"
        _ = await draft.plan()
        _ = await draft.apply()
        assert (await draft.plan()).changes == ()
        rule.routes.internet = "direct"
        with pytest.raises(DraftError, match=r"backhaul_hubs"):
            _ = await draft.plan()


async def test_a_plan_names_the_keys_an_edited_default_rule_also_gets(
    fake: FakeVco,
) -> None:
    policy = held(fake, configuration_named(fake, PROFILE), "QOS")
    rules = policy["data"]["segments"][0]["defaults"]
    had = [set(row["action"]) for row in rules]
    async with edit(fake.client()) as draft:
        (await draft.profile(PROFILE)).default_rules[rules[0]["name"]].priority = "low"
        (added,) = (await draft.plan()).filled
        _ = await draft.apply()
    policy = held(fake, configuration_named(fake, PROFILE), "QOS")
    now = [set(row["action"]) for row in policy["data"]["segments"][0]["defaults"]]
    assert now[1:] == had[1:]
    assert now[0] - had[0] == {
        "edgeToEdgeEncryption",
        "nat",
        "natV6",
        "userDisableConditionalBh",
    }
    assert added.settings == "business policy"
    assert {name.rpartition(".")[2] for name in added.names} == now[0] - had[0]
