import copy
from typing import Any, Final

import pytest
from execute_helpers import configuration_named, writes
from fake_vco import (
    DISABLE_BACKHAUL,
    EDGE_LIST,
    ENABLE_BACKHAUL,
    ENABLE_HUB,
    UPDATE,
    FakeVco,
    held,
)
from fake_vco_seed import Row
from pyvelo.manage.bindings.helpers import as_list
from pyvelo.manage.draft import DraftError, edit

PROFILE: Final = "ut1-spoke"
HUB: Final = "ut1-hub-1"
OTHER: Final = "ut1-spoke-2"
OWN: Final = "own-1"


def _own_rule(fake: FakeVco, edge: str, **settings: Any) -> Row:
    store = fake.store
    (number,) = (n for n, row in store.edges.items() if row["name"] == edge)
    config, profile = store.stacks[number]
    module = copy.deepcopy(store.module_row(profile, "QOS"))
    module |= {"id": max(store.rows) + 1, "configurationId": config}
    (segment,) = module["data"]["segments"]
    segment["rules"], segment["defaults"] = segment["rules"][:1], []
    (rule,) = segment["rules"]
    rule["name"] = OWN
    rule["action"] |= settings
    store.rows[module["id"]] = module
    return rule["action"]


def _backhauled(fake: FakeVco) -> Row:
    vpn = _vpn(fake)
    hub = {"edgeLogicalId": vpn["backHaulEdges"][0]["logicalId"], "name": HUB}
    return {"edge2CloudRouteAction": {"routeCfg": {"backhaulEdges": [hub]}}}


def _vpn(fake: FakeVco) -> Row:
    settings = held(fake, configuration_named(fake, PROFILE))
    vpn: Row = settings["data"]["segments"][0]["vpn"]
    return vpn


async def test_hubs_are_read_and_replaced_by_assignment(fake: FakeVco) -> None:
    async with edit(fake.client()) as draft:
        branch = await draft.profile(PROFILE)
        assert (branch.vpn.hubs, branch.vpn.backhaul) == ((HUB,), (HUB,))
        branch.vpn.hubs = [HUB, OTHER]
        branch.vpn.backhaul = [OTHER, HUB]
        plan = await draft.plan()
        assert [str(change) for change in plan.changes] == [
            f"~ vpn.backhaul: {HUB} -> {OTHER}, {HUB}",
            f"~ vpn.hubs: {HUB} -> {HUB}, {OTHER}",
        ]
        assert plan.affected_edges == ()
        _ = await draft.apply()
        assert (await draft.plan()).changes == ()
        branch.vpn.backhaul = [HUB]
        _ = await draft.plan()
        _ = await draft.apply()
        assert (await draft.plan()).changes == ()
    assert writes(fake) == [
        ENABLE_HUB,
        ENABLE_BACKHAUL,
        UPDATE,
        DISABLE_BACKHAUL,
        UPDATE,
    ]


@pytest.mark.parametrize("how", ["setting off", "vpn off"])
async def test_turning_conditional_backhaul_off_names_the_edges_it_changes(
    fake: FakeVco, how: str
) -> None:
    action = _own_rule(fake, "ut1-spoke-1")
    _ = _own_rule(fake, "ut1-spoke-2", allowConditionalBh=False)
    async with edit(fake.client()) as draft:
        branch = await draft.profile(PROFILE)
        if how == "vpn off":
            branch.vpn.turn_off()
        else:
            branch.vpn.conditional_backhaul = False
        plan = await draft.plan()
        assert plan.affected_edges == ("ut1-spoke-1",)
        assert "  edge ut1-spoke-1: its own business policy rules" in str(plan)
        assert plan.notes == (
            (
                f"profile {PROFILE}: the VCO also sets its own business policy rules"
                " not to use conditional backhaul"
            ),
        )
        _ = await draft.apply()
        assert action["allowConditionalBh"] is False
        assert (await draft.plan()).changes == ()


async def test_turning_conditional_backhaul_on_again_leaves_out_rules_that_opt_out(
    fake: FakeVco,
) -> None:
    async with edit(fake.client()) as draft:
        branch = await draft.profile(PROFILE)
        branch.vpn.conditional_backhaul = False
        assert (await draft.plan()).affected_edges == ()
        _ = await draft.apply()
        _ = _own_rule(fake, "ut1-spoke-1", allowConditionalBh=False)
        _ = _own_rule(
            fake,
            "ut1-spoke-2",
            allowConditionalBh=False,
            userDisableConditionalBh=True,
        )
        branch.vpn.conditional_backhaul = True
        assert (await draft.plan()).affected_edges == ("ut1-spoke-1",)
        _ = await draft.apply()
        assert (await draft.plan()).changes == ()


async def test_an_edge_given_its_own_rule_after_the_plan_does_not_stop_the_apply(
    fake: FakeVco,
) -> None:
    async with edit(fake.client()) as draft:
        (await draft.profile(PROFILE)).vpn.conditional_backhaul = False
        assert (await draft.plan()).affected_edges == ()
        action = _own_rule(fake, "ut1-spoke-1")
        _ = await draft.apply()
        assert action["allowConditionalBh"] is False


@pytest.mark.parametrize("how", ["replaced", "vpn off"])
async def test_a_hub_that_an_edges_own_rule_uses_cannot_be_dropped(
    fake: FakeVco, how: str
) -> None:
    _ = _own_rule(fake, "ut1-spoke-1", **_backhauled(fake))
    async with edit(fake.client()) as draft:
        branch = await draft.profile(PROFILE)
        if how == "vpn off":
            branch.vpn.turn_off()
        else:
            branch.vpn.hubs, branch.vpn.backhaul = [OTHER], [OTHER]
        plan = await draft.plan()
        assert plan.refused == (
            (
                f"profile {PROFILE}: VPN hub {HUB} is still used by edge ut1-spoke-1's"
                f' own business policy rule "{OWN}"; change that rule first'
            ),
        )
        with pytest.raises(DraftError):
            _ = await draft.apply()
    assert writes(fake) == []


async def test_an_edges_rule_that_states_no_conditional_backhaul_is_affected(
    fake: FakeVco,
) -> None:
    del _own_rule(fake, "ut1-spoke-1")["allowConditionalBh"]
    async with edit(fake.client()) as draft:
        (await draft.profile(PROFILE)).vpn.conditional_backhaul = False
        assert (await draft.plan()).affected_edges == ("ut1-spoke-1",)


async def test_an_edit_of_something_else_reads_no_edges(fake: FakeVco) -> None:
    _ = _own_rule(fake, "ut1-spoke-1")
    async with edit(fake.client()) as draft:
        branch = await draft.profile(PROFILE)
        branch.business_policy["critical-app"].priority = "low"
        plan = await draft.plan()
        assert (plan.affected_edges, plan.refused) == ((), ())
    listed = [params for method, params in fake.calls if method == EDGE_LIST]
    assert not any("configuration" in as_list(each.get("with")) for each in listed)


async def test_a_hub_whose_own_profile_has_a_vpn_that_cannot_be_read_can_be_added(
    fake: FakeVco,
) -> None:
    store = fake.store
    (hub,) = (n for n, row in store.edges.items() if row["name"] == HUB)
    settings = held(fake, store.stacks[hub].profile)["data"]["segments"][0]
    settings["vpn"] = {**_vpn(fake), "edgeToEdge": True}
    async with edit(fake.client()) as draft:
        branch = await draft.profile(PROFILE)
        branch.vpn.hubs = [HUB, OTHER]
        assert (await draft.plan()).refused == ()


@pytest.mark.parametrize(
    ("hubs", "told"),
    [
        (["ut1-hub-9"], "no edge is named 'ut1-hub-9'"),
        ([HUB, HUB], f"vpn.hubs: listed more than once: {HUB}"),
        ([OTHER], f"Edge {HUB} is a backhaul hub but not a hub"),
        (
            [],
            f"profile {PROFILE}: vpn.conditional_backhaul: conditional",
        ),
    ],
)
async def test_hubs_that_cannot_work_are_refused(
    fake: FakeVco, hubs: list[str], told: str
) -> None:
    async with edit(fake.client()) as draft:
        branch = await draft.profile(PROFILE)
        branch.vpn.hubs = hubs
        if not hubs:
            branch.vpn.backhaul = []
        assert told in str(await draft.plan())
        assert 'segments["Global Segment"]' not in str(await draft.plan())
    assert writes(fake) == []
