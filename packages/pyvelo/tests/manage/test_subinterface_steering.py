from pathlib import Path
from typing import Final

import pytest
from execute_helpers import (
    configuration_named,
    device_settings_row,
    run,
    u1_applied,
    writes,
)
from fake_vco import FakeVco, held
from fake_vco_seed import Row
from pyvelo.manage.bindings.policy_action_get import ROUTE_ACTIONS
from pyvelo.manage.draft import edit as draft_edit
from schedule_edits import SPOKE_FILE
from schedule_helpers import copy_hub_and_spokes, edit, load

PROFILE: Final = "ut1-spoke"
ROUTES: Final = "          routes: {edges: auto, nsds: auto}\n"
STEERED: Final = (
    "          routes: {internet: direct, edges: auto, nsds: auto}\n"
    "          steering: {mode: mandatory, port: GE3, subinterface: 100}\n"
)
GE3: Final = "      GE3: {mode: routed, role: wan, addressing: dhcp}\n"


def subinterface(number: int, **changed: object) -> Row:
    made: Row = {"subinterfaceId": number, "subinterfaceType": "SUB_INTERFACE"}
    return made | {"disabled": False} | changed


def ports(fake: FakeVco, name: str) -> list[Row]:
    settings = device_settings_row(fake, configuration_named(fake, PROFILE))
    families = settings["data"]["models"].values()
    rows = [row for family in families for row in family["routedInterfaces"]]
    return [row for row in rows if row["name"] == name]


def give(fake: FakeVco, *rows: Row) -> None:
    for port in ports(fake, "GE3"):
        port["subinterfaces"] = list(rows)


def stored_targets(fake: FakeVco) -> list[tuple[str, str, int]]:
    policy = held(fake, configuration_named(fake, PROFILE), "QOS")
    rules = policy["data"]["segments"][0]["rules"]
    (action,) = (r["action"] for r in rules if r["name"] == "critical-app")
    routes = [action[key] for key in ROUTE_ACTIONS]
    return [(r["interface"], r["wanlink"], r["subinterfaceId"]) for r in routes]


async def test_a_file_steers_a_rule_to_a_subinterface_and_back(tmp_path: Path) -> None:
    fake, state = await u1_applied(tmp_path)
    give(fake, subinterface(100))
    files = copy_hub_and_spokes(tmp_path)
    edit(files, SPOKE_FILE, ROUTES, STEERED)
    assert (await run(fake, load(files), state)).ok
    assert stored_targets(fake) == [("GE3", "GE3", 100)] * 3
    since = len(fake.calls)
    assert (await run(fake, load(files), state)).ok
    assert writes(fake, since) == []
    edit(files, SPOKE_FILE, ", subinterface: 100", "")
    assert (await run(fake, load(files), state)).ok
    assert stored_targets(fake) == [("GE3", "GE3", -1)] * 3


@pytest.mark.parametrize(
    ("rows", "named"),
    [
        ((), "(none)"),
        ((subinterface(100, disabled=True), subinterface(200)), "200"),
        ((subinterface(100, subinterfaceType="SECONDARY_IP"),), "(none)"),
    ],
    ids=["missing", "disabled", "secondary IP"],
)
async def test_an_unusable_subinterface_is_refused_before_any_write(
    tmp_path: Path, rows: tuple[Row, ...], named: str
) -> None:
    fake, state = await u1_applied(tmp_path)
    give(fake, *rows)
    files = copy_hub_and_spokes(tmp_path)
    edit(files, SPOKE_FILE, ROUTES, STEERED)
    since = len(fake.calls)
    report = await run(fake, load(files), state)
    assert report.refused is not None
    assert report.refused.endswith(
        ".steering.subinterface: GE3 has no enabled subinterface 100; add it in the"
        f" VCO first, or name one of: {named}"
    )
    assert writes(fake, since) == []


async def test_a_new_profile_steering_to_a_subinterface_is_refused(
    tmp_path: Path,
) -> None:
    fake = FakeVco()
    files = copy_hub_and_spokes(tmp_path)
    edit(files, SPOKE_FILE, ROUTES, STEERED)
    report = await run(fake, load(files), tmp_path / "state")
    assert "GE3 has no enabled subinterface 100" in (report.refused or "")
    assert writes(fake) == []


@pytest.mark.parametrize(
    "port",
    [
        "      GE3: {mode: routed, role: lan, addressing: dhcp}\n",
        "      GE3: {mode: access, vlan: corp}\n",
        "      GE3: {mode: disabled}\n",
    ],
    ids=["LAN", "switched", "disabled"],
)
async def test_a_port_change_that_takes_a_used_subinterface_is_refused(
    tmp_path: Path, port: str
) -> None:
    fake, state = await u1_applied(tmp_path)
    give(fake, subinterface(100))
    files = copy_hub_and_spokes(tmp_path)
    edit(files, SPOKE_FILE, ROUTES, STEERED)
    assert (await run(fake, load(files), state)).ok
    edit(files, SPOKE_FILE, GE3, port)
    since = len(fake.calls)
    report = await run(fake, load(files), state)
    assert report.refused is not None
    assert report.refused.endswith(
        "models.edge6X0.interfaces.GE3: this takes subinterface 100 of GE3 out of use;"
        ' business policy rule "critical-app" steers to it'
    )
    assert writes(fake, since) == []


async def test_a_rule_steering_to_a_disabled_port_s_subinterface_is_refused(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    give(fake, subinterface(100))
    for port in ports(fake, "GE3"):
        port["disabled"] = True
    files = copy_hub_and_spokes(tmp_path)
    edit(files, SPOKE_FILE, GE3, "      GE3: {mode: disabled}\n")
    edit(files, SPOKE_FILE, ROUTES, STEERED)
    since = len(fake.calls)
    report = await run(fake, load(files), state)
    assert report.refused is not None
    assert report.refused.endswith(
        ".steering.subinterface: the profile's GE3 is disabled, switched or changes"
        " role, so its subinterface 100 is not usable"
    )
    assert writes(fake, since) == []


async def test_a_lost_subinterface_does_not_stop_other_changes(tmp_path: Path) -> None:
    fake, state = await u1_applied(tmp_path)
    give(fake, subinterface(100))
    files = copy_hub_and_spokes(tmp_path)
    edit(files, SPOKE_FILE, ROUTES, STEERED)
    assert (await run(fake, load(files), state)).ok
    give(fake)
    edit(files, SPOKE_FILE, "        action: deny\n", "        action: allow\n")
    assert (await run(fake, load(files), state)).ok


async def test_a_draft_steers_a_rule_to_a_subinterface(tmp_path: Path) -> None:
    fake, _ = await u1_applied(tmp_path)
    give(fake, subinterface(100))
    async with draft_edit(fake.client()) as draft:
        rule = (await draft.profile(PROFILE)).business_policy["critical-app"]
        rule.routes.internet = "direct"
        rule.steering.mode, rule.steering.port = "mandatory", "GE3"
        rule.steering.subinterface = 200
        (why,) = (await draft.plan()).refused
        assert "GE3 has no enabled subinterface 200" in why
        rule.steering.subinterface = 100
        assert (await draft.plan()).refused == ()
        _ = await draft.apply()
        assert (await draft.plan()).changes == ()
    assert stored_targets(fake) == [("GE3", "GE3", 100)] * 3


LOST: Final = "this takes subinterface 100 of GE3 out of use;"
DISABLED: Final = "      GE3: {mode: disabled}\n"


def policy(fake: FakeVco) -> Row:
    stored = held(fake, configuration_named(fake, PROFILE), "QOS")
    return stored["data"]["segments"][0]


def steer(action: Row, internet: str) -> None:
    action["edge2CloudRouteAction"]["routePolicy"] = internet
    for key in ROUTE_ACTIONS:
        action[key] |= {
            "linkPolicy": "fixed",
            "interface": "GE3",
            "wanlink": "GE3",
            "subinterfaceId": 100,
            "linkOuterDscpTag": None if internet == "direct" else "CS0",
        }


async def test_a_port_disabled_before_does_not_stop_other_changes(
    tmp_path: Path,
) -> None:
    fake, _ = await u1_applied(tmp_path)
    give(fake, subinterface(100))
    steer(policy(fake)["rules"][0]["action"], "direct")
    for port in ports(fake, "GE3"):
        port["disabled"] = True
    async with draft_edit(fake.client()) as draft:
        profile = await draft.profile(PROFILE)
        assert profile.business_policy["critical-app"].steering.subinterface == 100
        profile.firewall["block-x"].action = "allow"
        assert (await draft.plan()).refused == ()


async def test_a_port_that_an_unstated_default_rule_uses_is_kept(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    give(fake, subinterface(100))
    steer(policy(fake)["defaults"][0]["action"], "direct")
    files = copy_hub_and_spokes(tmp_path)
    edit(files, SPOKE_FILE, GE3, DISABLED)
    since = len(fake.calls)
    report = await run(fake, load(files), state)
    name = policy(fake)["defaults"][0]["name"]
    assert LOST in (report.refused or "")
    assert f'rule "{name}" steers to it' in (report.refused or "")
    assert writes(fake, since) == []


async def test_a_port_that_an_unreadable_policy_uses_is_kept(tmp_path: Path) -> None:
    fake, state = await u1_applied(tmp_path)
    give(fake, subinterface(100))
    files = copy_hub_and_spokes(tmp_path)
    edit(files, SPOKE_FILE, ROUTES, STEERED)
    assert (await run(fake, load(files), state)).ok
    policy(fake)["rules"][0]["action"]["edge2CloudRouteAction"]["vlanId"] = 7
    edit(files, SPOKE_FILE, GE3, DISABLED)
    since = len(fake.calls)
    report = await run(fake, load(files), state)
    assert LOST in (report.refused or "")
    assert writes(fake, since) == []


async def test_a_disabled_port_is_refused_where_the_ports_cannot_be_read(
    tmp_path: Path,
) -> None:
    fake, _ = await u1_applied(tmp_path)
    give(fake, subinterface(100))
    for port in ports(fake, "GE3"):
        port["disabled"] = True
    for port in ports(fake, "GE4"):
        port["addressing"]["type"] = "UNKNOWN"
    async with draft_edit(fake.client()) as draft:
        rule = (await draft.profile(PROFILE)).business_policy["critical-app"]
        rule.routes.internet = "direct"
        rule.steering.mode, rule.steering.port = "mandatory", "GE3"
        rule.steering.subinterface = 100
        (why,) = (await draft.plan()).refused
    assert why.endswith("so its subinterface 100 is not usable")


async def test_a_default_rule_the_model_refuses_holds_only_the_policy(
    tmp_path: Path,
) -> None:
    fake, _ = await u1_applied(tmp_path)
    give(fake, subinterface(100))
    steer(policy(fake)["defaults"][0]["action"], "gateway")
    async with draft_edit(fake.client()) as draft:
        profile = await draft.profile(PROFILE)
        profile.firewall["block-x"].action = "allow"
        assert (await draft.plan()).refused == ()
