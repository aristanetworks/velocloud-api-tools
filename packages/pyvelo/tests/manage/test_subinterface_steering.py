import copy
from pathlib import Path
from typing import Final

import fake_vco_behaviours
import pytest
from execute_helpers import (
    configuration_named,
    device_settings_row,
    edge_named,
    make_cloud_security_unreadable,
    make_segments_unreadable,
    provision_spoke,
    run,
    u1_applied,
    writes,
)
from fake_vco import FakeVco, held
from fake_vco_seed import Row
from pyvelo.manage.bindings.policy_action_get import ROUTE_ACTIONS
from pyvelo.manage.draft import edit as draft_edit
from pyvelo.manage.run_report import render_report
from schedule_edits import SPOKE_FILE, add_spoke_b, move_spoke_1
from schedule_helpers import SPOKE_1, copy_hub_and_spokes, edit, load

PROFILE: Final = "ut1-spoke"
ROUTES: Final = "          routes: {edges: auto, nsds: auto}\n"
STEERED: Final = (
    "          routes: {internet: direct, edges: auto, nsds: auto}\n"
    "          steering: {mode: mandatory, port: GE3, subinterface: 100}\n"
)
GE3: Final = "      GE3: {mode: wan, addressing: dhcp, advertise: false}\n"


def subinterface(number: int, **changed: object) -> Row:
    made: Row = {"subinterfaceId": number, "subinterfaceType": "SUB_INTERFACE"}
    return made | {"disabled": False} | changed


def ports(fake: FakeVco, name: str) -> list[Row]:
    settings = device_settings_row(fake, configuration_named(fake, PROFILE))
    families = settings["data"]["models"].values()
    rows = [row for family in families for row in family["routedInterfaces"]]
    return [row for row in rows if row["name"] == name]


def give(fake: FakeVco, *rows: Row, to: str = "GE3") -> None:
    for port in ports(fake, to):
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


async def test_a_lags_subinterface_stays_in_use_when_another_port_changes(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    give(fake, subinterface(100), to="LAG1")
    files = copy_hub_and_spokes(tmp_path)
    edit(files, SPOKE_FILE, ROUTES, STEERED.replace("GE3", "LAG1"))
    assert (await run(fake, load(files), state)).ok
    edit(files, SPOKE_FILE, GE3, GE3.replace("wan", "lan"))
    assert (await run(fake, load(files), state)).ok
    assert stored_targets(fake) == [("LAG1", "LAG1", 100)] * 3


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
        "      GE3: {mode: access, vlan: corp}\n",
        "      GE3: {mode: disabled}\n",
    ],
    ids=["switched", "disabled"],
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
    assert (
        "models.edge6X0.interfaces.GE3: this takes subinterface 100 of GE3 out of use;"
        ' business policy rule "critical-app" steers to it'
    ) in report.refused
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
        ".steering.subinterface: GE3 is not an enabled routed port of the profile, so"
        " its subinterface 100 is not usable"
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
    assert why.endswith("its subinterface 100 is not usable")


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


LAN: Final = GE3.replace("wan", "lan")


@pytest.mark.parametrize("steered", [False, True], ids=["unused", "used"])
async def test_a_port_keeps_its_subinterfaces_between_wan_and_lan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *, steered: bool
) -> None:
    fake, state = await u1_applied(tmp_path)
    monkeypatch.setattr(fake_vco_behaviours, "_refreshed_routed", lambda rows, _: rows)
    rows = subinterface(100), subinterface(101, subinterfaceType="SECONDARY_IP")
    give(fake, *rows)
    files = copy_hub_and_spokes(tmp_path)
    if steered:
        edit(files, SPOKE_FILE, ROUTES, STEERED)
        assert (await run(fake, load(files), state)).ok
    for old, new, overlay in (
        (GE3, LAN, "DISABLED"),
        (LAN, GE3, "AUTO_DISCOVERED"),
    ):
        edit(files, SPOKE_FILE, old, new)
        assert (await run(fake, load(files), state)).ok
        (port,) = ports(fake, "GE3")
        assert (port["wanOverlay"], port["subinterfaces"]) == (overlay, list(rows))


async def test_a_port_with_subinterfaces_is_not_made_switched(tmp_path: Path) -> None:
    fake, state = await u1_applied(tmp_path)
    give(fake, subinterface(100, disabled=True), subinterface(200))
    files = copy_hub_and_spokes(tmp_path)
    edit(files, SPOKE_FILE, GE3, "      GE3: {mode: access, vlan: corp}\n")
    since = len(fake.calls)
    report = await run(fake, load(files), state)
    assert report.refused is not None
    assert report.refused.endswith(
        "models.edge6X0.interfaces.GE3: a switched port has no subinterfaces, and GE3"
        " has 100, 200; delete them in the VCO first"
    )
    assert writes(fake, since) == []


OFF_GE4: Final = GE3.replace("GE3", "GE4"), DISABLED.replace("GE3", "GE4")
ACCESS: Final = "      GE3: {mode: access, vlan: corp}\n"


async def test_a_port_made_routed_in_the_vco_does_not_stop_other_changes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake, state = await u1_applied(tmp_path)
    monkeypatch.setattr(fake_vco_behaviours, "_refreshed_routed", lambda rows, _: rows)
    routed = copy.deepcopy(ports(fake, "GE3")[0])
    files = copy_hub_and_spokes(tmp_path)
    edit(files, SPOKE_FILE, GE3, ACCESS)
    assert (await run(fake, load(files), state)).ok
    settings = device_settings_row(fake, configuration_named(fake, PROFILE))
    (family,) = settings["data"]["models"].values()
    lan = family["lan"]
    lan["interfaces"] = [p for p in lan["interfaces"] if p["name"] != "GE3"]
    family["routedInterfaces"].append(routed | {"subinterfaces": [subinterface(100)]})
    edit(files, SPOKE_FILE, *OFF_GE4)
    report = await run(fake, load(files), state)
    assert report.refused is None
    assert ports(fake, "GE3")[0]["subinterfaces"] == [subinterface(100)]


async def test_a_rule_steering_to_a_port_disabled_in_the_vco_is_refused(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    give(fake, subinterface(100))
    for port in ports(fake, "GE3"):
        port["disabled"] = True
    files = copy_hub_and_spokes(tmp_path)
    edit(files, SPOKE_FILE, ROUTES, STEERED)
    since = len(fake.calls)
    report = await run(fake, load(files), state)
    assert "subinterface 100 is not usable" in (report.refused or "")
    assert writes(fake, since) == []


async def test_a_port_that_a_rule_changed_in_the_vco_uses_is_kept(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    give(fake, subinterface(100))
    steer(policy(fake)["rules"][0]["action"], "direct")
    files = copy_hub_and_spokes(tmp_path)
    edit(files, SPOKE_FILE, GE3, DISABLED)
    since = len(fake.calls)
    report = await run(fake, load(files), state)
    assert LOST in (report.refused or "")
    assert writes(fake, since) == []


async def test_a_port_change_that_is_held_enables_no_subinterface(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    give(fake, subinterface(100))
    for port in ports(fake, "GE3"):
        port["disabled"] = True
    files = copy_hub_and_spokes(tmp_path)
    edit(files, SPOKE_FILE, GE3, DISABLED)
    assert (await run(fake, load(files), state)).ok
    _ = make_cloud_security_unreadable(fake, PROFILE)
    edit(files, SPOKE_FILE, DISABLED, GE3)
    edit(files, SPOKE_FILE, ROUTES, STEERED)
    since = len(fake.calls)
    report = await run(fake, load(files), state)
    assert "subinterface 100 is not usable" in (report.refused or "")
    assert writes(fake, since) == []


async def test_a_draft_steers_a_default_rule_to_a_subinterface(tmp_path: Path) -> None:
    fake, _ = await u1_applied(tmp_path)
    give(fake, subinterface(100))
    async with draft_edit(fake.client()) as draft:
        rule = (await draft.profile(PROFILE)).default_rules["Default-Internet-UDP"]
        rule.routes.internet = "direct"
        rule.steering.mode, rule.steering.port = "mandatory", "GE3"
        rule.steering.subinterface = 200
        (why,) = (await draft.plan()).refused
        assert "GE3 has no enabled subinterface 200" in why
        rule.steering.subinterface = 100
        assert (await draft.plan()).refused == ()


OWN: Final = subinterface(300, override=True)


def edge_port(fake: FakeVco, name: str = "ut1-spoke-1") -> Row:
    settings = held(
        fake, fake.store.stacks[edge_named(fake, name)].edge, "deviceSettings"
    )
    (row,) = (r for r in settings["data"]["routedInterfaces"] if r["name"] == "GE3")
    return row


@pytest.mark.parametrize("edge", ["ut1-spoke-1", "unmanaged"])
async def test_a_port_is_not_made_switched_under_an_edge_s_own_subinterface(
    tmp_path: Path, edge: str
) -> None:
    fake, state = await u1_applied(tmp_path)
    _ = provision_spoke(fake, "unmanaged")
    edge_port(fake, edge)["subinterfaces"] = [OWN]
    files = copy_hub_and_spokes(tmp_path)
    edit(files, SPOKE_FILE, GE3, ACCESS)
    since = len(fake.calls)
    report = await run(fake, load(files), state)
    assert (report.refused or "").endswith(
        "models.edge6X0.interfaces.GE3: a switched port has no subinterfaces, and edge"
        f" {edge} has its own on GE3: 300; delete them in the VCO first"
    )
    assert writes(fake, since) == []


async def test_a_deleted_edge_s_subinterface_does_not_stop_a_switched_port(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake, state = await u1_applied(tmp_path)
    monkeypatch.setattr(fake_vco_behaviours, "_refreshed_routed", lambda rows, _: rows)
    edge_port(fake, "ut1-spoke-2")["subinterfaces"] = [OWN]
    files = copy_hub_and_spokes(tmp_path)
    edit(files, SPOKE_FILE, GE3, ACCESS)
    (files / "edges/ut1-spoke-2.yaml").unlink()
    with (files / "target.yaml").open("a") as target:
        _ = target.write("retire:\n  edges: [ut1-spoke-2]\n")
    assert (await run(fake, load(files), state)).refused is None


@pytest.mark.parametrize(
    ("port", "changed"),
    [
        (
            ACCESS,
            {"override": True, "subinterfaces": [OWN]},
        ),
        (ACCESS, {"subinterfaces": [subinterface(100)]}),
        (DISABLED, {"subinterfaces": [OWN]}),
    ],
    ids=["edge overrides the port", "inherited subinterface", "port disabled"],
)
async def test_a_port_change_that_deletes_no_edge_subinterface_is_written(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, port: str, changed: Row
) -> None:
    fake, state = await u1_applied(tmp_path)
    monkeypatch.setattr(fake_vco_behaviours, "_refreshed_routed", lambda rows, _: rows)
    edge_port(fake).update(changed)
    files = copy_hub_and_spokes(tmp_path)
    edit(files, SPOKE_FILE, GE3, port)
    report = await run(fake, load(files), state)
    assert report.refused is None


GE1_OFF: Final = (
    "      GE1: {mode: access, vlan: corp}\n",
    "      GE1: {mode: disabled}\n",
)


async def test_enabling_a_switched_port_reads_no_other_edge(tmp_path: Path) -> None:
    fake, state = await u1_applied(tmp_path)
    files = copy_hub_and_spokes(tmp_path)
    edit(files, SPOKE_FILE, *GE1_OFF)
    assert (await run(fake, load(files), state)).ok
    other = provision_spoke(fake, "unmanaged")
    edit(files, SPOKE_FILE, *reversed(GE1_OFF))
    since = len(fake.calls)
    assert (await run(fake, load(files), state)).refused is None
    assert other not in [params.get("edgeId") for _, params in fake.calls[since:]]


async def test_an_edge_s_subinterface_does_not_stop_a_run_that_holds_the_ports(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    edge_port(fake)["subinterfaces"] = [OWN]
    _ = make_cloud_security_unreadable(fake, PROFILE)
    files = copy_hub_and_spokes(tmp_path)
    edit(files, SPOKE_FILE, GE3, ACCESS)
    edit(files, SPOKE_FILE, "priority: high", "priority: low")
    since = len(fake.calls)
    assert (await run(fake, load(files), state)).refused is None
    assert len(writes(fake, since)) == 1


SPOKE_B_FILE: Final = "profiles/ut1-spoke-b.yaml"
MOVE_REFUSED: Final = (
    "edges/ut1-spoke-1.yaml:profile: GE3 is switched on profile ut1-spoke-b, so moving"
    " there would delete the edge's own subinterfaces on it: 300; delete them in the"
    " VCO first"
)


@pytest.mark.parametrize("made", ["before", "in the same run", "switched as it moves"])
async def test_an_edge_is_not_moved_where_it_loses_its_own_subinterface(
    tmp_path: Path, made: str
) -> None:
    fake, state = await u1_applied(tmp_path)
    files = copy_hub_and_spokes(tmp_path)
    add_spoke_b(files)
    if made != "switched as it moves":
        edit(files, SPOKE_B_FILE, GE3, ACCESS)
    if made != "in the same run":
        assert (await run(fake, load(files), state)).ok
    if made == "switched as it moves":
        edit(files, SPOKE_B_FILE, GE3, ACCESS)
    edge_port(fake)["subinterfaces"] = [OWN]
    move_spoke_1(files)
    since = len(fake.calls)
    report = await run(fake, load(files), state)
    assert (report.refused or "").endswith(MOVE_REFUSED)
    assert writes(fake, since) == []
    assert edge_port(fake)["subinterfaces"] == [OWN]


@pytest.mark.parametrize("there", ["routed", "made routed as it moves"])
async def test_an_edge_moves_with_its_own_subinterface_where_the_port_is_routed(
    tmp_path: Path, there: str
) -> None:
    fake, state = await u1_applied(tmp_path)
    files = copy_hub_and_spokes(tmp_path)
    add_spoke_b(files)
    if there != "routed":
        edit(files, SPOKE_B_FILE, GE3, ACCESS)
        assert (await run(fake, load(files), state)).ok
        edit(files, SPOKE_B_FILE, ACCESS, GE3)
    edge_port(fake)["subinterfaces"] = [OWN]
    move_spoke_1(files)
    report = await run(fake, load(files), state)
    assert report.ok, report.refused
    assert edge_port(fake)["subinterfaces"] == [OWN]


async def test_a_held_move_is_not_refused_for_the_edges_own_subinterface(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    files = copy_hub_and_spokes(tmp_path)
    add_spoke_b(files)
    edit(files, SPOKE_B_FILE, GE3, ACCESS)
    assert (await run(fake, load(files), state)).ok
    edge_port(fake)["subinterfaces"] = [OWN]
    make_segments_unreadable(fake, SPOKE_1.name)
    move_spoke_1(files)
    since = len(fake.calls)
    report = await run(fake, load(files), state)
    assert report.refused is None
    assert "? Edge ut1-spoke-1 profile" in render_report(report)
    assert writes(fake, since) == []


@pytest.mark.parametrize("disabled", ["before", "as it moves"])
async def test_an_edge_is_not_moved_to_a_switched_port_that_is_disabled(
    tmp_path: Path, disabled: str
) -> None:
    fake, state = await u1_applied(tmp_path)
    files = copy_hub_and_spokes(tmp_path)
    add_spoke_b(files)
    edit(files, SPOKE_B_FILE, GE3, ACCESS)
    assert (await run(fake, load(files), state)).ok
    edit(files, SPOKE_B_FILE, ACCESS, DISABLED)
    if disabled == "before":
        assert (await run(fake, load(files), state)).ok
    edge_port(fake)["subinterfaces"] = [OWN]
    move_spoke_1(files)
    since = len(fake.calls)
    report = await run(fake, load(files), state)
    assert (report.refused or "").endswith(MOVE_REFUSED)
    assert writes(fake, since) == []


async def test_an_edge_moves_with_its_own_subinterface_to_a_disabled_routed_port(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    files = copy_hub_and_spokes(tmp_path)
    add_spoke_b(files)
    edit(files, SPOKE_B_FILE, GE3, DISABLED)
    edge_port(fake)["subinterfaces"] = [OWN]
    move_spoke_1(files)
    report = await run(fake, load(files), state)
    assert report.ok, report.refused
    assert edge_port(fake)["subinterfaces"] == [OWN]


async def test_an_edge_is_not_moved_to_a_new_profile_with_its_switched_port_disabled(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    files = copy_hub_and_spokes(tmp_path)
    add_spoke_b(files)
    edit(files, SPOKE_B_FILE, *GE1_OFF)
    settings = held(fake, fake.store.stacks[edge_named(fake, "ut1-spoke-1")].edge)
    settings["data"]["routedInterfaces"].append({"name": "GE1", "subinterfaces": [OWN]})
    move_spoke_1(files)
    since = len(fake.calls)
    report = await run(fake, load(files), state)
    assert "GE1 is switched on profile ut1-spoke-b" in (report.refused or "")
    assert writes(fake, since) == []


async def test_an_edge_is_not_moved_to_a_switched_port_of_a_held_profile(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    files = copy_hub_and_spokes(tmp_path)
    add_spoke_b(files)
    edit(files, SPOKE_B_FILE, GE3, ACCESS)
    assert (await run(fake, load(files), state)).ok
    _ = make_cloud_security_unreadable(fake, "ut1-spoke-b")
    edge_port(fake)["subinterfaces"] = [OWN]
    move_spoke_1(files)
    since = len(fake.calls)
    report = await run(fake, load(files), state)
    assert (report.refused or "").endswith(MOVE_REFUSED)
    assert writes(fake, since) == []
