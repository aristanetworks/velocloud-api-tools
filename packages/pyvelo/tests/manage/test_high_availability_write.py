import asyncio
from pathlib import Path
from typing import Final

import pytest
from drift_helpers import rolled
from execute_helpers import (
    converged,
    device_settings_row,
    edge_configuration,
    make_port_unreadable,
    run,
    u1_applied,
    writes,
)
from fake_vco import MOVE, UPDATE, FakeVco
from fake_vco_ha import COMPLETED
from fake_vco_seed import Row
from high_availability_helpers import (
    ON_GE2,
    STATED_NONE,
    STATED_PAIR,
    UI_FILL,
    ha_block,
    make_ge2_access,
    ui_turns_on,
)
from pyvelo.manage.__main__ import main
from pyvelo.manage.load import Documents
from pyvelo.manage.problems import DocumentError
from pyvelo.manage.run_report import RunReport, render_report
from pyvelo.manage.selection import Named
from schedule_edits import SPOKE_FILE, add_spoke_b
from schedule_helpers import SPOKE_2, copy_hub_and_spokes, edit, load
from state_helpers import stored
from vlan_override_helpers import (
    SPOKE_2_FILE,
    edge_device_settings,
    spoke_profile_family,
    stated,
)

FIELD: Final = ("high_availability",)
MAC: Final = f"{STATED_PAIR}  unique_lan_mac: true\n"
GE1: Final = "GE1: {mode: access, vlan: corp}"
KEPT_ACCESS: Final = (
    "GE1 joins the edge's high availability pair and must stay an enabled access port;"
    " turn it off (high_availability.mode: none) and apply first"
)


async def with_pair(tmp_path: Path) -> tuple[FakeVco, Path, Path]:
    fake, state = await u1_applied(tmp_path)
    folder = copy_hub_and_spokes(tmp_path)
    assert (await run(fake, stated(folder, add=STATED_PAIR), state)).ok
    return fake, state, folder


async def refused(fake: FakeVco, docs: Documents, state: Path) -> str:
    sent = len(writes(fake))
    report = await run(fake, docs, state)
    assert report.refused is not None
    assert len(writes(fake)) == sent
    return report.refused


def add_spoke_3(folder: Path, add: str) -> None:
    text = (folder / SPOKE_2_FILE).read_text().replace("spoke-2", "spoke-3")
    file = folder / "edges/ut1-spoke-3.yaml"
    _ = file.write_text(text.replace("10.2.", "10.3.") + add)


def stated_lines(report: RunReport) -> list[str]:
    return [
        line for line in render_report(report).splitlines() if "is stored as" in line
    ]


async def test_one_write_turns_a_pair_on_and_the_next_plan_is_empty(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    docs = stated(copy_hub_and_spokes(tmp_path), add=STATED_PAIR)
    sent = len(writes(fake))
    report = await run(fake, docs, state)
    assert report.ok
    assert writes(fake)[sent:] == [UPDATE]
    pair = {**COMPLETED, "enabled": True, "interface": "GE1", "vmacoverride": False}
    assert pair.items() <= ha_block(fake, state).items()
    assert stated_lines(report) == [
        (
            "Edge ut1-spoke-2: high availability is stored as"
            " active_standby on GE1; the"
            " VCO reports PENDING_INIT (UNCONFIGURED before)"
        )
    ]
    assert await converged(fake, docs, state)


async def test_turning_a_pair_off_keeps_its_other_settings(tmp_path: Path) -> None:
    fake, state = await u1_applied(tmp_path)
    ui_turns_on(fake, state, unique=True)
    ha_block(fake, state)["haFailoverCount"] = 20
    docs = stated(copy_hub_and_spokes(tmp_path), add=STATED_NONE)
    assert not (await run(fake, docs, state)).ok
    result = await rolled(fake, docs, state, Named(SPOKE_2, FIELD))
    assert result.ok
    assert ha_block(fake, state) == {
        **UI_FILL,
        "enabled": False,
        "interface": "GE1",
        "vmacoverride": True,
        "haFailoverCount": 20,
    }
    assert stated_lines(result) == [
        (
            "Edge ut1-spoke-2: high availability is stored as none,"
            " which leaves one edge"
            " at the site; the VCO reports UNCONFIGURED (PENDING_INIT before)"
        )
    ]


@pytest.mark.parametrize(
    ("now", "message"),
    [
        (
            ON_GE2,
            (
                "high availability is on and joined on GE1; turn it off"
                " (high_availability.mode: none) and apply, move the cable to GE2, then"
                " turn it on there"
            ),
        ),
        (
            MAC,
            (
                "high availability is on; turn it off"
                " (high_availability.mode: none) and"
                " apply, then turn it on with the new value"
            ),
        ),
    ],
)
async def test_a_pair_that_is_on_keeps_its_port_and_mac_choice(
    tmp_path: Path, now: str, message: str
) -> None:
    fake, state, folder = await with_pair(tmp_path)
    make_ge2_access(folder)
    assert (await run(fake, load(folder), state)).ok
    docs = stated(folder, remove=STATED_PAIR, add=now)
    assert message in await refused(fake, docs, state)


async def test_a_pair_moves_to_another_port_in_two_applies(tmp_path: Path) -> None:
    fake, state, folder = await with_pair(tmp_path)
    off = stated(folder, remove=STATED_PAIR, add=STATED_NONE)
    assert (await run(fake, off, state)).ok
    make_ge2_access(folder)
    on = stated(folder, remove=STATED_NONE, add=f"{ON_GE2}  unique_lan_mac: true\n")
    assert (await run(fake, on, state)).ok
    block = ha_block(fake, state)
    assert (block["interface"], block["vmacoverride"]) == ("GE2", True)
    assert await converged(fake, on, state)


async def test_an_edge_overrides_the_port_for_its_pair_in_the_same_write(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    own = "overrides:\n  interfaces:\n    GE2: {mode: access, vlan: corp}\n"
    folder = copy_hub_and_spokes(tmp_path)
    docs = stated(folder, remove="  GE2: {}\n", add=f"{own}{ON_GE2}")
    assert (await run(fake, docs, state)).ok
    assert await converged(fake, docs, state)


async def test_a_new_edge_is_made_with_its_pair(tmp_path: Path) -> None:
    fake, state = await u1_applied(tmp_path)
    folder = copy_hub_and_spokes(tmp_path)
    add_spoke_3(folder, STATED_PAIR)
    docs = load(folder)
    report = await run(fake, docs, state)
    assert report.ok
    assert stated_lines(report) == [
        (
            "Edge ut1-spoke-3: high availability is stored as"
            " active_standby on GE1; the"
            " VCO reports PENDING_INIT"
        )
    ]
    assert await converged(fake, docs, state)


@pytest.mark.parametrize("wanted", [STATED_PAIR, STATED_NONE])
async def test_an_edge_in_a_cluster_takes_no_mode(tmp_path: Path, wanted: str) -> None:
    fake, state = await u1_applied(tmp_path)
    fake.store.edges[stored(state).ids[SPOKE_2]]["ha"] = {"type": "ACTIVE_ACTIVE"}
    docs = stated(copy_hub_and_spokes(tmp_path), add=wanted)
    assert "the edge is in a hub cluster, which pyvelo does not manage" in (
        await refused(fake, docs, state)
    )


@pytest.mark.parametrize("pair", ["stated", "not stated"])
@pytest.mark.parametrize(
    "now",
    [
        "GE1: {mode: trunk, vlans: [corp, guest], untagged: drop}",
        "GE1: {mode: disabled}",
    ],
)
async def test_a_profile_that_disables_or_trunks_a_pair_port_is_saved(
    tmp_path: Path, now: str, pair: str
) -> None:
    fake, state = await u1_applied(tmp_path)
    folder = copy_hub_and_spokes(tmp_path)
    if pair == "stated":
        assert (await run(fake, stated(folder, add=STATED_PAIR), state)).ok
    else:
        ui_turns_on(fake, state)
    before = dict(ha_block(fake, state))
    edit(folder, SPOKE_FILE, GE1, now)
    docs = load(folder)
    assert (await run(fake, docs, state)).ok
    assert ha_block(fake, state) == before
    assert await converged(fake, docs, state)


async def test_a_profile_changes_a_port_the_pair_does_not_use(tmp_path: Path) -> None:
    fake, state = await u1_applied(tmp_path)
    ui_turns_on(fake, state)
    folder = copy_hub_and_spokes(tmp_path)
    make_ge2_access(folder)
    assert (await run(fake, load(folder), state)).ok


async def test_an_override_keeps_the_port_of_a_pair_no_file_states(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    ui_turns_on(fake, state)
    own = "overrides:\n  interfaces:\n    GE1: {mode: disabled}\n"
    folder = copy_hub_and_spokes(tmp_path)
    docs = stated(folder, remove="  GE1: {}\n", add=own)
    assert KEPT_ACCESS in await refused(fake, docs, state)


async def test_an_edge_does_not_move_where_its_pair_loses_the_port(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    folder = copy_hub_and_spokes(tmp_path)
    add_spoke_b(folder)
    edit(folder, "profiles/ut1-spoke-b.yaml", GE1, "GE1: {mode: disabled}")
    assert (await run(fake, load(folder), state)).ok
    ui_turns_on(fake, state)
    edit(folder, SPOKE_2_FILE, "profile: ut1-spoke\n", "profile: ut1-spoke-b\n")
    said = await refused(fake, load(folder), state)
    assert "GE1 is not an enabled access port on profile ut1-spoke-b" in said
    assert fake.count(MOVE) == 0


async def test_drift_says_what_turning_a_pair_off_leaves(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    fake, state, folder = await with_pair(tmp_path)
    _ = stated(folder, remove=STATED_PAIR, add=STATED_NONE)
    command = ["drift", str(folder), "--state", str(state)]
    status = await asyncio.to_thread(main, command, fake.client())
    assert (status, capsys.readouterr().out) == (
        0,
        (
            "Edge ut1-spoke-2: the next apply sets high availability"
            " to none, which leaves"
            " one edge at the site; the VCO reports PENDING_INIT\n"
        ),
    )


@pytest.mark.parametrize("port", ["GE2", "GE3"])
async def test_no_pair_is_made_on_a_trunk_or_routed_port(
    tmp_path: Path, port: str
) -> None:
    fake, state = await u1_applied(tmp_path)
    pair = f"{STATED_PAIR}  interface: {port}\n"
    docs = stated(copy_hub_and_spokes(tmp_path), add=pair)
    said = await refused(fake, docs, state)
    assert f"{port} would not be an enabled access port after this run" in said


@pytest.mark.parametrize(
    ("change", "port", "message"),
    [
        ("", "GE9", "edge6X0 has no GE9"),
        (
            "overrides:\n  interfaces:\n    GE1: {mode: disabled}\n",
            "GE1",
            "GE1 is disabled on this edge",
        ),
    ],
)
def test_a_file_states_a_pair_on_a_port_that_can_join_it(
    tmp_path: Path, change: str, port: str, message: str
) -> None:
    folder = copy_hub_and_spokes(tmp_path)
    if change:
        edit(folder, SPOKE_2_FILE, "  GE1: {}\n", "")
    with pytest.raises(DocumentError) as raised:
        _ = stated(folder, add=f"{change}{STATED_PAIR}  interface: {port}\n")
    assert f"{SPOKE_2_FILE}:high_availability.interface: {message}; " in str(
        raised.value
    )


async def test_no_pair_stated_over_one_made_in_the_vco_is_a_conflict(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    ui_turns_on(fake, state)
    docs = stated(copy_hub_and_spokes(tmp_path), add=STATED_NONE)
    assert "last applied, files and VCO all differ" in await refused(fake, docs, state)


def spoke_port(fake: FakeVco, state: Path, port: str) -> Row:
    rows = spoke_profile_family(fake, state)["lan"]["interfaces"]
    return next(row for row in rows if row["name"] == port)


def own_port(fake: FakeVco, state: Path, port: str, **changed: object) -> None:
    lan = edge_device_settings(fake, state)["lan"]
    row = {**spoke_port(fake, state, port), **changed}
    lan["interfaces"] = [*(lan.get("interfaces") or []), row]


async def test_an_override_keeps_the_port_of_a_pair_that_drift_reports(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    folder = copy_hub_and_spokes(tmp_path)
    assert (await run(fake, stated(folder, add=STATED_NONE), state)).ok
    ui_turns_on(fake, state)
    own = "overrides:\n  interfaces:\n    GE1: {mode: disabled}\n"
    docs = stated(folder, remove="  GE1: {}\n", add=own)
    assert KEPT_ACCESS in await refused(fake, docs, state)


@pytest.mark.parametrize("where", ["profile", "edge"])
async def test_no_pair_is_made_on_a_port_disabled_in_the_vco(
    tmp_path: Path, where: str
) -> None:
    fake, state = await u1_applied(tmp_path)
    if where == "profile":
        spoke_port(fake, state, "GE1")["disabled"] = True
    else:
        own_port(fake, state, "GE1", override=True, disabled=True)
    docs = stated(copy_hub_and_spokes(tmp_path), add=STATED_PAIR)
    said = await refused(fake, docs, state)
    assert "GE1 would not be an enabled access port after this run" in said


def ui_makes_ge1_routed(fake: FakeVco, state: Path, overlay: str) -> None:
    settings = edge_device_settings(fake, state)
    ge3 = next(row for row in settings["routedInterfaces"] if row["name"] == "GE3")
    own = {**ge3, "name": "GE1", "override": True, "wanOverlay": overlay}
    settings["routedInterfaces"] = [*settings["routedInterfaces"], own]


@pytest.mark.parametrize("overlay", ["AUTO_DISCOVERED", "DISABLED"])
async def test_no_pair_is_made_on_a_port_the_edge_made_routed_in_the_vco(
    tmp_path: Path, overlay: str
) -> None:
    fake, state = await u1_applied(tmp_path)
    ui_makes_ge1_routed(fake, state, overlay)
    docs = stated(copy_hub_and_spokes(tmp_path), add=STATED_PAIR)
    said = await refused(fake, docs, state)
    assert "GE1 would not be an enabled access port after this run" in said


async def test_a_pair_on_a_port_made_routed_later_stops_no_other_write(
    tmp_path: Path,
) -> None:
    fake, state, folder = await with_pair(tmp_path)
    ui_makes_ge1_routed(fake, state, "DISABLED")
    before = dict(ha_block(fake, state))
    edit(folder, SPOKE_2_FILE, "10.2.10.1/24", "10.2.10.9/24")
    assert (await run(fake, load(folder), state)).ok
    assert ha_block(fake, state) == before


@pytest.mark.parametrize("made_routed", [False, True])
async def test_an_edge_is_not_written_once_its_profile_disables_the_pair_port(
    tmp_path: Path, *, made_routed: bool
) -> None:
    fake, state, folder = await with_pair(tmp_path)
    if made_routed:
        ui_makes_ge1_routed(fake, state, "DISABLED")
    edit(folder, SPOKE_FILE, GE1, "GE1: {mode: disabled}")
    edit(folder, SPOKE_2_FILE, "10.2.10.1/24", "10.2.10.9/24")
    assert (
        "GE1 joins the edge's high availability pair and would not be an enabled access"
        " port after this run, so the VCO would refuse the edge's device settings; make"
        " it one on profile ut1-spoke or in overrides.interfaces"
    ) in await refused(fake, load(folder), state)


async def test_a_state_pyvelo_does_not_know_is_quoted(tmp_path: Path) -> None:
    fake, state = await u1_applied(tmp_path)
    fake.store.edges[stored(state).ids[SPOKE_2]]["haState"] = "A_NEWER_STATE"
    docs = stated(copy_hub_and_spokes(tmp_path), add=STATED_PAIR)
    (line,) = stated_lines(await run(fake, docs, state))
    assert line.endswith("the VCO reports A_NEWER_STATE")


async def test_no_edge_is_made_whose_pair_has_no_port_in_the_vco(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    spoke_port(fake, state, "GE1")["disabled"] = True
    folder = copy_hub_and_spokes(tmp_path)
    add_spoke_3(folder, STATED_PAIR)
    said = await refused(fake, load(folder), state)
    assert "GE1 would not be an enabled access port after this run" in said


async def test_an_override_the_pair_needs_is_not_given_up(tmp_path: Path) -> None:
    fake, state = await u1_applied(tmp_path)
    folder = copy_hub_and_spokes(tmp_path)
    own = "overrides:\n  interfaces:\n    GE1: {mode: access, vlan: corp}\n"
    docs = stated(folder, remove="  GE1: {}\n", add=f"{own}{STATED_PAIR}")
    assert (await run(fake, docs, state)).ok
    spoke_port(fake, state, "GE1")["disabled"] = True
    edit(folder, SPOKE_2_FILE, own, "")
    edit(folder, SPOKE_2_FILE, "  GE2: {}\n", "  GE1: {}\n  GE2: {}\n")
    assert KEPT_ACCESS in await refused(fake, load(folder), state)


async def test_a_pair_beside_vrrp_is_not_changed(tmp_path: Path) -> None:
    fake, state, folder = await with_pair(tmp_path)
    segment = edge_device_settings(fake, state)["segments"][0]
    segment["vrrp"] = {"enabled": True, "data": []}
    docs = stated(folder, remove=STATED_PAIR, add=STATED_NONE)
    assert "the edge is running VRRP" in await refused(fake, docs, state)


async def test_a_change_the_run_would_not_send_is_not_refused(tmp_path: Path) -> None:
    fake, state, folder = await with_pair(tmp_path)
    make_ge2_access(folder)
    assert (await run(fake, load(folder), state)).ok
    stack = edge_configuration(fake, state, SPOKE_2)
    make_port_unreadable(device_settings_row(fake, stack))
    report = await run(fake, stated(folder, remove=STATED_PAIR, add=ON_GE2), state)
    assert report.refused is None
    assert stated_lines(report) == []


async def test_an_edge_that_never_had_a_pair_is_not_said_to_lose_one(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    folder = copy_hub_and_spokes(tmp_path)
    add_spoke_3(folder, STATED_NONE)
    report = await run(fake, load(folder), state)
    assert stated_lines(report) == [
        (
            "Edge ut1-spoke-3: high availability is stored as none; the VCO reports"
            " UNCONFIGURED"
        )
    ]
