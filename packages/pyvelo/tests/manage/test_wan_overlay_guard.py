from collections.abc import Sequence
from pathlib import Path
from typing import Final

from execute_helpers import (
    configuration_named,
    device_settings_row,
    edge_named,
    make_segments_unreadable,
    make_vlan_unreadable,
    provision_spoke,
    run,
    stack_reads,
    u1_applied,
)
from fake_vco import EDGE_LIST, FakeVco, held
from fill_helpers import row_named
from pyvelo.client.enums.edge import EdgeState
from pyvelo.core.json import Json, is_dict
from pyvelo.manage.bindings.helpers import as_list, rows_at
from pyvelo.manage.bindings.wan_links_get import LinkDiscovery
from pyvelo.manage.plan_run import Planned, plan_unwritten
from pyvelo.manage.run_report import render_report
from pyvelo.manage.snapshot import vco_id
from schedule_edits import add_spoke_b
from schedule_helpers import copy_hub_and_spokes, edit, load
from state_helpers import stored

SPOKE_PROFILE: Final = "profiles/ut1-spoke.yaml"
SPOKES: Final = ("edges/ut1-spoke-1.yaml", "edges/ut1-spoke-2.yaml")
GE3_AUTO: Final = (
    "      GE3: {mode: routed, role: wan, addressing: dhcp, advertise: false}\n"
)
GE3_USER: Final = (
    "      GE3: {mode: routed, role: wan, addressing: dhcp, advertise: false,"
    " overlay: user_defined}\n"
)
LINK: Final = "wan_links:\n  isp-a:\n    mode: public\n    interfaces: [GE3]\n"


def give_links(files: Path, spokes: Sequence[str] = SPOKES) -> None:
    for spoke in spokes:
        edit(files, spoke, "  SFP2: {}\n", f"  SFP2: {{}}\n{LINK}")


def to_user_defined(files: Path) -> None:
    edit(files, SPOKE_PROFILE, GE3_AUTO, GE3_USER)


def to_auto_detected(files: Path) -> None:
    edit(files, SPOKE_PROFILE, GE3_USER, GE3_AUTO)


def set_state(
    fake: FakeVco, name: str, state: EdgeState, recent: Sequence[str] = ()
) -> None:
    activation = "PENDING" if state is EdgeState.NEVER_ACTIVATED else "ACTIVATED"
    fake.store.edges[edge_named(fake, name)].update(
        edgeState=state.value,
        activationState=activation,
        recentLinks=[{"interface": port, "state": "STABLE"} for port in recent],
    )


def other_edge(
    fake: FakeVco, name: str, state: EdgeState, recent: Sequence[str] = ()
) -> int:
    found = provision_spoke(fake, name)
    set_state(fake, name, state, recent)
    return found


def own_module(fake: FakeVco, edge: int, which: str) -> dict[str, Json]:
    return held(fake, fake.store.stacks[edge].edge, which)


def object_at(value: Json) -> dict[str, Json]:
    assert is_dict(value)
    return value


def with_links(fake: FakeVco, edge: int, *links: tuple[LinkDiscovery, str]) -> None:
    rows: list[Json] = [
        {"name": f"link-{port}", "discovery": discovery, "interfaces": [port]}
        for discovery, port in links
    ]
    module = own_module(fake, edge, "WAN")
    fake.store.other_writer(
        vco_id(module), lambda row: object_at(row["data"]).update(links=rows)
    )


def overriding(
    fake: FakeVco, edge: int, port: str, *, unreadable: bool = False
) -> None:
    module = own_module(fake, edge, "deviceSettings")

    def take_over(row: dict[str, Json]) -> None:
        taken = row_named(rows_at(row, "data", "routedInterfaces"), port)
        taken["override"] = True
        if unreadable:
            object_at(taken["addressing"])["type"] = "PPPOE"

    fake.store.other_writer(vco_id(module), take_over)


async def to_user_defined_run(tmp_path: Path) -> tuple[FakeVco, Path, Path]:
    fake, state = await u1_applied(tmp_path)
    files = copy_hub_and_spokes(tmp_path)
    give_links(files)
    to_user_defined(files)
    return fake, files, state


async def user_defined_applied(tmp_path: Path) -> tuple[FakeVco, Path, Path]:
    fake, files, state = await to_user_defined_run(tmp_path)
    assert (await run(fake, load(files), state)).ok
    return fake, files, state


async def refused(fake: FakeVco, files: Path, state: Path) -> str:
    report = await run(fake, load(files), state)
    assert not report.ok
    assert report.refused is not None
    return report.refused


def guard_reads(fake: FakeVco) -> list[dict[str, Json]]:
    return [
        params
        for method, params in fake.calls
        if method == EDGE_LIST and "recentLinks" in as_list(params.get("with"))
    ]


async def test_to_user_defined_passes_a_never_activated_edge(tmp_path: Path) -> None:
    fake, files, state = await to_user_defined_run(tmp_path)
    edge = other_edge(fake, "other-1", EdgeState.NEVER_ACTIVATED)
    with_links(fake, edge, ("AUTO_DISCOVERED", "GE3"))
    assert (await run(fake, load(files), state)).ok


async def test_to_user_defined_passes_an_edge_overriding_the_port(
    tmp_path: Path,
) -> None:
    fake, files, state = await to_user_defined_run(tmp_path)
    overriding(fake, other_edge(fake, "other-1", EdgeState.CONNECTED, ["GE3"]), "GE3")
    assert (await run(fake, load(files), state)).ok


async def test_to_user_defined_passes_an_edge_with_a_user_defined_link_on_the_port(
    tmp_path: Path,
) -> None:
    fake, files, state = await to_user_defined_run(tmp_path)
    edge = other_edge(fake, "other-1", EdgeState.CONNECTED, ["GE3"])
    with_links(fake, edge, ("USER_DEFINED", "GE3"))
    assert (await run(fake, load(files), state)).ok


async def test_to_user_defined_passes_a_connected_edge_using_other_ports(
    tmp_path: Path,
) -> None:
    fake, files, state = await to_user_defined_run(tmp_path)
    edge = other_edge(fake, "other-1", EdgeState.CONNECTED, ["GE4"])
    assert (await run(fake, load(files), state)).ok
    assert len(guard_reads(fake)) == 1
    assert stack_reads(fake, edge) == 0


async def test_to_user_defined_passes_an_offline_edge_with_no_discovered_link_on_it(
    tmp_path: Path,
) -> None:
    fake, files, state = await to_user_defined_run(tmp_path)
    edge = other_edge(fake, "other-1", EdgeState.OFFLINE)
    with_links(fake, edge, ("AUTO_DISCOVERED", "GE4"))
    assert (await run(fake, load(files), state)).ok


async def test_to_user_defined_passes_edges_each_safe_another_way(
    tmp_path: Path,
) -> None:
    fake, files, state = await to_user_defined_run(tmp_path)
    _ = other_edge(fake, "other-1", EdgeState.NEVER_ACTIVATED)
    overriding(fake, other_edge(fake, "other-2", EdgeState.CONNECTED, ["GE3"]), "GE3")
    linked = other_edge(fake, "other-3", EdgeState.DEGRADED, ["GE3"])
    with_links(fake, linked, ("USER_DEFINED", "GE3"))
    _ = other_edge(fake, "other-4", EdgeState.CONNECTED, ["GE4"])
    offline = other_edge(fake, "other-5", EdgeState.OFFLINE)
    with_links(fake, offline, ("AUTO_DISCOVERED", "GE5"))
    assert (await run(fake, load(files), state)).ok


async def test_to_user_defined_is_refused_while_edges_would_lose_a_link_in_use(
    tmp_path: Path,
) -> None:
    fake, files, state = await to_user_defined_run(tmp_path)
    _ = other_edge(fake, "other-1", EdgeState.NEVER_ACTIVATED)
    for name in ("other-2", "other-3", "other-4"):
        _ = other_edge(fake, name, EdgeState.CONNECTED, ["GE3"])
    offline = other_edge(fake, "other-5", EdgeState.OFFLINE)
    with_links(fake, offline, ("AUTO_DISCOVERED", "GE3"))
    message = await refused(fake, files, state)
    assert (
        f"{SPOKE_PROFILE}:models.edge6X0.interfaces.GE3.overlay: changing GE3's"
        " overlay from auto_detected to user_defined is refused while it would"
        " strand a WAN link of 4 edges on the profile:"
        " edge other-2 is connected and uses a WAN link on GE3;"
        " edge other-3 is connected and uses a WAN link on GE3;"
        " edge other-4 is connected and uses a WAN link on GE3; and 1 more;"
        " override GE3 on each such edge or give it a user-defined WAN link on GE3"
        " first"
    ) in message


async def test_to_user_defined_names_an_offline_edge_with_a_discovered_link(
    tmp_path: Path,
) -> None:
    fake, files, state = await to_user_defined_run(tmp_path)
    offline = other_edge(fake, "other-1", EdgeState.OFFLINE)
    with_links(fake, offline, ("AUTO_DISCOVERED", "GE3"))
    message = await refused(fake, files, state)
    assert "1 edge on the profile: edge other-1 is offline and has an" in message
    assert "auto-detected WAN link on GE3;" in message


async def test_to_user_defined_ignores_an_edge_of_another_family(
    tmp_path: Path,
) -> None:
    fake, files, state = await to_user_defined_run(tmp_path)
    edge = other_edge(fake, "other-1", EdgeState.CONNECTED, ["GE3"])
    fake.store.edges[edge]["modelNumber"] = "edge840"
    planned = await plan_unwritten(load(files), fake.client(), stored(state))
    assert isinstance(planned, Planned)
    assert len(guard_reads(fake)) == 1


async def test_to_user_defined_passes_a_managed_edge_overriding_the_port_this_run(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    files = copy_hub_and_spokes(tmp_path)
    give_links(files, SPOKES[1:])
    to_user_defined(files)
    edit(files, SPOKES[0], "  GE3: {}\n", "")
    with (files / SPOKES[0]).open("a") as file:
        _ = file.write(
            "overrides:\n  interfaces:\n"
            "    GE3: {mode: routed, role: wan, addressing: dhcp, advertise: false}\n"
        )
    set_state(fake, "ut1-spoke-1", EdgeState.CONNECTED, ["GE3"])
    assert (await run(fake, load(files), state)).ok


async def test_to_user_defined_passes_a_managed_edge_given_a_link_this_run(
    tmp_path: Path,
) -> None:
    fake, files, state = await to_user_defined_run(tmp_path)
    set_state(fake, "ut1-spoke-1", EdgeState.CONNECTED, ["GE3"])
    assert (await run(fake, load(files), state)).ok


async def test_a_run_without_an_overlay_change_reads_no_edge_links(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    files = copy_hub_and_spokes(tmp_path)
    give_links(files)
    edge = other_edge(fake, "other-1", EdgeState.CONNECTED, ["GE3"])
    assert (await run(fake, load(files), state)).ok
    assert guard_reads(fake) == []
    assert stack_reads(fake, edge) == 0


async def test_to_auto_detected_passes_edges_each_safe_another_way(
    tmp_path: Path,
) -> None:
    fake, files, state = await user_defined_applied(tmp_path)
    to_auto_detected(files)
    _ = other_edge(fake, "other-1", EdgeState.NEVER_ACTIVATED)
    overriding(fake, other_edge(fake, "other-2", EdgeState.CONNECTED, ["GE3"]), "GE3")
    _ = other_edge(fake, "other-3", EdgeState.CONNECTED, ["GE4"])
    offline = other_edge(fake, "other-4", EdgeState.OFFLINE)
    with_links(fake, offline, ("USER_DEFINED", "GE4"), ("AUTO_DISCOVERED", "GE3"))
    assert (await run(fake, load(files), state)).ok
    assert len(guard_reads(fake)) == 2


async def test_to_auto_detected_passes_a_never_activated_edge(tmp_path: Path) -> None:
    fake, files, state = await user_defined_applied(tmp_path)
    to_auto_detected(files)
    edge = other_edge(fake, "other-1", EdgeState.NEVER_ACTIVATED)
    with_links(fake, edge, ("USER_DEFINED", "GE3"))
    assert (await run(fake, load(files), state)).ok


async def test_to_auto_detected_passes_an_edge_overriding_the_port(
    tmp_path: Path,
) -> None:
    fake, files, state = await user_defined_applied(tmp_path)
    to_auto_detected(files)
    edge = other_edge(fake, "other-1", EdgeState.OFFLINE)
    with_links(fake, edge, ("USER_DEFINED", "GE3"))
    overriding(fake, edge, "GE3")
    assert (await run(fake, load(files), state)).ok


async def test_to_auto_detected_passes_a_connected_edge_using_other_ports(
    tmp_path: Path,
) -> None:
    fake, files, state = await user_defined_applied(tmp_path)
    to_auto_detected(files)
    _ = other_edge(fake, "other-1", EdgeState.CONNECTED, ["GE4"])
    assert (await run(fake, load(files), state)).ok


async def test_to_auto_detected_passes_an_offline_edge_with_no_user_link_on_it(
    tmp_path: Path,
) -> None:
    fake, files, state = await user_defined_applied(tmp_path)
    to_auto_detected(files)
    edge = other_edge(fake, "other-1", EdgeState.OFFLINE)
    with_links(fake, edge, ("USER_DEFINED", "GE4"))
    assert (await run(fake, load(files), state)).ok


async def test_to_auto_detected_is_refused_for_a_connected_edge_using_the_port(
    tmp_path: Path,
) -> None:
    fake, files, state = await user_defined_applied(tmp_path)
    to_auto_detected(files)
    edge = other_edge(fake, "other-1", EdgeState.CONNECTED, ["GE3"])
    with_links(fake, edge, ("USER_DEFINED", "GE3"))
    message = await refused(fake, files, state)
    assert (
        "changing GE3's overlay from user_defined to auto_detected is refused while"
        " it would strand a WAN link of 1 edge on the profile: edge other-1 is"
        " connected and uses a WAN link on GE3; override GE3 on each such edge or"
        " remove its user-defined WAN link on GE3 first"
    ) in message


async def test_to_auto_detected_is_refused_for_an_offline_edge_with_a_user_link(
    tmp_path: Path,
) -> None:
    fake, files, state = await user_defined_applied(tmp_path)
    to_auto_detected(files)
    edge = other_edge(fake, "other-1", EdgeState.OFFLINE)
    with_links(fake, edge, ("USER_DEFINED", "GE3"))
    message = await refused(fake, files, state)
    assert "edge other-1 is offline and has a user-defined WAN link on GE3;" in message


async def test_to_auto_detected_counts_an_edge_moving_on_and_not_one_moving_off(
    tmp_path: Path,
) -> None:
    fake, files, state = await to_user_defined_run(tmp_path)
    add_spoke_b(files)
    edit(files, SPOKES[0], "profile: ut1-spoke\n", "profile: ut1-spoke-b\n")
    assert (await run(fake, load(files), state)).ok
    edit(files, SPOKES[0], "profile: ut1-spoke-b\n", "profile: ut1-spoke\n")
    edit(files, SPOKES[1], "profile: ut1-spoke\n", "profile: ut1-spoke-b\n")
    to_auto_detected(files)
    for spoke in ("ut1-spoke-1", "ut1-spoke-2"):
        set_state(fake, spoke, EdgeState.CONNECTED, ["GE3"])
    message = await refused(fake, files, state)
    assert (
        "1 edge on the profile: edge ut1-spoke-1 is connected and uses a WAN link"
        " on GE3;"
    ) in message


async def test_to_user_defined_judges_a_connected_edge_without_recent_links_by_links(
    tmp_path: Path,
) -> None:
    fake, files, state = await to_user_defined_run(tmp_path)
    edge = other_edge(fake, "other-1", EdgeState.CONNECTED)
    fake.store.edges[edge]["recentLinks"] = None
    with_links(fake, edge, ("AUTO_DISCOVERED", "GE3"))
    message = await refused(fake, files, state)
    assert (
        "edge other-1 is connected and has an auto-detected WAN link on GE3;" in message
    )


async def test_to_user_defined_refuses_an_edge_listed_without_a_model_number(
    tmp_path: Path,
) -> None:
    fake, files, state = await to_user_defined_run(tmp_path)
    edge = other_edge(fake, "other-1", EdgeState.CONNECTED, ["GE4"])
    fake.store.edges[edge]["modelNumber"] = None
    message = await refused(fake, files, state)
    assert (
        "cannot read edge 'other-1': the edge list gives no id or model number"
        in message
    )


async def test_to_user_defined_judges_an_edge_listed_without_its_profile(
    tmp_path: Path,
) -> None:
    fake, files, state = await to_user_defined_run(tmp_path)
    edge = other_edge(fake, "other-1", EdgeState.CONNECTED, ["GE3"])
    del fake.store.stacks[edge]
    message = await refused(fake, files, state)
    assert "cannot read edge 'other-1'" in message


async def test_to_user_defined_reads_the_edges_moving_on_in_one_list(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    files = copy_hub_and_spokes(tmp_path)
    add_spoke_b(files)
    for spoke in SPOKES:
        edit(files, spoke, "profile: ut1-spoke\n", "profile: ut1-spoke-b\n")
    assert (await run(fake, load(files), state)).ok
    for spoke in SPOKES:
        edit(files, spoke, "profile: ut1-spoke-b\n", "profile: ut1-spoke\n")
    give_links(files)
    to_user_defined(files)
    for spoke in ("ut1-spoke-1", "ut1-spoke-2"):
        set_state(fake, spoke, EdgeState.CONNECTED, ["GE4"])
    assert (await run(fake, load(files), state)).ok
    assert len(guard_reads(fake)) == 2


async def test_an_edge_the_run_deletes_does_not_block_an_overlay_change(
    tmp_path: Path,
) -> None:
    fake, files, state = await user_defined_applied(tmp_path)
    to_auto_detected(files)
    (files / SPOKES[1]).unlink()
    with (files / "target.yaml").open("a") as target:
        _ = target.write("retire:\n  edges: [ut1-spoke-2]\n")
    set_state(fake, "ut1-spoke-2", EdgeState.CONNECTED, ["GE3"])
    assert (await run(fake, load(files), state)).ok


async def test_to_auto_detected_passes_a_managed_edge_whose_override_is_unreadable(
    tmp_path: Path,
) -> None:
    fake, files, state = await user_defined_applied(tmp_path)
    to_auto_detected(files)
    overriding(fake, edge_named(fake, "ut1-spoke-1"), "GE3", unreadable=True)
    set_state(fake, "ut1-spoke-1", EdgeState.CONNECTED, ["GE3"])
    assert (await run(fake, load(files), state)).ok


async def test_to_auto_detected_counts_a_user_link_the_file_adds_on_the_port(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    files = copy_hub_and_spokes(tmp_path)
    add_spoke_b(files)
    edit(files, SPOKES[0], "profile: ut1-spoke\n", "profile: ut1-spoke-b\n")
    give_links(files, SPOKES[1:])
    to_user_defined(files)
    assert (await run(fake, load(files), state)).ok
    edit(files, SPOKES[0], "profile: ut1-spoke-b\n", "profile: ut1-spoke\n")
    give_links(files, SPOKES[:1])
    to_auto_detected(files)
    set_state(fake, "ut1-spoke-1", EdgeState.OFFLINE)
    message = await refused(fake, files, state)
    assert "edge ut1-spoke-1 is offline and has a user-defined WAN link on GE3;" in (
        message
    )


async def test_to_auto_detected_counts_a_user_link_the_file_moves_off_the_port(
    tmp_path: Path,
) -> None:
    fake, files, state = await user_defined_applied(tmp_path)
    to_auto_detected(files)
    edit(files, SPOKES[0], "interfaces: [GE3]", "interfaces: [GE4]")
    set_state(fake, "ut1-spoke-1", EdgeState.OFFLINE)
    message = await refused(fake, files, state)
    assert "edge ut1-spoke-1 is offline and has a user-defined WAN link on GE3;" in (
        message
    )


async def test_an_overlay_change_that_the_run_holds_strands_no_link(
    tmp_path: Path,
) -> None:
    fake, files, state = await to_user_defined_run(tmp_path)
    _ = other_edge(fake, "other-1", EdgeState.CONNECTED, ["GE3"])
    make_vlan_unreadable(
        device_settings_row(fake, configuration_named(fake, "ut1-spoke"))
    )
    report = await run(fake, load(files), state)
    assert report.refused is None
    assert "? Profile ut1-spoke models.edge6X0.interfaces.GE3" in render_report(report)
    assert guard_reads(fake) == []


async def test_an_override_that_the_run_holds_does_not_protect_its_edge(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    files = copy_hub_and_spokes(tmp_path)
    give_links(files, SPOKES[1:])
    to_user_defined(files)
    edit(files, SPOKES[0], "  GE3: {}\n", "")
    with (files / SPOKES[0]).open("a") as file:
        _ = file.write(f"overrides:\n  interfaces:\n{GE3_AUTO[2:]}")
    set_state(fake, "ut1-spoke-1", EdgeState.CONNECTED, ["GE3"])
    make_segments_unreadable(fake, "ut1-spoke-1")
    message = await refused(fake, files, state)
    assert "edge ut1-spoke-1 is connected and uses a WAN link on GE3;" in message


async def test_a_link_that_the_run_holds_does_not_protect_its_edge(
    tmp_path: Path,
) -> None:
    fake, files, state = await to_user_defined_run(tmp_path)
    set_state(fake, "ut1-spoke-1", EdgeState.CONNECTED, ["GE3"])
    edge = edge_named(fake, "ut1-spoke-1")
    with_links(fake, edge, ("USER_DEFINED", "GE4"))
    message = await refused(fake, files, state)
    assert "edge ut1-spoke-1 is connected and uses a WAN link on GE3;" in message


async def test_an_override_only_in_the_vco_still_protects_its_edge(
    tmp_path: Path,
) -> None:
    fake, files, state = await user_defined_applied(tmp_path)
    to_auto_detected(files)
    overriding(fake, edge_named(fake, "ut1-spoke-1"), "GE3")
    set_state(fake, "ut1-spoke-1", EdgeState.CONNECTED, ["GE3"])
    report = await run(fake, load(files), state)
    assert report.refused is None


async def test_an_override_that_the_run_removes_does_not_protect_its_edge(
    tmp_path: Path,
) -> None:
    fake, files, state = await user_defined_applied(tmp_path)
    own = f"overrides:\n  interfaces:\n{GE3_USER[2:]}"
    text = (files / SPOKES[0]).read_text()
    edit(files, SPOKES[0], "  GE3: {}\n", "")
    with (files / SPOKES[0]).open("a") as file:
        _ = file.write(own)
    assert (await run(fake, load(files), state)).ok
    _ = (files / SPOKES[0]).write_text(text)
    to_auto_detected(files)
    set_state(fake, "ut1-spoke-1", EdgeState.CONNECTED, ["GE3"])
    message = await refused(fake, files, state)
    assert "edge ut1-spoke-1 is connected and uses a WAN link on GE3;" in message


async def test_an_edge_whose_move_off_the_run_holds_is_still_counted(
    tmp_path: Path,
) -> None:
    fake, files, state = await user_defined_applied(tmp_path)
    add_spoke_b(files)
    to_auto_detected(files)
    edit(files, SPOKES[0], "profile: ut1-spoke\n", "profile: ut1-spoke-b\n")
    set_state(fake, "ut1-spoke-1", EdgeState.CONNECTED, ["GE3"])
    make_segments_unreadable(fake, "ut1-spoke-1")
    message = await refused(fake, files, state)
    assert "edge ut1-spoke-1 is connected and uses a WAN link on GE3;" in message


async def test_an_edge_whose_move_on_the_run_holds_is_not_counted(
    tmp_path: Path,
) -> None:
    fake, files, state = await to_user_defined_run(tmp_path)
    add_spoke_b(files)
    edit(files, SPOKES[0], "profile: ut1-spoke\n", "profile: ut1-spoke-b\n")
    assert (await run(fake, load(files), state)).ok
    edit(files, SPOKES[0], "profile: ut1-spoke-b\n", "profile: ut1-spoke\n")
    to_auto_detected(files)
    set_state(fake, "ut1-spoke-1", EdgeState.CONNECTED, ["GE3"])
    make_segments_unreadable(fake, "ut1-spoke-1")
    report = await run(fake, load(files), state)
    assert report.refused is None
