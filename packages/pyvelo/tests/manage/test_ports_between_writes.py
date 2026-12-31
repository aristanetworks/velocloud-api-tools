from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Final, Literal

import pytest
from execute_helpers import (
    configuration_named,
    converged,
    device_settings_row,
    edge_configuration,
    run,
    u1_applied,
    writes,
)
from fake_vco import FakeVco
from pyvelo.manage.port_vlans import PortState, is_visit
from schedule_edits import SPOKE_EDGE_FILES, SPOKE_FILE
from schedule_helpers import SPOKE, SPOKE_1, SPOKE_2, copy_hub_and_spokes, edit, load
from vlan_override_helpers import SPOKE_2_FILE, append, own_port

CORP: Final = "{mode: access, vlan: 10}"
LAB: Final = "{mode: access, vlan: 50}"
ON_CORP: Final = f"GE1: {CORP}"
ON_VOICE: Final = "GE1: {mode: access, vlan: 30}"
VOICE: Final = "  30:\n    name: voice\n"


def switched(*vlans: int, untagged: int | None = None) -> PortState:
    return PortState("switched", frozenset(vlans), untagged)


def access(vlan: int) -> PortState:
    return switched(vlan, untagged=vlan)


DOWN: Final = PortState("disabled", frozenset(), None)


@pytest.mark.parametrize(
    ("old", "between", "new"),
    [
        (access(10), access(30), access(10)),
        (access(10), access(30), access(20)),
        (switched(10, 20), switched(10), switched(10, 20)),
        (
            switched(10, 20, untagged=20),
            switched(10, 20),
            switched(10, 20, untagged=20),
        ),
        (access(20), access(10), switched(10, 20, untagged=10)),
        (access(20), DOWN, access(20)),
        (DOWN, access(30), DOWN),
        (access(10), access(30), DOWN),
    ],
)
def test_a_port_visits_what_it_neither_had_nor_gets(
    old: PortState, between: PortState, new: PortState
) -> None:
    assert is_visit(old, between, new)


@pytest.mark.parametrize(
    ("old", "between", "new"),
    [
        (access(20), access(21), access(21)),
        (access(20), access(20), access(21)),
        (switched(10, 20), switched(10), switched(10)),
        (switched(10), switched(10, 20), switched(10, 20, 30)),
        (access(20), DOWN, DOWN),
    ],
)
def test_a_port_on_its_way_visits_nothing(
    old: PortState, between: PortState, new: PortState
) -> None:
    assert not is_visit(old, between, new)


async def ready(root: Path) -> tuple[FakeVco, Path, Path]:
    fake, state = await u1_applied(root)
    return fake, state, copy_hub_and_spokes(root)


def take_over(folder: Path, port: str) -> None:
    edit(folder, SPOKE_2_FILE, "  GE1: {}\n", "")
    append(folder, own_port(port))


def port_of(fake: FakeVco, state: Path) -> list[int] | Literal["down"]:
    edge = device_settings_row(fake, edge_configuration(fake, state, SPOKE_2))["data"]
    spoke = device_settings_row(fake, configuration_named(fake, SPOKE.name))["data"]
    rows = [
        *(edge["lan"].get("interfaces") or []),
        *spoke["models"]["edge6X0"]["lan"]["interfaces"],
    ]
    row = next(row for row in rows if row["name"] == "GE1")
    return "down" if row.get("disabled") else row["vlanIds"]


async def ports_by_write(
    fake: FakeVco, folder: Path, state: Path, count: int
) -> list[list[int] | Literal["down"]]:
    found: list[list[int] | Literal["down"]] = []
    for _ in range(count):
        since = len(fake.calls)
        report = await run(fake, load(folder), state, limit=1)
        assert report.refused is None
        assert len(writes(fake, since)) == 1
        found.append(port_of(fake, state))
    return found


@pytest.mark.parametrize("stops", [False, True])
async def test_an_edge_that_keeps_its_port_is_written_before_the_profile(
    tmp_path: Path, *, stops: bool
) -> None:
    fake, state, folder = await ready(tmp_path)
    edit(folder, SPOKE_FILE, ON_CORP, ON_VOICE)
    take_over(folder, CORP)
    if stops:
        assert await ports_by_write(fake, folder, state, 2) == [[10], [10]]
    else:
        report = await run(fake, load(folder), state)
        assert report.schedule is not None
        order = [step.resource for step in report.schedule.steps]
        assert order == [SPOKE_2, SPOKE]
    assert await converged(fake, load(folder), state)
    assert port_of(fake, state) == [10]


async def test_an_edge_that_takes_its_port_down_is_written_before_the_profile(
    tmp_path: Path,
) -> None:
    fake, state, folder = await ready(tmp_path)
    edit(folder, SPOKE_FILE, ON_CORP, ON_VOICE)
    take_over(folder, "{mode: disabled}")
    assert await ports_by_write(fake, folder, state, 2) == ["down", "down"]
    assert await converged(fake, load(folder), state)


async def test_an_edge_that_joins_its_port_to_a_lag_is_written_before_the_profile(
    tmp_path: Path,
) -> None:
    fake, state, folder = await ready(tmp_path)
    edit(folder, SPOKE_FILE, ON_CORP, ON_VOICE)
    edit(folder, SPOKE_2_FILE, "  GE1: {}\n  GE2: {}\n  GE3: {}\n", "  GE2: {}\n")
    lag = "{mode: wan, addressing: dhcp, advertise: false, members: [GE1, GE3]}"
    append(folder, f"lags:\n  LAG1: {lag}\n")
    report = await run(fake, load(folder), state)
    assert report.schedule is not None
    assert [step.resource for step in report.schedule.steps] == [SPOKE_2, SPOKE]
    assert await converged(fake, load(folder), state)


async def test_a_port_that_an_edge_disabled_stays_readable_as_the_profile_moves_it(
    tmp_path: Path,
) -> None:
    fake, state, folder = await ready(tmp_path)
    take_over(folder, "{mode: disabled}")
    assert (await run(fake, load(folder), state)).ok
    edit(folder, SPOKE_FILE, ON_CORP, ON_VOICE)
    assert (await run(fake, load(folder), state)).ok
    assert await converged(fake, load(folder), state)


async def test_only_the_edge_that_keeps_its_port_goes_first(tmp_path: Path) -> None:
    fake, state, folder = await ready(tmp_path)
    edit(folder, SPOKE_FILE, ON_CORP, ON_VOICE)
    take_over(folder, CORP)
    edit(folder, SPOKE_EDGE_FILES[0], "10.1.10.1/24", "10.1.10.2/24")
    report = await run(fake, load(folder), state)
    assert report.ok
    assert report.schedule is not None
    order = [step.resource for step in report.schedule.steps]
    assert order == [SPOKE_2, SPOKE, SPOKE_1]


def add_lab(folder: Path) -> None:
    lab = (
        "  50:\n    name: lab\n    addressing: {mode: shared, address: 172.16.50.1/24}"
    )
    edit(folder, SPOKE_FILE, VOICE, f"{lab}\n    advertise: true\n{VOICE}")


async def moves_and_adds_a_vlan(root: Path) -> tuple[FakeVco, Path, Path]:
    fake, state, folder = await ready(root)
    edit(folder, SPOKE_FILE, ON_CORP, ON_VOICE)
    take_over(folder, CORP)
    add_lab(folder)
    return fake, state, folder


async def on_lab(root: Path) -> tuple[FakeVco, Path, Path]:
    fake, state, folder = await ready(root)
    before = (folder / SPOKE_FILE).read_text()
    add_lab(folder)
    edit(folder, SPOKE_FILE, ON_CORP, f"GE1: {LAB}")
    assert (await run(fake, load(folder), state)).ok
    _ = (folder / SPOKE_FILE).write_text(before)
    return fake, state, folder


async def drops_a_vlan_that_the_edge_keeps(root: Path) -> tuple[FakeVco, Path, Path]:
    fake, state, folder = await on_lab(root)
    take_over(folder, LAB)
    lab = "{name: lab, address: 10.2.50.1/24, advertise: true}"
    append(folder, f"local_vlans:\n  50: {lab}\n")
    return fake, state, folder


async def drops_the_vlan_of_a_port_the_edge_disables(
    root: Path,
) -> tuple[FakeVco, Path, Path]:
    fake, state, folder = await on_lab(root)
    take_over(folder, "{mode: disabled}")
    return fake, state, folder


async def moves_and_makes_a_wan_port_static(
    root: Path,
) -> tuple[FakeVco, Path, Path]:
    fake, state, folder = await ready(root)
    edit(folder, SPOKE_FILE, ON_CORP, ON_VOICE)
    take_over(folder, CORP)
    edit(
        folder,
        SPOKE_FILE,
        "GE3: {mode: wan, addressing: dhcp, advertise: false}",
        "GE3: {mode: lan, addressing: static, advertise: true}",
    )
    for number, file in enumerate(SPOKE_EDGE_FILES, 1):
        edit(folder, file, "  GE3: {}\n", f"  GE3: {{address: 10.9.{number}.1/24}}\n")
    return fake, state, folder


async def moves_and_turns_high_availability_on(
    root: Path,
) -> tuple[FakeVco, Path, Path]:
    fake, state, folder = await ready(root)
    trunk = "GE1: {mode: trunk, vlans: [10], untagged: 10}"
    edit(folder, SPOKE_FILE, ON_CORP, trunk)
    assert (await run(fake, load(folder), state)).ok
    edit(folder, SPOKE_FILE, trunk, ON_CORP)
    ge2 = "GE2: {mode: trunk, vlans: [10, 20, 30], untagged: drop}"
    edit(folder, SPOKE_FILE, ge2, "GE2: {mode: access, vlan: 30}")
    edit(folder, SPOKE_2_FILE, "  GE2: {}\n", "")
    append(folder, f"overrides:\n  interfaces:\n    {ge2}\n")
    append(folder, "high_availability:\n  mode: active_standby\n  interface: GE1\n")
    return fake, state, folder


type Change = Callable[[Path], Awaitable[tuple[FakeVco, Path, Path]]]
TAKE_OVER: Final = "let the edge take GE1 over as it is in a run before"
KEEP_LAB: Final = "keep VLAN 50 in the profile"


@pytest.mark.parametrize(
    ("change", "port", "way", "way_out"),
    [
        (
            moves_and_adds_a_vlan,
            "GE1",
            "from VLAN 10 through VLAN 30 to VLAN 10",
            TAKE_OVER,
        ),
        (
            drops_a_vlan_that_the_edge_keeps,
            "GE1",
            "from VLAN 50 through VLAN 10 to VLAN 50",
            KEEP_LAB,
        ),
        (
            drops_the_vlan_of_a_port_the_edge_disables,
            "GE1",
            "from VLAN 50 through VLAN 10 to disabled",
            KEEP_LAB,
        ),
        (
            moves_and_makes_a_wan_port_static,
            "GE1",
            "from VLAN 10 through VLAN 30 to VLAN 10",
            TAKE_OVER,
        ),
        (
            moves_and_turns_high_availability_on,
            "GE2",
            "from VLANs 10, 20, 30 through VLAN 30 to VLANs 10, 20, 30",
            "let the edge take GE2 over as it is in a run before",
        ),
    ],
)
async def test_a_run_that_takes_a_port_through_another_vlan_is_refused(
    tmp_path: Path, change: Change, port: str, way: str, way_out: str
) -> None:
    fake, state, folder = await change(tmp_path)
    since = len(fake.calls)
    assert (await run(fake, load(folder), state)).refused == (
        f"refused: edges/ut1-spoke-2.yaml:overrides.interfaces.{port}: port {port}"
        f" would go {way}, as this run writes the edge and profile ut1-spoke one after"
        f" the other; {way_out}"
    )
    assert writes(fake, since) == []


async def test_a_trunk_without_vlans_is_refused_as_invalid(tmp_path: Path) -> None:
    fake, state, folder = await ready(tmp_path)
    edit(folder, SPOKE_FILE, ON_CORP, ON_VOICE)
    take_over(folder, "{mode: trunk, vlans: []}")
    since = len(fake.calls)
    refused = (await run(fake, load(folder), state)).refused
    assert refused is not None
    assert "a value that is not valid" in refused
    assert writes(fake, since) == []


def test_a_port_may_lose_a_vlan_whose_id_goes_to_another_vlan() -> None:
    old, between, new = switched(10, 20), switched(10), access(20)
    assert is_visit(old, between, new)
    assert not is_visit(old, between, new, replaced={20})
