from pathlib import Path
from typing import Any, Final

import pytest
import yaml
from drift_helpers import adopted, adopted_converge, lines
from execute_helpers import converged, run, u1_applied, writes
from fake_vco import FakeVco, snapshot_of
from high_availability_helpers import NEW_EDGE, ui_turns_on
from pydantic import ValidationError
from pyvelo.manage.adopt import Adopted
from pyvelo.manage.model import Edge
from pyvelo.manage.model.high_availability import (
    ActiveStandby,
    HighAvailability,
    NoHighAvailability,
)
from pyvelo.manage.read import Observation, read_snapshot
from pyvelo.manage.selection import Named, SelectionRefused
from schedule_documents import DOCS
from schedule_helpers import HUB_AND_SPOKES, SPOKE_2, copy_hub_and_spokes, load
from state_helpers import stored
from vlan_override_helpers import (
    SPOKE_2_FILE,
    edge_device_settings,
    stated,
)

FIELD: Final = ("high_availability",)
NONE: Final = NoHighAvailability(mode="none")
STATED_NONE: Final = "high_availability:\n  mode: none\n"
STATED_PAIR: Final = "high_availability:\n  mode: active_standby\n"
ON_GE2: Final = f"{STATED_PAIR}  interface: GE2\n"


async def reading(fake: FakeVco) -> Observation:
    return read_snapshot(await snapshot_of(fake, DOCS))[SPOKE_2]


async def value(fake: FakeVco) -> HighAvailability | None:
    found = await reading(fake)
    assert found.held == {}
    assert isinstance(found.value, Edge)
    return found.value.high_availability


def parsed(block: dict[str, Any]) -> HighAvailability | None:
    data = yaml.safe_load((HUB_AND_SPOKES / SPOKE_2_FILE).read_text())
    return Edge.model_validate(data | {"high_availability": block}).high_availability


def test_a_pair_joins_on_ge1_and_shares_its_lan_mac_unless_stated() -> None:
    assert parsed({"mode": "active_standby"}) == ActiveStandby(
        mode="active_standby", interface="GE1", unique_lan_mac=False
    )


@pytest.mark.parametrize("extra", [{"interface": "GE1"}, {"unique_lan_mac": True}])
def test_no_pair_takes_no_settings_of_a_pair(extra: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        _ = parsed({"mode": "none"} | extra)


async def test_a_pair_reads_with_its_port_and_mac_choice(tmp_path: Path) -> None:
    fake, state = await u1_applied(tmp_path)
    ui_turns_on(fake, state, "GE2", unique=True)
    assert await value(fake) == ActiveStandby(
        mode="active_standby", interface="GE2", unique_lan_mac=True
    )


@pytest.mark.parametrize("block", [NEW_EDGE, {}, NEW_EDGE | {"interface": ""}])
async def test_an_edge_without_a_pair_reads_as_none(
    tmp_path: Path, block: dict[str, Any]
) -> None:
    fake, state = await u1_applied(tmp_path)
    edge_device_settings(fake, state)["ha"] = block
    assert await value(fake) == NONE


@pytest.mark.parametrize("reported", ["ACTIVE_ACTIVE", "VRRP"])
async def test_an_edge_in_a_cluster_or_reported_with_vrrp_reads_as_neither_mode(
    tmp_path: Path, reported: str
) -> None:
    fake, state = await u1_applied(tmp_path)
    edge_id = stored(state).ids[SPOKE_2]
    fake.store.edges[edge_id]["ha"] = {"type": reported}
    assert await value(fake) is None


async def test_an_edge_running_vrrp_reads_as_neither_mode(tmp_path: Path) -> None:
    fake, state = await u1_applied(tmp_path)
    segment = edge_device_settings(fake, state)["segments"][0]
    segment["vrrp"] = {"enabled": True, "data": []}
    assert await value(fake) is None


async def test_a_pair_no_file_states_is_left_alone(tmp_path: Path) -> None:
    fake, state = await u1_applied(tmp_path)
    ui_turns_on(fake, state)
    sent = len(writes(fake))
    assert await lines(fake, DOCS, state) == []
    assert await converged(fake, DOCS, state)
    assert len(writes(fake)) == sent


async def test_a_file_that_states_what_the_vco_has_writes_nothing(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    ui_turns_on(fake, state)
    docs = stated(copy_hub_and_spokes(tmp_path), add=STATED_PAIR)
    sent = len(writes(fake))
    assert (await run(fake, docs, state)).ok
    assert len(writes(fake)) == sent


async def test_a_pair_moved_in_the_vco_is_drift_that_adopt_takes(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    ui_turns_on(fake, state)
    folder = copy_hub_and_spokes(tmp_path)
    docs = stated(folder, add=STATED_PAIR)
    assert (await run(fake, docs, state)).ok
    ui_turns_on(fake, state, "GE2")
    (line,) = await lines(fake, docs, state)
    assert line == (
        f"{SPOKE_2_FILE} high_availability.interface (device settings):"
        " last applied and files GE1, VCO GE2"
    )
    result = await adopted(fake, docs, folder, state, Named(SPOKE_2, FIELD))
    assert isinstance(result, Adopted)
    assert (folder / SPOKE_2_FILE).read_text().endswith(ON_GE2)
    assert await adopted_converge(fake, folder, state)


async def test_a_pair_made_in_the_vco_is_drift_that_adopt_takes(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    folder = copy_hub_and_spokes(tmp_path)
    docs = stated(folder, add=STATED_NONE)
    assert (await run(fake, docs, state)).ok
    ui_turns_on(fake, state, "GE2")
    drift = await lines(fake, docs, state)
    assert (
        f"{SPOKE_2_FILE} high_availability.mode (device settings):"
        " last applied and files none, VCO active_standby"
    ) in drift
    result = await adopted(fake, docs, folder, state, Named(SPOKE_2, FIELD))
    assert isinstance(result, Adopted)
    edge = load(folder).edges[SPOKE_2.name]
    assert edge.high_availability == parsed(
        {"mode": "active_standby", "interface": "GE2"}
    )
    assert await adopted_converge(fake, folder, state)


async def test_adopting_an_edge_that_joined_a_cluster_drops_the_field(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    folder = copy_hub_and_spokes(tmp_path)
    docs = stated(folder, add=STATED_NONE)
    assert (await run(fake, docs, state)).ok
    edge_id = stored(state).ids[SPOKE_2]
    fake.store.edges[edge_id]["ha"] = {"type": "ACTIVE_ACTIVE"}
    result = await adopted(fake, docs, folder, state, Named(SPOKE_2, FIELD))
    assert isinstance(result, Adopted)
    assert "high_availability" not in (folder / SPOKE_2_FILE).read_text()
    assert await adopted_converge(fake, folder, state)


async def test_a_pair_turned_off_in_the_vco_can_be_adopted(tmp_path: Path) -> None:
    fake, state = await u1_applied(tmp_path)
    ui_turns_on(fake, state)
    folder = copy_hub_and_spokes(tmp_path)
    docs = stated(folder, add=STATED_PAIR)
    assert (await run(fake, docs, state)).ok
    edge_device_settings(fake, state)["ha"]["enabled"] = False
    result = await adopted(fake, docs, folder, state, Named(SPOKE_2, FIELD))
    assert isinstance(result, Adopted)
    assert (folder / SPOKE_2_FILE).read_text().endswith(STATED_NONE)
    assert await adopted_converge(fake, folder, state)


@pytest.mark.parametrize("part", ["mode", "interface"])
async def test_a_changed_mode_is_settled_with_what_comes_with_it(
    tmp_path: Path, part: str
) -> None:
    fake, state = await u1_applied(tmp_path)
    folder = copy_hub_and_spokes(tmp_path)
    docs = stated(folder, add=STATED_NONE)
    assert (await run(fake, docs, state)).ok
    ui_turns_on(fake, state, "GE2", unique=True)
    with pytest.raises(SelectionRefused, match="part of high_availability, which is"):
        _ = await adopted(fake, docs, folder, state, Named(SPOKE_2, (*FIELD, part)))
    assert load(folder) == docs


async def test_a_pair_beside_vrrp_reads_as_the_pair(tmp_path: Path) -> None:
    fake, state = await u1_applied(tmp_path)
    ui_turns_on(fake, state)
    segment = edge_device_settings(fake, state)["segments"][0]
    segment["vrrp"] = {"enabled": True, "data": []}
    assert await value(fake) == parsed({"mode": "active_standby"})


async def test_a_change_of_high_availability_is_refused_before_any_write(
    tmp_path: Path,
) -> None:
    fake, state = await u1_applied(tmp_path)
    folder = copy_hub_and_spokes(tmp_path)
    assert (await run(fake, stated(folder, add=STATED_NONE), state)).ok
    sent = len(writes(fake))
    docs = stated(folder, remove=STATED_NONE, add=STATED_PAIR)
    report = await run(fake, docs, state)
    assert report.refused is not None
    assert "changing high availability is not supported yet" in report.refused
    assert len(writes(fake)) == sent
